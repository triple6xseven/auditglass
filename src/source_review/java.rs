//! Local Java syntax observations for a small subset of JDBC-style calls.
//! See Java SE 21 `java.sql.Statement`, `Connection` and `PreparedStatement`,
//! and JLS §15.18 for the distinction between string concatenation and
//! arithmetic. A method name is only a candidate, not a resolved JDBC type.
//! No string values, receiver identities, type inference, data flow, SQL
//! interpretation or statement execution. Additional JDBC arguments can
//! select overloads, and never establish parameter binding in this review.

use super::Budget;
use crate::sql_review::SqlObservation;
use tree_sitter::Node;

const MAX_EXPRESSION_DEPTH: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Literal,
    Assembly,
    Unknown,
}

fn text<'a>(node: Node<'_>, source: &'a [u8]) -> &'a [u8] {
    source.get(node.byte_range()).unwrap_or_default()
}

fn meaningful(node: Node<'_>) -> bool {
    !node.is_extra() && !matches!(node.kind(), "line_comment" | "block_comment")
}

fn first_meaningful<'tree>(
    node: Node<'tree>,
    budget: &mut Budget,
) -> Result<Option<Node<'tree>>, &'static str> {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        budget.step()?;
        if meaningful(child) {
            return Ok(Some(child));
        }
    }
    Ok(None)
}

fn first_argument<'tree>(
    call: Node<'tree>,
    budget: &mut Budget,
) -> Result<Option<Node<'tree>>, &'static str> {
    budget.step()?;
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return Ok(None);
    };
    if arguments.kind() != "argument_list" {
        return Ok(None);
    }
    first_meaningful(arguments, budget)
}

fn string_shape(node: Node<'_>, budget: &mut Budget) -> Result<Shape, &'static str> {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        budget.step()?;
        // Includes grammar support for Java preview string templates. Do
        // not classify an interpolated string as a direct literal.
        if child.kind() == "string_interpolation" {
            return Ok(Shape::Assembly);
        }
    }
    Ok(Shape::Literal)
}

fn expression_shape(
    node: Node<'_>,
    source: &[u8],
    budget: &mut Budget,
    depth: usize,
) -> Result<Shape, &'static str> {
    if depth >= MAX_EXPRESSION_DEPTH {
        return Err("Java query expression nesting exceeds the review limit");
    }
    budget.step()?;
    match node.kind() {
        "string_literal" => string_shape(node, budget),
        "parenthesized_expression" => match first_meaningful(node, budget)? {
            Some(child) => expression_shape(child, source, budget, depth + 1),
            None => Ok(Shape::Unknown),
        },
        "binary_expression" => {
            let Some(((left, right), operator)) = node
                .child_by_field_name("left")
                .zip(node.child_by_field_name("right"))
                .zip(node.child_by_field_name("operator"))
            else {
                return Ok(Shape::Unknown);
            };
            if operator.kind() != "+" {
                return Ok(Shape::Unknown);
            }
            let lhs = expression_shape(left, source, budget, depth + 1)?;
            let rhs = expression_shape(right, source, budget, depth + 1)?;
            Ok(match (lhs, rhs) {
                (Shape::Literal, Shape::Literal) => Shape::Literal,
                // There must be a syntactic string witness. `a + b` and
                // numeric addition alone need not construct a string.
                (Shape::Unknown, Shape::Unknown) => Shape::Unknown,
                _ => Shape::Assembly,
            })
        }
        "method_invocation" => {
            let Some((receiver, method)) = node
                .child_by_field_name("object")
                .zip(node.child_by_field_name("name"))
            else {
                return Ok(Shape::Unknown);
            };
            let method = text(method, source);
            if method == b"format"
                && matches!(text(receiver, source), b"String" | b"java.lang.String")
                && first_argument(node, budget)?.is_some()
            {
                // A String-named recipient is not resolved to java.lang,
                // but the syntax is a recognizable possible format call.
                return Ok(Shape::Assembly);
            }
            if !matches!(method, b"formatted" | b"concat") {
                return Ok(Shape::Unknown);
            }
            let receiver_shape = expression_shape(receiver, source, budget, depth + 1)?;
            if method == b"formatted" {
                return Ok(match receiver_shape {
                    Shape::Literal | Shape::Assembly => Shape::Assembly,
                    Shape::Unknown => Shape::Unknown,
                });
            }
            let Some(arg) = first_argument(node, budget)? else {
                return Ok(Shape::Unknown);
            };
            let arg_shape = expression_shape(arg, source, budget, depth + 1)?;
            Ok(match (receiver_shape, arg_shape) {
                (Shape::Unknown, Shape::Unknown) => Shape::Unknown,
                _ => Shape::Assembly,
            })
        }
        "template_expression" => {
            // A processor can transform even a constant-looking template;
            // only explicit interpolation is a syntax assembly witness.
            match node.child_by_field_name("template_argument") {
                Some(arg) if string_shape(arg, budget)? == Shape::Assembly => Ok(Shape::Assembly),
                _ => Ok(Shape::Unknown),
            }
        }
        // No variable, cast, builder or other expression is evaluated.
        _ => Ok(Shape::Unknown),
    }
}

pub(super) fn inspect(
    node: Node<'_>,
    source: &[u8],
    budget: &mut Budget,
) -> Result<Option<SqlObservation>, &'static str> {
    budget.step()?;
    if node.kind() != "method_invocation" || node.child_by_field_name("object").is_none() {
        // Ignore unqualified method invocations, including unrelated local
        // methods with a name shared by a JDBC interface.
        return Ok(None);
    }
    let Some(method) = node.child_by_field_name("name") else {
        return Ok(None);
    };
    let name = text(method, source);
    if !matches!(
        name,
        b"executeQuery" | b"executeUpdate" | b"execute" | b"prepareStatement"
    ) {
        return Ok(None);
    }
    let first = first_argument(node, budget)?;
    let shape = match first {
        Some(query) => expression_shape(query, source, budget, 0)?,
        // PreparedStatement has legitimate no-argument execution methods;
        // the prior preparation and binding cannot be established here.
        None => Shape::Unknown,
    };
    let (kind, severity, summary) = match shape {
        Shape::Assembly => (
            "dynamic-sql-construction",
            "medium",
            "Candidate Java JDBC-style call contains possible inline string assembly or formatting. Confirm receiver type, data flow and binding; this is not proof of SQL injection.",
        ),
        Shape::Literal if name == b"prepareStatement" => (
            "literal-query",
            "info",
            "Candidate prepareStatement call has a literal argument. Parameter binding, JDBC receiver type, placeholders and subsequent execution remain unverified.",
        ),
        Shape::Literal => (
            "literal-query",
            "info",
            "Candidate Java JDBC-style call has a literal string expression; SQL semantics and receiver type remain unverified. Additional arguments are not proof of parameter binding.",
        ),
        Shape::Unknown if first.is_none() => (
            "unresolved-query",
            "info",
            "Candidate Java JDBC-style call has no direct query argument. A previously prepared statement may legitimately execute without arguments; earlier preparation and binding are unassessed.",
        ),
        Shape::Unknown => (
            "unresolved-query",
            "info",
            "Candidate Java JDBC-style call has an unresolved first argument. Verify receiver and source data flow manually; no SQL injection conclusion follows.",
        ),
    };
    let point = method.start_position();
    Ok(Some(SqlObservation {
        line: point.row + 1,
        column: point.column + 1,
        kind,
        severity,
        summary,
    }))
}

#[cfg(test)]
mod tests {
    use super::super::{Language, review};

    #[test]
    fn candidate_sites_have_exact_locations_and_conservative_overload_meaning() {
        let source = r#"class Lab {
 void check() {
  db.executeQuery("PRIVATE_LITERAL");
  db.executeUpdate(/* first */ ("PRIVATE_" + value), mode);
  cx.prepareStatement("PRIVATE_LITERAL", keyMode);
  ps.executeQuery();
  db.execute("left" + "right");
  db.execute(1 + 2);
  db.execute(a + b);
  db.execute(queryVariable);
  execute("unqualified");
  db.executed("unrecognized");
  // db.executeQuery("ignore comment");
  String note = "db.executeUpdate(fake)";
 }
}"#;
        let report = review(Language::Java, source).unwrap();
        assert!(report.parse_complete);
        assert_eq!(report.inspected_calls, 8);
        let got: Vec<_> = report
            .observations
            .iter()
            .map(|o| (o.line, o.column, o.kind, o.severity))
            .collect();
        assert_eq!(
            got,
            [
                (3, 6, "literal-query", "info"),
                (4, 6, "dynamic-sql-construction", "medium"),
                (5, 6, "literal-query", "info"),
                (6, 6, "unresolved-query", "info"),
                (7, 6, "literal-query", "info"),
                (8, 6, "unresolved-query", "info"),
                (9, 6, "unresolved-query", "info"),
                (10, 6, "unresolved-query", "info"),
            ]
        );
        assert!(report.observations[2].summary.contains("binding"));
        assert!(report.observations[3].summary.contains("without arguments"));
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("PRIVATE"));
        assert!(!serialized.contains("queryVariable"));
    }

    #[test]
    fn string_assembly_recognizes_local_witnesses_without_evaluating_strings() {
        let source = r#"class Lab {
 void check() {
  stmt.execute(String.format("constant", part));
  stmt.execute(java.lang.String.format("constant", part));
  stmt.execute(("constant").formatted(part));
  stmt.execute(("prefix").concat(part));
  stmt.execute(a + ("suffix" + b));
  stmt.execute(formatter.format(part));
  stmt.execute(builder.toString());
  stmt.execute("""
           raw text
           """);
 }
}"#;
        let report = review(Language::Java, source).unwrap();
        assert_eq!(report.inspected_calls, 8);
        assert_eq!(
            report
                .observations
                .iter()
                .map(|o| o.kind)
                .collect::<Vec<_>>(),
            [
                "dynamic-sql-construction",
                "dynamic-sql-construction",
                "dynamic-sql-construction",
                "dynamic-sql-construction",
                "dynamic-sql-construction",
                "unresolved-query",
                "unresolved-query",
                "literal-query",
            ]
        );
    }

    #[test]
    fn deep_expression_refuses_partial_success_and_comments_are_not_calls() {
        let source = format!(
            "class Lab {{ void f() {{ db.execute({}\"literal\"{}); }} }}",
            "(".repeat(65),
            ")".repeat(65)
        );
        assert!(review(Language::Java, &source).is_err());
        let malformed = "class Lab { void f() { db.execute(\"literal\"); db.execute( } }";
        assert!(review(Language::Java, malformed).is_err());
        let benign = r#"class Lab { void f() {
            /* private.executeQuery("ignore"); */
            String s = "private.execute(abc)";
            executeQuery("unqualified");
            other.run();
        }}"#;
        let result = review(Language::Java, benign).unwrap();
        assert_eq!(result.inspected_calls, 0);
        assert!(result.observations.is_empty());
    }
}
