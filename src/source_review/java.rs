//! Local Java syntax observations for a small subset of JDBC-style calls.
//! See Java SE 21 `java.sql.Statement`, `Connection` and `PreparedStatement`,
//! and JLS §15.18 for the distinction between string concatenation and
//! arithmetic. A method name is only a candidate, not a resolved JDBC type.
//! No exported string values, receiver identities, type inference, general
//! data-flow analysis, SQL interpretation or statement execution. Adjacent
//! single local String declarations can provide a bounded syntax witness.
//! Additional JDBC arguments can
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

/// A single, unambiguous declaration. Multiple declarators can evaluate
/// additional initializers and are deliberately outside this local rule.
fn single_declarator<'tree>(
    declaration: Node<'tree>,
    budget: &mut Budget,
) -> Result<Option<Node<'tree>>, &'static str> {
    if declaration.kind() != "local_variable_declaration" {
        return Ok(None);
    }
    let mut result = None;
    let mut cursor = declaration.walk();
    for child in declaration.named_children(&mut cursor) {
        budget.step()?;
        if child.kind() == "variable_declarator" {
            if result.is_some() {
                return Ok(None);
            }
            result = Some(child);
        }
    }
    Ok(result)
}

/// Resolve only an adjacent local String initializer in one straight-line
/// block. Never walk across control flow, mutable assignments, nested calls,
/// receiver evaluation or a declaration with multiple variables. This is a
/// syntactic origin witness, not a type/data-flow or security proof.
fn adjacent_initializer(
    call: Node<'_>,
    mut query: Node<'_>,
    source: &[u8],
    budget: &mut Budget,
) -> Result<Option<Shape>, &'static str> {
    for _ in 0..MAX_EXPRESSION_DEPTH {
        budget.step()?;
        if query.kind() != "parenthesized_expression" {
            break;
        }
        let Some(child) = first_meaningful(query, budget)? else {
            return Ok(None);
        };
        query = child;
    }
    if query.kind() != "identifier"
        || !call
            .child_by_field_name("object")
            .is_some_and(|n| n.kind() == "identifier")
    {
        return Ok(None);
    }
    let Some(parent) = call.parent() else {
        return Ok(None);
    };
    let statement = match parent.kind() {
        // A directly evaluated expression or return. A nested call in a
        // receiver/argument/ternary is not demonstrably the next evaluation.
        "expression_statement" | "return_statement" => parent,
        // A plain assignment to a simple identifier evaluates the query
        // call directly. Indexed/qualified targets can evaluate expressions
        // before the RHS, so leave those unresolved.
        "assignment_expression"
            if parent.child_by_field_name("right") == Some(call)
                && parent
                    .child_by_field_name("left")
                    .is_some_and(|n| n.kind() == "identifier")
                && parent
                    .child_by_field_name("operator")
                    .is_some_and(|n| n.kind() == "=") =>
        {
            let Some(statement) = parent.parent() else {
                return Ok(None);
            };
            if statement.kind() != "expression_statement" {
                return Ok(None);
            }
            statement
        }
        "variable_declarator" if parent.child_by_field_name("value") == Some(call) => {
            let Some(declaration) = parent.parent() else {
                return Ok(None);
            };
            if single_declarator(declaration, budget)? != Some(parent) {
                return Ok(None);
            }
            declaration
        }
        _ => return Ok(None),
    };
    if !statement.parent().is_some_and(|n| n.kind() == "block") {
        return Ok(None);
    }

    let mut prior = statement.prev_named_sibling();
    while let Some(previous) = prior {
        budget.step()?;
        if meaningful(previous) {
            break;
        }
        prior = previous.prev_named_sibling();
    }
    let Some(prior) = prior else {
        return Ok(None);
    };
    if !prior
        .child_by_field_name("type")
        .is_some_and(|n| matches!(text(n, source), b"String" | b"java.lang.String"))
    {
        return Ok(None);
    }
    let Some(declarator) = single_declarator(prior, budget)? else {
        return Ok(None);
    };
    let Some((name, value)) = declarator
        .child_by_field_name("name")
        .zip(declarator.child_by_field_name("value"))
    else {
        return Ok(None);
    };
    // String[] q or String q[] is not a scalar String declaration.
    if declarator.child_by_field_name("dimensions").is_some()
        || name.kind() != "identifier"
        || text(name, source) != text(query, source)
    {
        return Ok(None);
    }
    let shape = expression_shape(value, source, budget, 0)?;
    Ok(match shape {
        Shape::Literal | Shape::Assembly => Some(shape),
        Shape::Unknown => None,
    })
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
    // Keep the existing observation vocabulary and severity contract.
    // A literal declaration can be classified as a literal source witness;
    // a local assembly remains unresolved, not a proven dynamic JDBC query.
    let local = if shape == Shape::Unknown {
        match first {
            Some(query) => adjacent_initializer(node, query, source, budget)?,
            None => None,
        }
    } else {
        None
    };
    let (kind, severity, summary) = match (shape, local) {
        (Shape::Unknown, Some(Shape::Literal)) => (
            "literal-query",
            "info",
            "Candidate Java JDBC-style call references an immediately preceding single String initializer with a literal expression. Verify receiver, SQL semantics and parameter binding; this is not a safety verdict.",
        ),
        (Shape::Unknown, Some(Shape::Assembly)) => (
            "unresolved-query",
            "info",
            "Candidate Java JDBC-style call references an immediately preceding single String initializer with possible string assembly. Review parameter binding and source data flow; runtime behavior remains unverified.",
        ),

        (Shape::Assembly, _) => (
            "dynamic-sql-construction",
            "medium",
            "Candidate Java JDBC-style call contains possible inline string assembly or formatting. Confirm receiver type, data flow and binding; this is not proof of SQL injection.",
        ),
        (Shape::Literal, _) if name == b"prepareStatement" => (
            "literal-query",
            "info",
            "Candidate prepareStatement call has a literal argument. Parameter binding, JDBC receiver type, placeholders and subsequent execution remain unverified.",
        ),
        (Shape::Literal, _) => (
            "literal-query",
            "info",
            "Candidate Java JDBC-style call has a literal string expression; SQL semantics and receiver type remain unverified. Additional arguments are not proof of parameter binding.",
        ),
        (Shape::Unknown, _) if first.is_none() => (
            "unresolved-query",
            "info",
            "Candidate Java JDBC-style call has no direct query argument. A previously prepared statement may legitimately execute without arguments; earlier preparation and binding are unassessed.",
        ),
        (Shape::Unknown, _) => (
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
    fn adjacent_declaration_recovers_literal_and_describes_assembly_without_new_findings() {
        let source = r#"class Lab {
 void check() {
  String PRIVATE_VAR = "PRIVATE_TEXT";
  /* PRIVATE_COMMENT */ db.executeQuery((PRIVATE_VAR));
  java.lang.String other = ("PRIVATE_PREFIX" + value);
  Result result = db.executeQuery(other);
  String assigned = "PRIVATE_TEXT";
  result = db.executeQuery(assigned);
  String both = "a" + "b";
  return db.executeQuery(both);
 }
}"#;
        let result = review(Language::Java, source).unwrap();
        let rows = &result.observations;
        assert_eq!(rows.len(), 4);
        assert_eq!(
            rows.iter().map(|r| r.kind).collect::<Vec<_>>(),
            [
                "literal-query",
                "unresolved-query",
                "literal-query",
                "literal-query"
            ]
        );
        assert!(rows.iter().all(|r| {
            r.severity == "info"
                && r.summary
                    .contains("immediately preceding single String initializer")
        }));
        assert!(rows[1].summary.contains("possible string assembly"));
        assert!(!serde_json::to_string(&result).unwrap().contains("PRIVATE"));
    }

    #[test]
    fn adjacent_resolution_abstains_at_semantic_boundaries() {
        let source = r#"class Lab {
 String field = "literal";
 void check() {
  String q = "literal"; q = other; db.executeQuery(q);
  String v = "literal"; unrelated(); db.executeQuery(v);
  String nested = "literal"; if (flag) { db.executeQuery(nested); }
  String multi = "literal", extra = other; db.executeQuery(multi);
  String side = "literal"; factory().executeQuery(side);
  String outer = "literal"; wrapper(db.executeQuery(outer));
  String ar[] = other; db.executeQuery(ar);
  String[] ar2 = other; db.executeQuery(ar2);
  Object unlike = "literal"; db.executeQuery(unlike);
  db.executeQuery(field);
  String notUsed = "literal"; db.executeQuery(other);
  String preceding = "literal"; Result a = other, b = db.executeQuery(preceding);
  String unsafeOrder = "literal"; targets[f()] = db.executeQuery(unsafeOrder);
 }
}"#;
        let result = review(Language::Java, source).unwrap();
        assert_eq!(result.observations.len(), 13);
        assert!(
            result
                .observations
                .iter()
                .all(|r| r.kind == "unresolved-query"
                    && r.severity == "info"
                    && !r.summary.contains("immediately preceding"))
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
