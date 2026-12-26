//! PHP candidate query syntax only. The receiver type, PHP function resolution,
//! SQL text, data flow, execution and parameter binding are not established.
//! Procedural positional signatures follow the PHP manual for mysqli_query,
//! mysqli_prepare and pg_query. Nothing from the source is exported.
use super::Budget;
use crate::sql_review::SqlObservation;
use tree_sitter::Node;

const MAX_EXPR_DEPTH: usize = 64;

fn text<'a>(node: Node<'_>, source: &'a [u8]) -> &'a [u8] {
    source.get(node.byte_range()).unwrap_or_default()
}

fn meaningful(node: Node<'_>) -> bool {
    !node.is_extra() && node.kind() != "comment"
}

#[derive(Clone, Copy)]
enum Style {
    Member { exec: bool },
    Mysqli { mode: bool },
    Pg,
}

fn eq(name: &[u8], expected: &[u8]) -> bool {
    name.eq_ignore_ascii_case(expected)
}

fn candidate<'tree>(
    node: Node<'tree>,
    source: &[u8],
    budget: &mut Budget,
) -> Result<Option<(Node<'tree>, Style)>, &'static str> {
    match node.kind() {
        "member_call_expression" | "nullsafe_member_call_expression" => {
            budget.step()?;
            let Some(name) = node.child_by_field_name("name") else {
                return Ok(None);
            };
            // Dynamic property/method names have no proven candidate method.
            if name.kind() != "name" {
                return Ok(None);
            }
            let spelling = text(name, source);
            if eq(spelling, b"query") || eq(spelling, b"prepare") {
                Ok(Some((name, Style::Member { exec: false })))
            } else if eq(spelling, b"exec") {
                Ok(Some((name, Style::Member { exec: true })))
            } else {
                Ok(None)
            }
        }
        "function_call_expression" => {
            budget.step()?;
            let Some(function) = node.child_by_field_name("function") else {
                return Ok(None);
            };
            // Admit an unqualified literal or exact global function spelling.
            // A vendor/relative namespace can be a different function entirely.
            let (name, spelling) = match function.kind() {
                "name" => (function, text(function, source)),
                "qualified_name" => {
                    let Some(raw) = text(function, source).strip_prefix(b"\\") else {
                        return Ok(None);
                    };
                    if raw.contains(&b'\\') {
                        return Ok(None);
                    }
                    let mut cursor = function.walk();
                    let mut identifier = None;
                    for child in function.named_children(&mut cursor) {
                        budget.step()?;
                        if child.kind() == "name" && text(child, source) == raw {
                            identifier = Some(child);
                        }
                    }
                    let Some(identifier) = identifier else {
                        return Ok(None);
                    };
                    (identifier, raw)
                }
                _ => return Ok(None),
            };
            let style = if eq(spelling, b"mysqli_query") {
                Style::Mysqli { mode: true }
            } else if eq(spelling, b"mysqli_prepare") {
                Style::Mysqli { mode: false }
            } else if eq(spelling, b"pg_query") {
                Style::Pg
            } else {
                // In particular, PHP's direct exec() is not a SQL candidate.
                return Ok(None);
            };
            Ok(Some((name, style)))
        }
        _ => Ok(None),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Literal,
    Scalar,
    Dynamic,
    Unknown,
}

fn interpolation_shape(node: Node<'_>, budget: &mut Budget) -> Result<Shape, &'static str> {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        budget.step()?;
        if meaningful(child) && !matches!(child.kind(), "string_content" | "escape_sequence") {
            // The grammar separates interpolated expressions from literal
            // content, including escaped dollars. No string bytes are read.
            return Ok(Shape::Dynamic);
        }
    }
    Ok(Shape::Literal)
}

fn shape(node: Node<'_>, budget: &mut Budget, depth: usize) -> Result<Shape, &'static str> {
    if depth >= MAX_EXPR_DEPTH {
        return Err("PHP query expression nesting exceeds the review limit");
    }
    budget.step()?;
    match node.kind() {
        "string" | "nowdoc" => Ok(Shape::Literal),
        "encapsed_string" => interpolation_shape(node, budget),
        "heredoc" => match node.child_by_field_name("value") {
            Some(body) if body.kind() == "heredoc_body" => interpolation_shape(body, budget),
            None => Ok(Shape::Literal),
            _ => Ok(Shape::Unknown),
        },
        "parenthesized_expression" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                budget.step()?;
                if meaningful(child) {
                    return shape(child, budget, depth + 1);
                }
            }
            Ok(Shape::Unknown)
        }
        "binary_expression"
            if node
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == ".") =>
        {
            let Some((left, right)) = node
                .child_by_field_name("left")
                .zip(node.child_by_field_name("right"))
            else {
                return Ok(Shape::Unknown);
            };
            let left = shape(left, budget, depth + 1)?;
            let right = shape(right, budget, depth + 1)?;
            // PHP's dot operator explicitly concatenates strings. Constant
            // scalar/string pieces alone are not inline dynamic assembly.
            if matches!(left, Shape::Literal | Shape::Scalar)
                && matches!(right, Shape::Literal | Shape::Scalar)
            {
                Ok(Shape::Literal)
            } else {
                Ok(Shape::Dynamic)
            }
        }
        "integer" | "float" | "boolean" | "null" => Ok(Shape::Scalar),
        _ => Ok(Shape::Unknown),
    }
}

enum Query<'tree> {
    Expression(Node<'tree>),
    Unresolved,
    CallableReference,
}

fn argument_value<'tree>(
    argument: Node<'tree>,
    budget: &mut Budget,
) -> Result<Option<Node<'tree>>, &'static str> {
    if argument.child_by_field_name("reference_modifier").is_some() {
        return Ok(None);
    }
    let name = argument.child_by_field_name("name");
    let mut cursor = argument.walk();
    let mut value = None;
    for child in argument.named_children(&mut cursor) {
        budget.step()?;
        if !meaningful(child) || Some(child) == name {
            continue;
        }
        if matches!(child.kind(), "variadic_unpacking" | "argument_placeholder")
            || value.replace(child).is_some()
        {
            return Ok(None);
        }
    }
    Ok(value)
}

fn query_argument<'tree>(
    call: Node<'tree>,
    style: Style,
    source: &[u8],
    budget: &mut Budget,
) -> Result<Query<'tree>, &'static str> {
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return Ok(Query::Unresolved);
    };
    let mut positional = [None; 3];
    let mut count = 0usize;
    let mut query = None;
    let mut connection = false;
    let mut mode = false;
    let mut seen_named = false;
    let mut cursor = arguments.walk();
    for argument in arguments.named_children(&mut cursor) {
        budget.step()?;
        if !meaningful(argument) {
            continue;
        }
        if argument.kind() == "variadic_placeholder" {
            // First-class callable syntax, not an invocation.
            return Ok(Query::CallableReference);
        }
        if argument.kind() != "argument" {
            return Ok(Query::Unresolved);
        }
        let Some(value) = argument_value(argument, budget)? else {
            // An unpacking/placeholder/reference can change argument mapping.
            return Ok(Query::Unresolved);
        };
        if let Some(name) = argument.child_by_field_name("name") {
            seen_named = true;
            // PHP parameter names (unlike function names) are case-sensitive.
            match (style, text(name, source)) {
                (Style::Member { exec: true }, b"statement")
                | (Style::Member { exec: false }, b"query")
                | (Style::Mysqli { .. } | Style::Pg, b"query") => {
                    if query.replace(value).is_some() {
                        return Ok(Query::Unresolved);
                    }
                }
                (Style::Mysqli { .. }, b"mysql") | (Style::Pg, b"connection") => {
                    if connection {
                        return Ok(Query::Unresolved);
                    }
                    connection = true;
                }
                (Style::Mysqli { mode: true }, b"result_mode") => {
                    if mode {
                        return Ok(Query::Unresolved);
                    }
                    mode = true;
                }
                // Member receiver/signature is not resolved. Other named
                // options cannot themselves serve as our candidate query.
                (Style::Member { .. }, _) => {}
                _ => return Ok(Query::Unresolved),
            }
        } else {
            if seen_named {
                return Ok(Query::Unresolved);
            }
            if let Some(slot) = positional.get_mut(count) {
                *slot = Some(value);
            }
            count += 1;
        }
    }

    let mapped = match style {
        Style::Member { .. } => match (count, query) {
            (0, named) => named,
            (_, None) => positional[0],
            (_, Some(_)) => None, // positional and named query conflict
        },
        Style::Mysqli {
            mode: supports_mode,
        } => {
            // Procedural mysqli requires a connection and query. Neither a
            // connection string nor a result-mode option is the SQL argument.
            if count > if supports_mode { 3 } else { 2 } || (mode && count >= 3) {
                None
            } else if let Some(query) = query {
                if (count == 1 && !connection) || (count == 0 && connection) {
                    Some(query)
                } else {
                    None
                }
            } else if count >= 2 && !connection {
                positional[1]
            } else {
                None
            }
        }
        Style::Pg => {
            // One positional argument means query; two mean connection/query.
            // An explicitly named query can accompany at most one connection.
            if let Some(query) = query {
                if count == 0 || (count == 1 && !connection) {
                    Some(query)
                } else {
                    None
                }
            } else if !connection && count == 1 {
                positional[0]
            } else if !connection && count == 2 {
                positional[1]
            } else {
                None
            }
        }
    };

    Ok(mapped.map_or(Query::Unresolved, Query::Expression))
}

pub(super) fn inspect(
    node: Node<'_>,
    source: &[u8],
    budget: &mut Budget,
) -> Result<Option<SqlObservation>, &'static str> {
    let Some((name, style)) = candidate(node, source, budget)? else {
        return Ok(None);
    };
    let expression = match query_argument(node, style, source, budget)? {
        Query::Expression(expression) => shape(expression, budget, 0)?,
        Query::Unresolved => Shape::Unknown,
        Query::CallableReference => return Ok(None),
    };
    let (kind, severity, summary) = match expression {
        Shape::Dynamic => (
            "dynamic-sql-construction",
            "medium",
            "Candidate PHP query argument uses inline string assembly or interpolation. Verify the actual function or receiver and data handling; this is not proof of SQL injection.",
        ),
        Shape::Literal => (
            "literal-query",
            "info",
            "A literal or constant string construction is present in a candidate PHP query argument. Receiver, SQL meaning and parameter binding remain unverified.",
        ),
        Shape::Scalar | Shape::Unknown => (
            "unresolved-query",
            "info",
            "Candidate PHP query expression or argument mapping is unresolved. Function identity, receiver and source data flow require manual review.",
        ),
    };
    let location = name.start_position();
    Ok(Some(SqlObservation {
        line: location.row + 1,
        column: location.column + 1,
        kind,
        severity,
        summary,
    }))
}

#[cfg(test)]
mod tests {
    use super::super::{Language, review};
    use super::*;

    fn kinds(source: &str) -> Vec<&'static str> {
        let result = review(Language::Php, source).unwrap();
        assert_eq!(result.inspected_calls, result.observations.len());
        assert!(result.parse_complete);
        result.observations.into_iter().map(|o| o.kind).collect()
    }

    #[test]
    fn member_query_syntax_constants_and_interpolation() {
        let source = r#"<?php
$pdo->query('SELECT sample');
$pdo->query("SELECT sample");
$pdo->query("SELECT \$literal");
$pdo->query('SELECT ' . 'sample');
$pdo->query('SELECT ' . 1);
$pdo->QUERY("SELECT $sample");
$pdo?->prepare('SELECT ' . $sample);
$pdo->exec(("SELECT " . make_sample()));
$pdo->prepare('SELECT ?');
$statement->execute([$sample]);
$pdo->query($query);
$pdo->query(make_sample());
$pdo->query(1);
$pdo->query(...$args);
"#;
        assert_eq!(
            kinds(source),
            [
                "literal-query",
                "literal-query",
                "literal-query",
                "literal-query",
                "literal-query",
                "dynamic-sql-construction",
                "dynamic-sql-construction",
                "dynamic-sql-construction",
                "literal-query",
                "unresolved-query",
                "unresolved-query",
                "unresolved-query",
                "unresolved-query",
            ]
        );
    }

    #[test]
    fn procedure_argument_mapping_does_not_confuse_connection_or_options() {
        let source = r#"<?php
mysqli_query('connection' . $variable, 'SELECT sample', $mode);
mysqli_query('connection', 'SELECT ' . $sample);
mysqli_prepare($link, $query);
\MYSQLI_PREPARE($link, "SELECT sample");
mysqli_query(mysql: $link, query: "SELECT sample", result_mode: $mode);
mysqli_query($link, query: "SELECT $sample");
mysqli_query(query: "SELECT sample");
mysqli_query($link, ...$args);
mysqli_query($link, "SELECT sample", query: "duplicate");
pg_query('SELECT sample');
pg_query($connection, 'SELECT ' . $sample);
pg_query(query: 'SELECT sample', connection: $connection);
pg_query($connection, query: 'SELECT sample');
pg_query(connection: $connection);
pg_query($connection, 'SELECT sample', $extra);
pg_query(...$args);
$object->query(query: 'SELECT sample');
$object->exec(statement: 'SELECT sample');
$object->prepare('SELECT sample', query: 'duplicate');
"#;
        assert_eq!(
            kinds(source),
            [
                "literal-query",
                "dynamic-sql-construction",
                "unresolved-query",
                "literal-query",
                "literal-query",
                "dynamic-sql-construction",
                "unresolved-query",
                "unresolved-query",
                "unresolved-query",
                "literal-query",
                "dynamic-sql-construction",
                "literal-query",
                "literal-query",
                "unresolved-query",
                "unresolved-query",
                "unresolved-query",
                "literal-query",
                "literal-query",
                "unresolved-query",
            ]
        );
    }

    #[test]
    fn comments_plain_strings_unrelated_functions_and_callable_references_are_not_calls() {
        let source = r#"<?php
// $db->query("SELECT $secret");
# mysqli_query($db, "ignored");
$example = '$db->query("SELECT $secret");';
exec("private harmless placeholder");
\exec("private harmless placeholder");
query('ignored');
Vendor\mysqli_query($db, "ignored");
namespace\pg_query("ignored");
$object->render("ignored");
$object->{$method}('ignored');
$callable = mysqli_query(...);
$method_ref = $db->query(...);
?>
<div>mysqli_query($db, "not PHP")</div>
"#;
        assert!(kinds(source).is_empty());
    }

    #[test]
    fn heredoc_nowdoc_and_locations_without_source_echo() {
        let source = r#"<?php
$privateReceiver->query(<<<QUERY
sample $privateVariable
QUERY
);
$privateReceiver->query(<<<'QUERY'
sample $privateVariable
QUERY
);
$privateReceiver->query(<<<QUERY
sample constant
QUERY
);
\mysqli_query($connection, "PRIVATE-QUERY");
"#;
        let result = review(Language::Php, source).unwrap();
        assert_eq!(
            result
                .observations
                .iter()
                .map(|o| o.kind)
                .collect::<Vec<_>>(),
            [
                "dynamic-sql-construction",
                "literal-query",
                "literal-query",
                "literal-query"
            ]
        );
        assert_eq!(
            (result.observations[0].line, result.observations[0].column),
            (2, 19)
        );
        assert_eq!(
            (result.observations[3].line, result.observations[3].column),
            (14, 2)
        );
        let report = serde_json::to_string(&result).unwrap();
        for secret in [
            "privateReceiver",
            "privateVariable",
            "PRIVATE-QUERY",
            "$connection",
        ] {
            assert!(!report.contains(secret));
        }
    }

    #[test]
    fn deep_candidate_expressions_fail_the_whole_review() {
        let source = format!(
            "<?php\n$db->query({} 'sample' {});\n",
            "(".repeat(MAX_EXPR_DEPTH + 1),
            ")".repeat(MAX_EXPR_DEPTH + 1)
        );
        assert!(review(Language::Php, &source).is_err());
    }
}
