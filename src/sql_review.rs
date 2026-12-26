//! Bounded, syntax-tree-based review of explicitly supplied Python source.
//!
//! Calls to attributes named execute/executemany are *candidate* SQL sites,
//! not proof of receiver type, tainted data flow, valid SQL or exploitability.
//! No imports, source execution, dynamic requests, source snippets or payloads.

use serde::Serialize;
use std::{
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tree_sitter::{Node, ParseOptions, ParseState, Parser};

const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;
const MAX_WORK: usize = 1_000_000;
const MAX_OBSERVATIONS: usize = 4096;
const MAX_EXPR_DEPTH: usize = 64;
const MAX_PARSE_TIME: Duration = Duration::from_secs(3);
const MAX_PARSE_CALLBACKS: usize = 200_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SqlObservation {
    /// One-based line and UTF-8 byte column of the candidate method name.
    pub line: usize,
    pub column: usize,
    pub kind: &'static str,
    pub severity: &'static str,
    pub summary: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SqlReview {
    pub schema: u32,
    pub observations: Vec<SqlObservation>,
    pub inspected_calls: usize,
    /// True means this bounded syntax review completed; not Python runtime
    /// validity, data-flow completeness, or a security certification.
    pub parse_complete: bool,
}

struct Budget(usize);
impl Budget {
    fn step(&mut self) -> Result<(), &'static str> {
        if self.0 == MAX_WORK {
            return Err("Python syntax review exceeds the traversal limit");
        }
        self.0 += 1;
        Ok(())
    }
}

fn text<'a>(node: Node<'_>, source: &'a [u8]) -> &'a [u8] {
    source.get(node.byte_range()).unwrap_or_default()
}

fn meaningful(node: Node<'_>) -> bool {
    !node.is_extra() && node.kind() != "comment"
}

fn unwrap_parens<'tree>(
    mut node: Node<'tree>,
    budget: &mut Budget,
) -> Result<Node<'tree>, &'static str> {
    for _ in 0..MAX_EXPR_DEPTH {
        budget.step()?;
        if node.kind() != "parenthesized_expression" {
            return Ok(node);
        }
        let mut cursor = node.walk();
        let Some(child) = node.named_children(&mut cursor).find(|n| meaningful(*n)) else {
            return Ok(node);
        };
        node = child;
    }
    Err("query expression nesting exceeds the review limit")
}

fn attr_name<'tree>(
    function: Node<'tree>,
    budget: &mut Budget,
) -> Result<Option<(Node<'tree>, Node<'tree>)>, &'static str> {
    let function = unwrap_parens(function, budget)?;
    if function.kind() != "attribute" {
        return Ok(None);
    }
    Ok(function
        .child_by_field_name("object")
        .zip(function.child_by_field_name("attribute")))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Literal,
    Dynamic,
    Unknown,
    Other,
}

/// Recognize only local syntax patterns. In particular, do not inspect the
/// literal text for SQL, interpolate values or resolve variables/functions.
fn expression_shape(
    node: Node<'_>,
    source: &[u8],
    budget: &mut Budget,
    depth: usize,
) -> Result<Shape, &'static str> {
    if depth >= MAX_EXPR_DEPTH {
        return Err("query expression nesting exceeds the review limit");
    }
    let node = unwrap_parens(node, budget)?;
    let shape = match node.kind() {
        "string" => {
            let mut cursor = node.walk();
            let mut interpolation = false;
            for child in node.named_children(&mut cursor) {
                budget.step()?;
                if child.kind() == "interpolation" {
                    interpolation = true;
                    break;
                }
            }
            if interpolation {
                Shape::Dynamic
            } else {
                Shape::Literal
            }
        }
        // Adjacent literals are constant unless one of them interpolates.
        "concatenated_string" => {
            let mut cursor = node.walk();
            let mut shape = Shape::Literal;
            for child in node.named_children(&mut cursor).filter(|n| meaningful(*n)) {
                budget.step()?;
                match expression_shape(child, source, budget, depth + 1)? {
                    Shape::Dynamic => {
                        shape = Shape::Dynamic;
                        break;
                    }
                    Shape::Literal => {}
                    Shape::Unknown | Shape::Other => shape = Shape::Unknown,
                }
            }
            shape
        }
        "binary_operator" => {
            let operands = node
                .child_by_field_name("left")
                .zip(node.child_by_field_name("right"))
                .zip(node.child_by_field_name("operator"));
            if let Some(((left, right), operator)) = operands {
                match operator.kind() {
                    "+" => {
                        let lhs = expression_shape(left, source, budget, depth + 1)?;
                        let rhs = expression_shape(right, source, budget, depth + 1)?;
                        match (lhs, rhs) {
                            (Shape::Literal, Shape::Literal) => Shape::Literal,
                            // Obvious non-string operands are not evidence of
                            // SQL concatenation. Ambiguous variables remain a
                            // candidate assembly pattern, not a vulnerability.
                            (Shape::Other, Shape::Other) => Shape::Unknown,
                            _ => Shape::Dynamic,
                        }
                    }
                    "%" => match expression_shape(left, source, budget, depth + 1)? {
                        Shape::Other => Shape::Unknown,
                        _ => Shape::Dynamic,
                    },
                    _ => Shape::Unknown,
                }
            } else {
                Shape::Unknown
            }
        }
        "call" => {
            if let Some(function) = node.child_by_field_name("function") {
                if let Some((receiver, method)) = attr_name(function, budget)? {
                    if matches!(text(method, source), b"format" | b"format_map") {
                        match expression_shape(receiver, source, budget, depth + 1)? {
                            Shape::Other => Shape::Unknown,
                            _ => Shape::Dynamic,
                        }
                    } else {
                        Shape::Unknown
                    }
                } else {
                    Shape::Unknown
                }
            } else {
                Shape::Unknown
            }
        }
        "integer"
        | "float"
        | "true"
        | "false"
        | "none"
        | "list"
        | "tuple"
        | "dictionary"
        | "set"
        | "list_comprehension"
        | "dictionary_comprehension"
        | "set_comprehension"
        | "generator_expression" => Shape::Other,
        _ => Shape::Unknown,
    };
    Ok(shape)
}

fn binding_value(node: Node<'_>, budget: &mut Budget) -> Result<bool, &'static str> {
    let n = unwrap_parens(node, budget)?;
    Ok(!matches!(
        n.kind(),
        "none" | "list_splat" | "dictionary_splat"
    ))
}

/// Identify a first positional or conventional named query argument and the
/// presence of a separate possible binding argument. If splats/duplicate
/// query forms prevent identification, refuse to bless the call.
fn query_and_binding<'tree>(
    call: Node<'tree>,
    source: &[u8],
    budget: &mut Budget,
) -> Result<(Option<Node<'tree>>, bool), &'static str> {
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return Ok((None, false));
    };
    if arguments.kind() != "argument_list" {
        return Ok((None, false));
    }
    let mut positional_query = None;
    let mut named_query = None;
    let mut positional_count = 0usize;
    let mut binding = false;
    let mut ambiguous_query = false;
    let mut cursor = arguments.walk();
    for arg in arguments.named_children(&mut cursor) {
        budget.step()?;
        if !meaningful(arg) {
            continue;
        }
        match arg.kind() {
            "keyword_argument" => {
                if let Some((key, value)) = arg
                    .child_by_field_name("name")
                    .zip(arg.child_by_field_name("value"))
                {
                    match text(key, source) {
                        b"query" | b"sql" | b"operation" | b"statement" => {
                            if named_query.replace(value).is_some() {
                                ambiguous_query = true;
                            }
                        }
                        b"parameters" | b"params" | b"vars" | b"bindings"
                        | b"seq_of_parameters" => {
                            binding |= binding_value(value, budget)?;
                        }
                        _ => {}
                    }
                }
            }
            "list_splat" | "dictionary_splat" => {
                // A leading splat may supply the query or change argument
                // mapping, even if a literal-looking argument follows it.
                if positional_count == 0 {
                    ambiguous_query = true;
                }
            }
            _ => {
                if positional_count == 0 {
                    positional_query = Some(arg);
                } else if positional_count == 1 {
                    binding |= binding_value(arg, budget)?;
                }
                positional_count += 1;
            }
        }
    }
    if ambiguous_query || (positional_query.is_some() && named_query.is_some()) {
        Ok((None, false))
    } else {
        Ok((positional_query.or(named_query), binding))
    }
}

fn inspect_call(
    call: Node<'_>,
    source: &[u8],
    budget: &mut Budget,
) -> Result<Option<SqlObservation>, &'static str> {
    let Some(function) = call.child_by_field_name("function") else {
        return Ok(None);
    };
    let Some((_, method)) = attr_name(function, budget)? else {
        return Ok(None);
    };
    if !matches!(text(method, source), b"execute" | b"executemany") {
        return Ok(None);
    }
    let (query, binding) = query_and_binding(call, source, budget)?;
    let shape = match query {
        Some(query) => expression_shape(query, source, budget, 0)?,
        None => Shape::Unknown,
    };
    let (kind, severity, summary) = match shape {
        Shape::Dynamic => (
            "dynamic-sql-construction",
            "medium",
            "Possible SQL call has inline string assembly or formatting. Confirm the receiver, data flow and driver parameterization; this is not proof of SQL injection.",
        ),
        Shape::Literal if binding => (
            "literal-bound-parameters",
            "info",
            "Literal argument plus a separate apparent binding argument. Verify the driver signature and placeholders; this does not establish safety.",
        ),
        Shape::Literal => (
            "literal-query",
            "info",
            "Literal argument with no recognized separate binding argument. No inline interpolation was detected; receiver and SQL semantics remain unverified.",
        ),
        Shape::Unknown | Shape::Other => (
            "unresolved-query",
            "info",
            "Candidate method call has an unresolved query expression or argument mapping. Review source data flow and the receiver manually.",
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

/// Run a bounded, conservative syntax review. A parser error, cancellation,
/// or traversal/observation limit discards the entire partial result so it
/// cannot be mistaken for a clean review.
pub fn review(source: &str) -> Result<SqlReview, &'static str> {
    crate::scope::validate_artifact(source.as_bytes(), MAX_SOURCE_BYTES)?;
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .map_err(|_| "unable to initialize the Python parser")?;
    let started = Instant::now();
    let mut callbacks = 0usize;
    let mut progress = |_: &ParseState| {
        callbacks += 1;
        if callbacks >= MAX_PARSE_CALLBACKS || started.elapsed() > MAX_PARSE_TIME {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let bytes = source.as_bytes();
    let tree = parser
        .parse_with_options(
            &mut |offset, _| bytes.get(offset..).unwrap_or_default(),
            None,
            Some(ParseOptions::new().progress_callback(&mut progress)),
        )
        .ok_or("Python parsing did not complete within its budget")?;
    let root = tree.root_node();
    if root.has_error() {
        return Err("Python syntax errors prevent a complete review");
    }

    // A tree cursor performs iterative depth-first traversal without an
    // unbounded recursion stack or a second full collection of syntax nodes.
    let mut cursor = root.walk();
    let mut budget = Budget(0);
    let mut observations = Vec::new();
    loop {
        budget.step()?;
        let node = cursor.node();
        if node.kind() == "call"
            && let Some(observation) = inspect_call(node, bytes, &mut budget)?
        {
            if observations.len() == MAX_OBSERVATIONS {
                return Err("Python review exceeds the observation limit");
            }
            observations.push(observation);
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return Ok(SqlReview {
                    schema: 1,
                    inspected_calls: observations.len(),
                    observations,
                    parse_complete: true,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn kinds(source: &str) -> Vec<&'static str> {
        let reviewed = review(source).unwrap();
        assert_eq!(reviewed.inspected_calls, reviewed.observations.len());
        assert!(reviewed.parse_complete);
        reviewed.observations.into_iter().map(|o| o.kind).collect()
    }

    #[test]
    fn inline_dynamic_patterns_and_literal_bindings_are_distinguished() {
        let src = r#"
cursor.execute(f"SELECT placeholder {value}")
cursor.execute("SELECT " + value)
cursor.execute("SELECT %s" % value)
cursor.execute("SELECT {}".format(value))
cursor.execute("SELECT {}".format_map(values))
cursor.executemany("SELECT ?", rows)
cursor.execute("SELECT ?", (value,))
cursor.execute(query="SELECT ?", params=rows)
cursor.execute("SELECT " "?", (value,))
cursor.execute("SELECT " + "?", (value,))
cursor.execute("SELECT " f"{value}")
"#;
        assert_eq!(
            kinds(src),
            [
                "dynamic-sql-construction",
                "dynamic-sql-construction",
                "dynamic-sql-construction",
                "dynamic-sql-construction",
                "dynamic-sql-construction",
                "literal-bound-parameters",
                "literal-bound-parameters",
                "literal-bound-parameters",
                "literal-bound-parameters",
                "literal-bound-parameters",
                "dynamic-sql-construction",
            ]
        );
    }

    #[test]
    fn unknown_and_unrelated_calls_do_not_invent_safety() {
        let src = r#"
# cursor.execute(f"SECRET {input}")
example_text = 'cursor.execute(f"fake {value}")'
def foo():
    """cursor.execute("fake", args)"""
    execute(query)
    other.render(query)
    other.execute_async(query)
    cursor.execute(query)
    cursor.execute(build_query())
    cursor.execute(*args)
    cursor.execute("constant")
    cursor.execute("constant", timeout=5)
    cursor.execute("constant", None)
    worker.execute(123)
    cursor.execute(query=make_query(), params=rows)
    cursor.execute("first", operation="second")
"#;
        assert_eq!(
            kinds(src),
            [
                "unresolved-query",
                "unresolved-query",
                "unresolved-query",
                "literal-query",
                "literal-query",
                "literal-query",
                "unresolved-query",
                "unresolved-query",
                "unresolved-query",
            ]
        );
    }

    #[test]
    fn nested_and_multiline_queries_use_actual_ast_locations() {
        let src = "cursor.execute(\n    # comment\n    (f\"sample {value}\"),\n)\n(cursor.execute)(\"sample\", args)\n";
        let result = review(src).unwrap();
        assert_eq!(result.observations.len(), 2);
        assert_eq!(
            (result.observations[0].line, result.observations[0].column),
            (1, 8)
        );
        assert_eq!(
            (result.observations[1].line, result.observations[1].column),
            (5, 9)
        );
        assert_eq!(result.observations[1].kind, "literal-bound-parameters");
        assert_eq!(
            kinds("c.execute(f'literal {{braces}}', values)"),
            ["literal-bound-parameters"]
        );
    }

    #[test]
    fn no_source_echo_and_no_false_clean_for_parse_failures() {
        let reviewed =
            review("privateReceiver.execute(f'PRIVATE-QUERY {privateVariable}')").unwrap();
        let encoded = serde_json::to_string(&reviewed).unwrap();
        for token in ["privateReceiver", "PRIVATE-QUERY", "privateVariable"] {
            assert!(!encoded.contains(token));
            assert!(!format!("{reviewed:?}").contains(token));
        }
        let error = review("cursor.execute(\"SECRET\"").unwrap_err();
        assert!(!error.contains("SECRET"));
        assert!(review("bad\0source").is_err());
        assert!(review(&"x".repeat(MAX_SOURCE_BYTES + 1)).is_err());
    }

    #[test]
    fn observation_cap_refuses_partial_results() {
        let sample = "cursor.execute(query)\n".repeat(MAX_OBSERVATIONS + 1);
        assert!(review(&sample).is_err());
        let complete = review(&"cursor.execute(query)\n".repeat(MAX_OBSERVATIONS)).unwrap();
        assert_eq!(complete.observations.len(), MAX_OBSERVATIONS);
        let mut budget = Budget(MAX_WORK);
        assert!(budget.step().is_err());
    }
}
