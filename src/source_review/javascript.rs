//! Conservative JavaScript/TypeScript/TSX SQL-style call candidates. The
//! member name is a lexical signal, not receiver/type resolution or proof
//! that the argument is SQL. No literal contents, interpolation values,
//! connection targets, source text or inferred exploitability are emitted.

use super::Budget;
use crate::sql_review::SqlObservation;
use tree_sitter::Node;

const MAX_EXPR_DEPTH: usize = 64;

fn text<'a>(node: Node<'_>, source: &'a [u8]) -> &'a [u8] {
    source.get(node.byte_range()).unwrap_or_default()
}

fn meaningful(node: Node<'_>) -> bool {
    !node.is_extra() && !matches!(node.kind(), "comment" | "html_comment")
}

// Type assertions and parentheses do not by themselves establish a value.
// This handles the transparent AST wrappers common to these grammars and
// charges every examined child. Never descend into the type annotation as
// though it were a runtime expression.
fn peel<'tree>(
    mut node: Node<'tree>,
    budget: &mut Budget,
    mut depth: usize,
) -> Result<(Node<'tree>, usize), &'static str> {
    loop {
        if depth >= MAX_EXPR_DEPTH {
            return Err("query expression nesting exceeds the review limit");
        }
        budget.step()?;
        let kind = node.kind();
        if !matches!(
            kind,
            "parenthesized_expression"
                | "non_null_expression"
                | "as_expression"
                | "satisfies_expression"
                | "type_assertion"
                | "instantiation_expression"
        ) {
            return Ok((node, depth));
        }
        if kind == "instantiation_expression"
            && let Some(function) = node.child_by_field_name("function")
        {
            node = function;
            depth += 1;
            continue;
        }
        let mut cursor = node.walk();
        let mut expression = None;
        for child in node.named_children(&mut cursor) {
            budget.step()?;
            if meaningful(child) && !matches!(child.kind(), "type_arguments" | "type_annotation") {
                expression = Some(child);
                break;
            }
        }
        let Some(child) = expression else {
            return Ok((node, depth));
        };
        node = child;
        depth += 1;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    StringLiteral,
    // Obvious immutable primitive literals may be concatenated with a
    // string literal without implying variable-dependent construction.
    ScalarLiteral,
    DynamicString,
    Unknown,
    Other,
}

fn method_name<'a>(node: Node<'_>, source: &'a [u8]) -> &'a [u8] {
    let value = text(node, source);
    if node.kind() == "string" && value.len() >= 2 {
        let quote = value[0];
        if matches!(quote, b'\'' | b'"') && value[value.len() - 1] == quote {
            // Do not decode escaped/dynamic property keys. Simple quoted
            // ASCII names are sufficient to recognize bracket notation.
            return &value[1..value.len() - 1];
        }
    }
    value
}

fn member<'tree>(
    node: Node<'tree>,
    budget: &mut Budget,
    depth: usize,
) -> Result<Option<(Node<'tree>, Node<'tree>, usize)>, &'static str> {
    let (node, depth) = peel(node, budget, depth)?;
    let property = match node.kind() {
        "member_expression" => node
            .child_by_field_name("property")
            .filter(|p| p.kind() == "property_identifier"),
        "subscript_expression" => node
            .child_by_field_name("index")
            .filter(|p| p.kind() == "string"),
        _ => None,
    };
    Ok(node
        .child_by_field_name("object")
        .zip(property)
        .map(|(object, property)| (object, property, depth)))
}

fn builtin_receiver(
    node: Node<'_>,
    source: &[u8],
    budget: &mut Budget,
    depth: usize,
) -> Result<bool, &'static str> {
    let (node, _) = peel(node, budget, depth)?;
    // Explicit, unrelated global spellings are excluded, e.g. String.raw.
    // This is a conservative lexical filter, not an assertion that those
    // identifiers cannot be shadowed in a real program.
    Ok(node.kind() == "identifier"
        && matches!(
            text(node, source),
            b"String"
                | b"Array"
                | b"Object"
                | b"Math"
                | b"JSON"
                | b"Reflect"
                | b"RegExp"
                | b"Promise"
                | b"Buffer"
                | b"console"
                | b"document"
                | b"window"
                | b"globalThis"
        ))
}

fn shape(
    node: Node<'_>,
    source: &[u8],
    budget: &mut Budget,
    depth: usize,
) -> Result<Shape, &'static str> {
    let (node, depth) = peel(node, budget, depth)?;
    let result = match node.kind() {
        "string" => Shape::StringLiteral,
        "template_string" => {
            let mut cursor = node.walk();
            let mut result = Shape::StringLiteral;
            for child in node.named_children(&mut cursor) {
                budget.step()?;
                if child.kind() == "template_substitution" {
                    result = Shape::DynamicString;
                    break;
                }
            }
            result
        }
        "binary_expression" => {
            let operands = node
                .child_by_field_name("left")
                .zip(node.child_by_field_name("right"));
            if node
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "+")
                && let Some((left, right)) = operands
            {
                match (
                    shape(left, source, budget, depth + 1)?,
                    shape(right, source, budget, depth + 1)?,
                ) {
                    (Shape::StringLiteral, Shape::StringLiteral | Shape::ScalarLiteral)
                    | (Shape::ScalarLiteral, Shape::StringLiteral) => Shape::StringLiteral,
                    (Shape::ScalarLiteral, Shape::ScalarLiteral) => Shape::ScalarLiteral,
                    (Shape::StringLiteral | Shape::DynamicString, _)
                    | (_, Shape::StringLiteral | Shape::DynamicString) => Shape::DynamicString,
                    // Without a syntactically apparent string operand, +
                    // may simply be arithmetic. Do not assert string assembly.
                    _ => Shape::Unknown,
                }
            } else {
                Shape::Unknown
            }
        }
        "call_expression" => {
            if let Some(function) = node.child_by_field_name("function")
                && let Some((object, method, inner_depth)) = member(function, budget, depth + 1)?
                && method_name(method, source) == b"concat"
            {
                // Direct literal-string concat is an evident string assembly
                // shape; an arbitrary object's concat remains unresolved.
                match shape(object, source, budget, inner_depth + 1)? {
                    Shape::DynamicString => Shape::DynamicString,
                    Shape::StringLiteral => {
                        if let Some(args) = node
                            .child_by_field_name("arguments")
                            .filter(|a| a.kind() == "arguments")
                        {
                            let mut cursor = args.walk();
                            let mut result = Shape::StringLiteral;
                            for arg in args.named_children(&mut cursor) {
                                budget.step()?;
                                if meaningful(arg)
                                    && !matches!(
                                        shape(arg, source, budget, depth + 1)?,
                                        Shape::StringLiteral | Shape::ScalarLiteral
                                    )
                                {
                                    result = Shape::DynamicString;
                                    break;
                                }
                            }
                            result
                        } else {
                            Shape::Unknown
                        }
                    }
                    _ => Shape::Unknown,
                }
            } else {
                Shape::Unknown
            }
        }
        "number" | "true" | "false" | "null" => Shape::ScalarLiteral,
        "array" | "object" | "regex" | "function_expression" | "arrow_function" | "class" => {
            Shape::Other
        }
        _ => Shape::Unknown,
    };
    Ok(result)
}

fn first_two<'tree>(
    arguments: Node<'tree>,
    budget: &mut Budget,
) -> Result<(Option<Node<'tree>>, Option<Node<'tree>>), &'static str> {
    if arguments.kind() != "arguments" {
        // A direct tagged template does not have normal positional argument
        // semantics. Some tags bind substitutions; others build strings.
        return Ok((None, None));
    }
    let mut cursor = arguments.walk();
    let mut first = None;
    for arg in arguments.named_children(&mut cursor) {
        budget.step()?;
        if !meaningful(arg) {
            continue;
        }
        if first.is_some() {
            return Ok((first, Some(arg)));
        }
        first = Some(arg);
    }
    Ok((first, None))
}

fn apparent_binding(
    node: Node<'_>,
    source: &[u8],
    budget: &mut Budget,
) -> Result<bool, &'static str> {
    let (node, _) = peel(node, budget, 0)?;
    Ok(match node.kind() {
        "array" | "object" | "member_expression" | "subscript_expression" | "call_expression" => {
            true
        }
        // An identifier may be a values variable, callback, or options;
        // this is only an apparent extra argument, not proven parameterization.
        "identifier" => text(node, source) != b"undefined",
        // Literal callbacks, null, spreads and direct scalar values are not
        // treated as binding evidence by this conservative detector.
        _ => false,
    })
}

pub(super) fn inspect(
    node: Node<'_>,
    source: &[u8],
    budget: &mut Budget,
) -> Result<Option<SqlObservation>, &'static str> {
    if node.kind() != "call_expression" {
        return Ok(None);
    }
    budget.step()?;
    let Some(function) = node.child_by_field_name("function") else {
        return Ok(None);
    };
    let Some((object, method, depth)) = member(function, budget, 0)? else {
        return Ok(None);
    };
    if !matches!(
        method_name(method, source),
        b"query" | b"execute" | b"executeSql" | b"executeSQL" | b"raw"
    ) || builtin_receiver(object, source, budget, depth + 1)?
    {
        return Ok(None);
    }
    let (query, extra) = if let Some(args) = node.child_by_field_name("arguments") {
        first_two(args, budget)?
    } else {
        (None, None)
    };
    let query_shape = match query {
        Some(q) => shape(q, source, budget, 0)?,
        None => Shape::Unknown,
    };
    let binding = if query_shape == Shape::StringLiteral {
        match extra {
            Some(arg) => apparent_binding(arg, source, budget)?,
            None => false,
        }
    } else {
        false
    };
    let (kind, severity, summary) = match query_shape {
        Shape::DynamicString => (
            "dynamic-sql-construction",
            "medium",
            "A SQL-style member call has an apparent inline string assembly or interpolation. Verify the receiver, data flow and binding contract; this does not establish injection.",
        ),
        Shape::StringLiteral if binding => (
            "literal-bound-parameters",
            "info",
            "A literal string query argument has a separate apparent binding argument. The extra argument could instead be options or a callback; verify the receiver and driver signature.",
        ),
        Shape::StringLiteral => (
            "literal-query",
            "info",
            "A SQL-style member call has a literal string query argument with no recognized separate binding argument. SQL semantics and receiver remain unverified.",
        ),
        Shape::Unknown | Shape::Other | Shape::ScalarLiteral => (
            "unresolved-query",
            "info",
            "A SQL-style member call has an unresolved query expression or argument mapping. Review source data flow and receiver manually.",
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

    fn kinds(language: Language, source: &str) -> Vec<&'static str> {
        let report = review(language, source).unwrap();
        assert!(report.parse_complete);
        assert_eq!(report.inspected_calls, report.observations.len());
        report.observations.into_iter().map(|o| o.kind).collect()
    }

    #[test]
    fn direct_calls_classify_syntax_without_receiver_or_binding_claim() {
        let source = r#"
            db.query('sample', [value]);
            db.execute("sample");
            db.executeSql(`sample`);
            db.raw(`sample ${value}`);
            db.query('sample ' + value);
            db.query('constant' + ' sample');
            db.query('sample' + 1, values);
            db.query(statement);
            db.query(a + b);
            db['query']('sample', { values });
            await client?.query?.('sample', params);
        "#;
        let expected = [
            "literal-bound-parameters",
            "literal-query",
            "literal-query",
            "dynamic-sql-construction",
            "dynamic-sql-construction",
            "literal-query",
            "literal-bound-parameters",
            "unresolved-query",
            "unresolved-query",
            "literal-bound-parameters",
            "literal-bound-parameters",
        ];
        for language in [Language::JavaScript, Language::TypeScript, Language::Tsx] {
            assert_eq!(kinds(language, source), expected);
        }
    }

    #[test]
    fn ordinary_names_comments_and_strings_are_not_sql_candidates() {
        let source = r#"
            // db.query('not a call' + source)
            const example = "db.execute('not a call')";
            const template = `db.query('not a call')`;
            document.querySelector('.item');
            query('bare');
            console.log('message');
            String.raw`ordinary ${input}`;
            const obj = { query() { return 'sample'; } };
            db[method](statement);
        "#;
        assert!(kinds(Language::JavaScript, source).is_empty());
    }

    #[test]
    fn direct_callbacks_and_spread_arguments_do_not_imply_bindings() {
        let source = r#"
            db.query('sample', response => response);
            db.query('sample', function() { return 1; });
            db.query('sample', null);
            db.query('sample', undefined);
            db.query('sample', ...args);
            db.query(...args);
            db.query`tagged ${value}`;
            db.query('sample'.concat(value));
            db.query('sample'.concat(' constant'));
            db.query(variable.concat(value));
        "#;
        assert_eq!(
            kinds(Language::JavaScript, source),
            [
                "literal-query",
                "literal-query",
                "literal-query",
                "literal-query",
                "literal-query",
                "unresolved-query",
                "unresolved-query",
                "dynamic-sql-construction",
                "literal-query",
                "unresolved-query"
            ]
        );
    }

    #[test]
    fn typescript_and_tsx_wrappers_do_not_hide_runtime_string_shape() {
        let source = r#"
            db.query<string>((('sample' + value) as string), [value]);
            db.query((`sample` satisfies string), values!);
            (db.query as any)('sample');
            db.query(<string>('sample' + value));
        "#;
        assert_eq!(
            kinds(Language::TypeScript, source),
            [
                "dynamic-sql-construction",
                "literal-bound-parameters",
                "literal-query",
                "dynamic-sql-construction"
            ]
        );
        let tsx = r#"const view = <section>{db.query<string>(`sample ${value}`)}</section>;"#;
        assert_eq!(kinds(Language::Tsx, tsx), ["dynamic-sql-construction"]);
    }

    #[test]
    fn positions_reveal_no_source_text_and_budgets_fail_closed() {
        let report = review(
            Language::JavaScript,
            "const é = 1; db.query('PRIVATE_MARKER' + value);\n",
        )
        .unwrap();
        let first = &report.observations[0];
        assert_eq!((first.line, first.column), (1, 18));
        assert_eq!(first.severity, "medium");
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains("PRIVATE_MARKER")
        );
        assert!(review(Language::JavaScript, "db.query(").is_err());
        let nested = format!("db.query({}x{});", "(".repeat(65), ")".repeat(65));
        assert!(review(Language::JavaScript, &nested).is_err());
    }
}
