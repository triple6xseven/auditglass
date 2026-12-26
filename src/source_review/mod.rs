//! Bounded, local syntax review for multiple explicitly selected languages.
//! Only candidate SQL-style syntax is observed. No source execution,
//! dependency resolution, dynamic data-flow inference, SQL payloads or
//! declaration of exploitability. Raw query text is never exported.
use crate::sql_review::{self, SqlObservation};
use serde::Serialize;
use std::{
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tree_sitter::{Node, ParseOptions, ParseState, Parser};

mod java;
mod javascript;
mod php;

pub const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;
const MAX_WORK: usize = 1_000_000;
const MAX_OBSERVATIONS: usize = 4096;
const MAX_PARSE_TIME: Duration = Duration::from_secs(3);
// Parser callbacks are a work proxy, not a hard memory limit. Reject
// unusually dense inputs cheaply *before* allocating the syntax tree as well.
const MAX_PARSE_CALLBACKS: usize = 10_000;
const MAX_LEXICAL_UNITS: usize = 250_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Java,
    Php,
}

impl Language {
    pub const ALL: [Self; 6] = [
        Self::Python,
        Self::JavaScript,
        Self::TypeScript,
        Self::Tsx,
        Self::Java,
        Self::Php,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::Java => "java",
            Self::Php => "php",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SourceReview {
    pub schema: u32,
    pub language: Language,
    pub observations: Vec<SqlObservation>,
    pub inspected_calls: usize,
    /// Syntax analysis finished within the bounded budget. This is not
    /// proof of valid runtime behavior, data-flow coverage or safety.
    pub parse_complete: bool,
}

pub(super) struct Budget(usize);
impl Budget {
    pub(super) fn step(&mut self) -> Result<(), &'static str> {
        if self.0 >= MAX_WORK {
            return Err("source review traversal limit exceeded");
        }
        self.0 += 1;
        Ok(())
    }
}

type Inspector =
    for<'tree> fn(Node<'tree>, &[u8], &mut Budget) -> Result<Option<SqlObservation>, &'static str>;

/// Deliberately conservative raw density admission, not a tokenizer.
/// Counts word runs, non-whitespace punctuation and newlines even inside
/// comments/strings. This caps obvious dense inputs before AST allocation;
/// false rejects are explicit and users can select smaller source units.
fn admit_density(source: &[u8]) -> Result<(), &'static str> {
    let mut units = 0usize;
    let mut in_word = false;
    for &byte in source {
        let word = byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || byte >= 128;
        if word {
            if !in_word {
                units += 1;
            }
            in_word = true;
        } else {
            in_word = false;
            if byte == b'\n' || !byte.is_ascii_whitespace() {
                units += 1;
            }
        }
        if units > MAX_LEXICAL_UNITS {
            return Err(
                "source density exceeds the bounded review limit; select a smaller source unit",
            );
        }
    }
    Ok(())
}

pub fn review(language: Language, source: &str) -> Result<SourceReview, &'static str> {
    crate::scope::validate_artifact(source.as_bytes(), MAX_SOURCE_BYTES)?;
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    if source.starts_with('\u{feff}') {
        return Err("multiple leading UTF-8 BOMs");
    }
    admit_density(source.as_bytes())?;
    if language == Language::Python {
        let v = sql_review::review(source)?;
        return Ok(SourceReview {
            schema: 1,
            language,
            observations: v.observations,
            inspected_calls: v.inspected_calls,
            parse_complete: v.parse_complete,
        });
    }

    let (grammar, inspect): (tree_sitter::Language, Inspector) = match language {
        Language::JavaScript => (tree_sitter_javascript::LANGUAGE.into(), javascript::inspect),
        Language::TypeScript => (
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            javascript::inspect,
        ),
        Language::Tsx => (
            tree_sitter_typescript::LANGUAGE_TSX.into(),
            javascript::inspect,
        ),
        Language::Java => (tree_sitter_java::LANGUAGE.into(), java::inspect),
        Language::Php => (tree_sitter_php::LANGUAGE_PHP.into(), php::inspect),
        Language::Python => unreachable!(),
    };
    let mut parser = Parser::new();
    parser
        .set_language(&grammar)
        .map_err(|_| "unable to initialize the selected source parser")?;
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
        .ok_or("source parsing did not complete within its budget")?;
    let root = tree.root_node();
    if root.has_error() {
        return Err("source syntax errors prevent a complete review");
    }

    let mut cursor = root.walk();
    let mut budget = Budget(0);
    let mut observations = Vec::new();
    let mut php_tag = language != Language::Php;
    loop {
        budget.step()?;
        let node = cursor.node();
        if node.kind() == "php_tag" {
            php_tag = true;
        }
        if let Some(observation) = inspect(node, bytes, &mut budget)? {
            if observations.len() >= MAX_OBSERVATIONS {
                return Err("source review observation limit exceeded");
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
                if !php_tag {
                    return Err("PHP source requires an explicit opening PHP tag");
                }
                return Ok(SourceReview {
                    schema: 1,
                    language,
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
    #[test]
    fn dense_valid_syntax_is_rejected_before_parse() {
        let dense = "0;\n".repeat(100_000);
        assert!(dense.len() < MAX_SOURCE_BYTES);
        assert_eq!(
            review(Language::JavaScript, &dense).unwrap_err(),
            "source density exceeds the bounded review limit; select a smaller source unit"
        );
        let sparse = format!("/*{}*/", "x".repeat(MAX_SOURCE_BYTES - 4));
        assert_eq!(
            review(Language::JavaScript, &sparse)
                .unwrap()
                .inspected_calls,
            0
        );
    }
    #[test]
    fn rejects_plain_text_as_php_and_admits_tagged_empty_source() {
        assert!(review(Language::Php, "plain HTML without PHP").is_err());
        assert_eq!(review(Language::Php, "<?php\n").unwrap().inspected_calls, 0);
    }
    #[test]
    fn python_projection_preserves_legacy_result() {
        let source = "cursor.execute('SELECT 1')\n";
        let old = sql_review::review(source).unwrap();
        let new = review(Language::Python, source).unwrap();
        assert_eq!(new.observations, old.observations);
        assert_eq!(new.inspected_calls, old.inspected_calls);
    }
}
