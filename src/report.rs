//! Offline rendering of sanitized findings, never HTTP capture data.
//!
//! Every renderer preserves the supplied evidence order. Validation/redaction of
//! evidence is an input contract: these escape functions prevent output injection,
//! not the disclosure of a secret deliberately placed in a finding by a caller.

use crate::Report;
use std::fmt::Write as _;

// One display record always stays on one logical line. Make ANSI, bidirectional
// formatting and invisible delimiter characters visible rather than deleting them.
fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control()
            || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        {
            write!(out, "\\u{{{:04x}}}", c as u32).unwrap();
        } else {
            out.push(c);
        }
    }
    out
}

/// Dynamic text is confined to indented CommonMark code blocks; user-controlled
/// links, HTML, headings and code fences therefore remain literal evidence.
pub fn markdown(report: &Report) -> String {
    let mut out = format!(
        "# AuditGlass report\n\n    Schema: {}\n    Case: {}\n",
        report.schema,
        visible(&report.case_id)
    );
    writeln!(out, "\n## Findings ({})\n", report.findings.len()).unwrap();
    for f in &report.findings {
        writeln!(
            out,
            "    [{}] {}: {}\n    {}\n",
            visible(&f.severity.to_string()),
            visible(f.id),
            visible(f.title),
            visible(&f.detail)
        )
        .unwrap();
    }
    writeln!(out, "## Indicators ({})\n", report.indicators.len()).unwrap();
    for indicator in &report.indicators {
        writeln!(out, "    {}", visible(indicator)).unwrap();
    }
    out
}

fn escaped(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in visible(s).chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Standalone, inert HTML with no external resources, scripts or dynamic URLs.
pub fn html(report: &Report) -> String {
    let mut out = String::from(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'"><meta name="viewport" content="width=device-width, initial-scale=1"><title>AuditGlass report</title></head><body><main><h1>AuditGlass report</h1>
"#,
    );
    writeln!(
        out,
        "<p>Case: <code>{}</code> · Schema: {}</p>",
        escaped(&report.case_id),
        report.schema
    )
    .unwrap();
    writeln!(out, "<h2>Findings ({})</h2><table><thead><tr><th>Rule</th><th>Severity</th><th>Finding</th><th>Detail</th></tr></thead><tbody>", report.findings.len()).unwrap();
    for f in &report.findings {
        writeln!(
            out,
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escaped(f.id),
            escaped(&f.severity.to_string()),
            escaped(f.title),
            escaped(&f.detail)
        )
        .unwrap();
    }
    writeln!(
        out,
        "</tbody></table><h2>Indicators ({})</h2><ul>",
        report.indicators.len()
    )
    .unwrap();
    for indicator in &report.indicators {
        writeln!(out, "<li><code>{}</code></li>", escaped(indicator)).unwrap();
    }
    out.push_str("</ul></main></body></html>\n");
    out
}

fn csv_cell(out: &mut String, input: &str) {
    out.push('"');
    // CSV quoting alone is not protection: spreadsheets may execute quoted
    // formulas. The apostrophe intentionally changes formula-like display cells;
    // JSON is preferred for lossless machine exchange.
    if matches!(
        input.trim_start().chars().next(),
        Some('=' | '+' | '-' | '@' | '＝' | '＋' | '－' | '＠')
    ) {
        out.push('\'');
    }
    for c in visible(input).chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
}

fn row(out: &mut String, cells: [&str; 8]) {
    for (i, cell) in cells.into_iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        csv_cell(out, cell);
    }
    out.push_str("\r\n");
}

/// Spreadsheet-oriented export: one case row followed by finding/indicator rows.
/// Eight quoted UTF-8 fields on every line, CRLF and RFC 4180 quote doubling.
pub fn csv(report: &Report) -> String {
    let mut out = String::new();
    let schema = report.schema.to_string();
    row(
        &mut out,
        [
            "kind",
            "schema",
            "case_id",
            "rule_id",
            "severity",
            "title",
            "detail",
            "indicator",
        ],
    );
    row(
        &mut out,
        ["case", &schema, &report.case_id, "", "", "", "", ""],
    );
    for f in &report.findings {
        row(
            &mut out,
            [
                "finding",
                &schema,
                &report.case_id,
                f.id,
                &f.severity.to_string(),
                f.title,
                &f.detail,
                "",
            ],
        );
    }
    for indicator in &report.indicators {
        row(
            &mut out,
            [
                "indicator",
                &schema,
                &report.case_id,
                "",
                "",
                "",
                "",
                indicator,
            ],
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Report {
        Report {
            schema: 1,
            case_id: "case-A".into(),
            findings: vec![crate::Finding {
                id: "x",
                severity: crate::Severity::Info,
                title: "Test",
                detail: "résumé".into(),
            }],
            indicators: vec!["domain:example.test".into()],
        }
    }

    #[test]
    fn html_is_inert_even_when_model_contains_markup() {
        let mut r = fixture();
        r.case_id = "</code><img src=x>".into();
        r.findings[0].detail = "<script>alert('&')</script>".into();
        r.indicators[0] = "\" onclick=\"bad".into();
        let text = html(&r);
        assert!(text.contains("default-src 'none'"));
        assert!(!text.contains("<img") && !text.contains("<script"));
        assert!(text.contains("&lt;script&gt;") && text.contains("&#39;&amp;&#39;"));
        assert!(text.contains("&quot; onclick=&quot;bad"));
    }
    #[test]
    fn markdown_cannot_unindent_or_end_a_fence() {
        let mut r = fixture();
        r.findings[0].detail = "\n\n```\r# injected\n![image](https://example.test/)".into();
        let text = markdown(&r);
        assert!(
            text.lines()
                .any(|line| line.starts_with("    \\u{000a}\\u{000a}```"))
        );
        assert!(
            !text
                .lines()
                .any(|line| line.starts_with("# injected") || line.starts_with("![image]"))
        );
        assert!(text.lines().all(|line| !line.contains('\r')));
    }
    #[test]
    fn csv_escapes_formula_separator_quotes_newlines_and_bidi() {
        for v in ["=1", "+1", "-1", "@x", "   =1", "\t@x", "＝1"] {
            let mut cell = String::new();
            csv_cell(&mut cell, v);
            assert!(cell.starts_with("\"'"), "{cell}");
        }
        let mut r = fixture();
        r.findings[0].detail = "text, \"q\"\r\nnext\u{202e}END".into();
        let text = csv(&r);
        assert!(text.contains("\"text, \"\"q\"\"\\u{000d}\\u{000a}next\\u{202e}END\""));
        assert_eq!(text.matches("\r\n").count(), 4);
    }
    #[test]
    fn reproducible_and_empty_cases_identifiable() {
        let mut r = fixture();
        for render in [markdown, html, csv] {
            assert_eq!(render(&r), render(&r));
            assert!(render(&r).contains("résumé") && render(&r).contains("domain:example.test"));
        }
        r.findings.clear();
        r.indicators.clear();
        assert_eq!(csv(&r).lines().count(), 2);
        assert!(markdown(&r).contains("Findings (0)") && html(&r).contains("Indicators (0)"));
    }
}
