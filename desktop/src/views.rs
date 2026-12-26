//! Read-only rendering for completed operations. This view does not own
//! artifact contents, launch tools, open links, or perform I/O.

use crate::{model::ResultData, theme::Palette};
use auditglass::{Report, Severity, compare::Comparison, receipt::Receipt};
use eframe::egui::{
    Align, Color32, Frame, Label, Layout, RichText, ScrollArea, Sense, Stroke, Ui, vec2,
};

/// Render sanitized results. The outer dashboard owns its primary scroll area.
pub fn show(ui: &mut Ui, result: &ResultData, palette: Palette) {
    let p = &palette;
    match result {
        ResultData::Audit(report) => audit(ui, report, p),
        ResultData::Comparison(comparison) => compare(ui, comparison, p),
        ResultData::Receipt(receipt) => receipt_view(ui, receipt, p),
        ResultData::Verified(matches) => verification(ui, *matches, p),
        ResultData::Exported => {
            header(ui, "LOCAL OUTPUT", "Export completed", None, p);
            panel(ui, p, |ui| {
                text(ui, "The requested result was exported.", 16.0, p.text, true);
                text(
                    ui,
                    "Review the exported file before sharing it with another person.",
                    14.0,
                    p.muted,
                    false,
                );
            });
        }
    }
}

fn text(ui: &mut Ui, value: impl Into<String>, size: f32, color: Color32, strong: bool) {
    let rich = RichText::new(value).size(size).color(color);
    ui.add(Label::new(if strong { rich.strong() } else { rich }).wrap());
}

fn panel(ui: &mut Ui, p: &Palette, contents: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.line))
        .corner_radius(10)
        .inner_margin(14)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width().max(0.0));
            contents(ui);
        });
}

fn header(ui: &mut Ui, eyebrow: &str, title: &str, case: Option<&str>, p: &Palette) {
    text(ui, eyebrow, 12.0, p.accent2, true);
    ui.add_space(2.0);
    text(ui, title, 26.0, p.text, true);
    if let Some(case) = case {
        ui.horizontal_wrapped(|ui| {
            text(ui, "Case", 13.0, p.muted, false);
            ui.add(Label::new(RichText::new(case).monospace().color(p.text)).wrap());
        });
    }
    ui.add_space(12.0);
}

fn section(ui: &mut Ui, title: &str, subtitle: &str, p: &Palette) {
    text(ui, title, 18.0, p.text, true);
    text(ui, subtitle, 13.0, p.muted, false);
    ui.add_space(5.0);
}

/// Color is a secondary cue only. All severities always have a written label,
/// and the marker color never carries the numerical or textual information.
fn severity_color(s: Severity, p: &Palette) -> Color32 {
    match s {
        Severity::High => Color32::from_rgb(227, 108, 121),
        Severity::Medium => Color32::from_rgb(220, 166, 70),
        Severity::Low => p.accent2,
        Severity::Info => p.muted,
    }
}

fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::Info => "Info",
    }
}

fn dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(8.0, 8.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}

struct Stat<'a> {
    label: &'a str,
    value: usize,
    marker: Color32,
}

fn stats(ui: &mut Ui, values: &[Stat<'_>], p: &Palette) {
    let width = ui.available_width();
    let max_columns = if width >= 640.0 {
        4
    } else if width >= 315.0 {
        2
    } else {
        1
    };
    for row in values.chunks(max_columns) {
        ui.columns(row.len(), |columns| {
            for (ui, value) in columns.iter_mut().zip(row) {
                panel(ui, p, |ui| {
                    ui.set_min_height(59.0);
                    ui.horizontal_wrapped(|ui| {
                        dot(ui, value.marker);
                        text(ui, value.label, 12.5, p.text, true);
                    });
                    text(ui, value.value.to_string(), 27.0, p.text, true);
                });
            }
        });
        ui.add_space(4.0);
    }
}

fn note(ui: &mut Ui, title: &str, detail: &str, p: &Palette) {
    panel(ui, p, |ui| {
        text(ui, title, 14.0, p.accent2, true);
        text(ui, detail, 14.0, p.text, false);
    });
}

fn audit(ui: &mut Ui, report: &Report, p: &Palette) {
    header(
        ui,
        "LOCAL EVIDENCE  /  AUDIT",
        "Audit results",
        Some(&report.case_id),
        p,
    );
    let mut counts = [0usize; 4];
    for finding in &report.findings {
        counts[match finding.severity {
            Severity::High => 0,
            Severity::Medium => 1,
            Severity::Low => 2,
            Severity::Info => 3,
        }] += 1;
    }
    stats(
        ui,
        &[
            Stat {
                label: "High",
                value: counts[0],
                marker: severity_color(Severity::High, p),
            },
            Stat {
                label: "Medium",
                value: counts[1],
                marker: severity_color(Severity::Medium, p),
            },
            Stat {
                label: "Low",
                value: counts[2],
                marker: severity_color(Severity::Low, p),
            },
            Stat {
                label: "Info",
                value: counts[3],
                marker: severity_color(Severity::Info, p),
            },
        ],
        p,
    );
    ui.add_space(8.0);
    if report.findings.is_empty() {
        note(
            ui,
            "No findings observed",
            "None of the applied checks produced a finding. This is not proof of security; coverage is limited to the supplied evidence.",
            p,
        );
    } else {
        section(
            ui,
            "Findings",
            "Repeatable observations and rule identifiers, not a proof of compromise.",
            p,
        );
        for finding in &report.findings {
            panel(ui, p, |ui| {
                ui.horizontal_wrapped(|ui| {
                    dot(ui, severity_color(finding.severity, p));
                    text(ui, severity_label(finding.severity), 13.0, p.text, true);
                    ui.add(
                        Label::new(
                            RichText::new(finding.id)
                                .monospace()
                                .size(12.0)
                                .color(p.muted),
                        )
                        .wrap(),
                    );
                });
                ui.add_space(2.0);
                text(ui, finding.title, 16.0, p.text, true);
                text(ui, finding.detail.as_str(), 14.0, p.text, false);
            });
            ui.add_space(4.0);
        }
    }

    ui.add_space(14.0);
    section(
        ui,
        "Indicators",
        "Normalized values supplied by the operator. Their presence does not establish malicious activity.",
        p,
    );
    panel(ui, p, |ui| {
        text(
            ui,
            format!("{} unique record(s)", report.indicators.len()),
            14.0,
            p.text,
            true,
        );
        if report.indicators.is_empty() {
            text(ui, "No indicators in this result.", 13.0, p.muted, false);
        } else {
            indicator_viewport(ui, &report.indicators, p);
        }
    });
    ui.add_space(8.0);
}

// egui computes a visible row range, so even 100,000+ indicators
// produce only viewport-sized label allocation each frame. Returning the
// actual number of laid-out rows also gives the headless test a performance
// witness independent of the number of shapes the renderer eventually clips.
fn indicator_viewport(ui: &mut Ui, indicators: &[String], p: &Palette) -> usize {
    ScrollArea::vertical()
        .id_salt("auditglass-indicator-viewport")
        .auto_shrink([false, true])
        .max_height(256.0)
        .show_rows(ui, 24.0, indicators.len(), |ui, rows| {
            let laid_out = rows.len();
            for index in rows {
                let value = indicators[index].as_str();
                // Single fixed-height line. A manually hovered row can reveal
                // a long value; this is never automatically copied.
                ui.allocate_ui_with_layout(
                    vec2(ui.available_width(), 24.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        // Label supplies its own full-text tooltip only when
                        // the single-line value is truncated.
                        ui.add(
                            Label::new(RichText::new(value).monospace().size(13.0).color(p.text))
                                .truncate()
                                .selectable(false),
                        );
                    },
                );
            }
            laid_out
        })
        .inner
}

fn compare(ui: &mut Ui, comparison: &Comparison, p: &Palette) {
    header(
        ui,
        "OBSERVATION HISTORY  /  COMPARISON",
        "Snapshot comparison",
        Some(&comparison.case_id),
        p,
    );
    section(
        ui,
        "Finding changes",
        "Later snapshot compared against the earlier snapshot.",
        p,
    );
    stats(
        ui,
        &[
            Stat {
                label: "Added",
                value: comparison.added.len(),
                marker: p.accent2,
            },
            Stat {
                label: "Not observed",
                value: comparison.not_observed.len(),
                marker: p.muted,
            },
            Stat {
                label: "Severity changed",
                value: comparison.severity_changed.len(),
                marker: p.accent,
            },
            Stat {
                label: "Unchanged",
                value: comparison.unchanged,
                marker: p.muted,
            },
            Stat {
                label: "Not comparable",
                value: comparison.not_comparable.len(),
                marker: severity_color(Severity::Medium, p),
            },
        ],
        p,
    );
    // A one-sided observation may have explicit evidence that the opposite
    // snapshot did not measure the relevant control. Count that separately
    // in both directions without rendering rule IDs or source contents.
    let earlier_unmeasured = comparison
        .not_comparable
        .iter()
        .filter(|change| change.before.is_none() && change.after.is_some())
        .count();
    let later_unmeasured = comparison
        .not_comparable
        .iter()
        .filter(|change| change.before.is_some() && change.after.is_none())
        .count();
    text(
        ui,
        format!(
            "Earlier measurement unavailable: {earlier_unmeasured} later-only observation(s). Later measurement unavailable: {later_unmeasured} earlier-only observation(s)."
        ),
        13.0,
        p.text,
        false,
    );
    text(
        ui,
        "Not comparable means the opposite snapshot explicitly lacked relevant measurement. These are not added or removed findings, severity changes, or evidence of remediation.",
        13.0,
        p.muted,
        false,
    );
    text(
        ui,
        "Unchanged means the rule identifier and severity match; it does not mean all evidence is identical.",
        13.0,
        p.muted,
        false,
    );
    ui.add_space(16.0);
    section(
        ui,
        "Indicator changes",
        "Aggregate counts only; indicator values are not disclosed here.",
        p,
    );
    stats(
        ui,
        &[
            Stat {
                label: "Added",
                value: comparison.indicators_added,
                marker: p.accent2,
            },
            Stat {
                label: "Not observed",
                value: comparison.indicators_not_observed,
                marker: p.muted,
            },
            Stat {
                label: "Unchanged",
                value: comparison.indicators_unchanged,
                marker: p.muted,
            },
        ],
        p,
    );
    ui.add_space(12.0);
    note(
        ui,
        "Interpret observation changes carefully",
        "Not observed in the later snapshot is not proof of remediation. Changes in supplied evidence or capture conditions can produce different counts.",
        p,
    );
}

fn receipt_view(ui: &mut Ui, receipt: &Receipt, p: &Palette) {
    header(
        ui,
        "BYTE INTEGRITY  /  RECEIPT",
        "Report receipt",
        Some(&receipt.case_id),
        p,
    );
    stats(
        ui,
        &[Stat {
            label: "Exact bytes",
            value: receipt.bytes,
            marker: p.accent2,
        }],
        p,
    );
    ui.add_space(8.0);
    panel(ui, p, |ui| {
        text(ui, "SHA-256", 13.0, p.accent2, true);
        ui.add_space(4.0);
        // The entire digest is present; selection, if requested, is manual.
        ui.add(
            Label::new(
                RichText::new(receipt.sha256.as_str())
                    .monospace()
                    .size(15.0)
                    .color(p.text),
            )
            .wrap()
            .selectable(true),
        );
        text(
            ui,
            "Digest of the exact supplied report bytes.",
            13.0,
            p.muted,
            false,
        );
    });
    ui.add_space(12.0);
    note(
        ui,
        "Integrity receipt, not a signature",
        "Whitespace, formatting and byte-order marks affect this digest. A receipt does not establish authorship, provenance, or truth of the report.",
        p,
    );
}

fn verification(ui: &mut Ui, matches: bool, p: &Palette) {
    header(
        ui,
        "BYTE INTEGRITY  /  VERIFICATION",
        "Digest comparison",
        None,
        p,
    );
    panel(ui, p, |ui| {
        ui.horizontal_wrapped(|ui| {
            dot(
                ui,
                if matches {
                    p.accent2
                } else {
                    severity_color(Severity::Medium, p)
                },
            );
            text(
                ui,
                if matches {
                    "Digest matches"
                } else {
                    "Digest differs"
                },
                20.0,
                p.text,
                true,
            );
        });
        ui.add_space(4.0);
        text(
            ui,
            if matches {
                "The SHA-256 digest of the supplied report bytes matched the supplied expected value."
            } else {
                "The SHA-256 digest of the supplied report bytes did not match the supplied expected value. Whitespace, formatting or a byte-order mark may produce a different digest."
            },
            15.0,
            p.text,
            false,
        );
    });
    ui.add_space(12.0);
    note(
        ui,
        "Byte comparison only",
        "Neither outcome determines authorship, provenance, or whether the underlying observations are correct.",
        p,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Theme;
    use eframe::egui::{Context, Pos2, RawInput, Rect};

    fn input(width: f32, height: f32) -> RawInput {
        RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(width, height))),
            ..Default::default()
        }
    }

    #[test]
    fn laid_out_indicator_rows_are_bounded_by_viewport_not_inventory_size() {
        let ctx = Context::default();
        let p = Theme::NetworkStudio.palette();
        let indicators = vec!["domain:example.invalid".to_owned(); 100_000];
        let mut laid_out = 0usize;
        let output = ctx.run_ui(input(760.0, 480.0), |ui| {
            laid_out = laid_out.max(indicator_viewport(ui, &indicators, &p));
        });
        output.drop_without_applying_deltas();
        // At most a few extra rows beyond a 256-point viewport at 24 points
        // per row should be considered. This guards the actual iteration.
        assert!(laid_out > 0 && laid_out <= 20, "laid out {laid_out} rows");
    }

    #[test]
    fn each_result_variant_can_render_at_narrow_and_regular_widths() {
        let report = Report {
            schema: 1,
            case_id: "case-fixture".into(),
            findings: vec![auditglass::Finding {
                id: "fixture.rule",
                severity: Severity::Medium,
                title: "Fixture observation",
                detail: "This synthetic evidence is supplied for layout testing.".into(),
            }],
            indicators: vec!["domain:example.invalid".into()],
        };
        let comparison = Comparison {
            schema: 1,
            case_id: "case-fixture".into(),
            added: Vec::new(),
            not_observed: Vec::new(),
            not_comparable: Vec::new(),
            severity_changed: Vec::new(),
            unchanged: 1,
            indicators_added: 0,
            indicators_not_observed: 0,
            indicators_unchanged: 1,
        };
        let receipt = Receipt {
            schema: 1,
            algorithm: "sha256",
            sha256: "a".repeat(64),
            bytes: 42,
            case_id: "case-fixture".into(),
        };
        let results = [
            ResultData::Audit(report),
            ResultData::Audit(Report {
                schema: 1,
                case_id: "case-fixture".into(),
                findings: Vec::new(),
                indicators: Vec::new(),
            }),
            ResultData::Comparison(comparison),
            ResultData::Receipt(receipt),
            ResultData::Verified(true),
            ResultData::Verified(false),
            ResultData::Exported,
        ];
        let ctx = Context::default();
        let theme = Theme::NetworkStudio;
        theme.apply(&ctx);
        for width in [340.0, 760.0] {
            for result in &results {
                let output = ctx.run_ui(input(width, 640.0), |ui| {
                    ScrollArea::vertical().show(ui, |ui| show(ui, result, theme.palette()));
                });
                assert!(!output.shapes.is_empty());
                output.drop_without_applying_deltas();
            }
        }
    }

    #[test]
    fn coverage_limited_changes_render_both_directions_without_disclosure() {
        use auditglass::compare::Change;
        use eframe::egui::epaint::Shape;

        fn shape_text(shape: &Shape, out: &mut Vec<String>) {
            match shape {
                Shape::Text(text) => out.push(text.galley.text().to_owned()),
                Shape::Vec(shapes) => {
                    for child in shapes {
                        shape_text(child, out);
                    }
                }
                _ => {}
            }
        }

        let comparison = Comparison {
            schema: 1,
            case_id: "case-fixture".into(),
            added: Vec::new(),
            not_observed: Vec::new(),
            not_comparable: vec![
                Change {
                    id: "fixture-private-earlier".into(),
                    before: Some(Severity::Medium),
                    after: None,
                },
                Change {
                    id: "fixture-private-later-one".into(),
                    before: None,
                    after: Some(Severity::Low),
                },
                Change {
                    id: "fixture-private-later-two".into(),
                    before: None,
                    after: Some(Severity::Info),
                },
            ],
            severity_changed: Vec::new(),
            unchanged: 0,
            indicators_added: 0,
            indicators_not_observed: 0,
            indicators_unchanged: 0,
        };
        let result = ResultData::Comparison(comparison);
        let theme = Theme::NetworkStudio;
        for width in [340.0, 760.0] {
            let ctx = Context::default();
            theme.apply(&ctx);
            let output = ctx.run_ui(input(width, 2000.0), |ui| {
                show(ui, &result, theme.palette());
            });
            let mut labels = Vec::new();
            for clipped in &output.shapes {
                shape_text(&clipped.shape, &mut labels);
            }
            assert!(labels.iter().any(|label| label == "Not comparable"));
            assert!(labels.iter().any(|label| label == "3"));
            let rendered = labels.join("\n");
            assert!(
                rendered.contains("Earlier measurement unavailable: 2 later-only observation(s).")
            );
            assert!(
                rendered.contains("Later measurement unavailable: 1 earlier-only observation(s).")
            );
            assert!(rendered.contains("opposite snapshot explicitly lacked relevant measurement"));
            assert!(!rendered.contains("fixture-private-"));
            output.drop_without_applying_deltas();
        }
    }
}
