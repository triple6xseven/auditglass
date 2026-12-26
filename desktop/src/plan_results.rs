//! Read-only, bounded presentation of a completed local review plan.
//! Never serialize arbitrary JSON into widgets or open referenced artifacts.

use crate::{egui, theme::Palette};
use auditglass::{
    catalog,
    plan::{PlanReport, StepReport, StepStatus},
};
use egui::{Color32, Label, RichText, Ui};
use serde_json::Value;
use std::borrow::Cow;

const MAX_STEPS_PREVIEW: usize = 32;
const MAX_OBSERVATIONS_PREVIEW: usize = 8;
const MAX_DETAIL_CHARS: usize = 420;

/// Bound the number of characters laid out, handling UTF-8 boundaries and
/// replacing control/bidirectional formatting characters. Step details come
/// from the compiled plan, not from input documents.
fn bounded_text(value: &str, max_chars: usize) -> Cow<'_, str> {
    let safe = |ch: char| {
        !ch.is_control()
            && !matches!(
                ch,
                '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{feff}'
            )
    };
    if value.len() <= max_chars && value.chars().all(safe) {
        return Cow::Borrowed(value);
    }
    let mut chars = value.chars();
    let mut output: String = chars
        .by_ref()
        .take(max_chars)
        .map(|ch| if safe(ch) { ch } else { ' ' })
        .collect();
    if chars.next().is_some() {
        output.push('…');
    }
    Cow::Owned(output)
}

fn text(ui: &mut Ui, value: impl Into<String>, size: f32, color: Color32, strong: bool) {
    let rich = RichText::new(value).size(size).color(color);
    ui.add(Label::new(if strong { rich.strong() } else { rich }).wrap());
}

fn panel(ui: &mut Ui, p: Palette, contents: impl FnOnce(&mut Ui)) {
    crate::theme::card(p).show(ui, |ui| {
        ui.set_min_width(ui.available_width().max(0.0));
        contents(ui);
    });
}

fn status_name(status: StepStatus) -> &'static str {
    match status {
        StepStatus::Completed => "Completed",
        StepStatus::Missing => "Missing",
        StepStatus::Failed => "Failed",
        StepStatus::Excluded => "Excluded",
        StepStatus::Cancelled => "Cancelled",
    }
}

fn status_color(status: StepStatus, ui: &Ui, p: Palette) -> Color32 {
    match status {
        StepStatus::Completed => p.accent2,
        StepStatus::Missing => ui.visuals().warn_fg_color,
        StepStatus::Failed => ui.visuals().error_fg_color,
        StepStatus::Excluded => p.muted,
        StepStatus::Cancelled => p.accent,
    }
}

fn coverage(report: &PlanReport) -> (usize, usize, f32) {
    // Exclusions don't count against the selected profile. Failed, missing
    // and cancelled steps are included but cannot count as completed.
    let included = report
        .completed
        .saturating_add(report.missing)
        .saturating_add(report.failed)
        .saturating_add(report.cancelled);
    let ratio = if included == 0 {
        0.0
    } else {
        (report.completed as f64 / included as f64).clamp(0.0, 1.0) as f32
    };
    (report.completed, included, ratio)
}

fn count_cards(ui: &mut Ui, report: &PlanReport, p: Palette) {
    let statuses = [
        (StepStatus::Completed, report.completed),
        (StepStatus::Missing, report.missing),
        (StepStatus::Failed, report.failed),
        (StepStatus::Excluded, report.excluded),
        (StepStatus::Cancelled, report.cancelled),
    ];
    let width = ui.available_width();
    let columns = if width >= 820.0 {
        5
    } else if width >= 500.0 {
        3
    } else if width >= 315.0 {
        2
    } else {
        1
    };
    for row in statuses.chunks(columns) {
        ui.columns(row.len(), |uis| {
            for (ui, (status, count)) in uis.iter_mut().zip(row.iter().copied()) {
                let color = status_color(status, ui, p);
                panel(ui, p, |ui| {
                    ui.set_min_height(50.0);
                    text(ui, status_name(status), 13.0, color, true);
                    text(ui, count.to_string(), 24.0, p.text, true);
                });
            }
        });
    }
}

/// Build a compact allowlisted preview. Only known compiled rules, safe
/// CVE identifiers, bounded numerical fields and static labels are rendered;
/// never arbitrary JSON strings, keys, source text, identifiers or raw URLs.
fn evidence_preview(step: &StepReport) -> Vec<String> {
    if step.status != StepStatus::Completed {
        return Vec::new();
    }
    let Some(value) = &step.evidence else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    let integer = |key| value.get(key).and_then(Value::as_u64);
    let append_more = |lines: &mut Vec<String>, rows: usize| {
        if rows > MAX_OBSERVATIONS_PREVIEW {
            lines.push(format!(
                "{} more result items in the complete export.",
                rows - MAX_OBSERVATIONS_PREVIEW
            ));
        }
    };
    match step.id {
        "headers" | "browser" | "advisories" => {
            if let Some(rows) = value.get("findings").and_then(Value::as_array) {
                for row in rows.iter().take(MAX_OBSERVATIONS_PREVIEW) {
                    let Some(rule) = row
                        .get("id")
                        .and_then(Value::as_str)
                        .and_then(catalog::lookup)
                    else {
                        continue;
                    };
                    let severity = match row.get("severity").and_then(Value::as_str) {
                        Some("high") => "High",
                        Some("medium") => "Medium",
                        Some("low") => "Low",
                        Some("info") => "Info",
                        _ => "Unclassified",
                    };
                    lines.push(format!("{severity}  •  {}", rule.observation));
                }
                append_more(&mut lines, rows.len());
            }
        }
        "indicators" => {
            if let Some(count) = integer("unique_indicators") {
                lines.push(format!(
                    "{count} unique supplied indicators (values omitted)"
                ));
            }
        }
        "assets" => {
            for (key, label) in [
                ("assets", "Distinct asset labels"),
                ("services", "Latest service observations"),
                ("ports", "Distinct ports"),
                ("transports", "Distinct transports"),
            ] {
                if let Some(count) = integer(key) {
                    lines.push(format!("{label}: {count}"));
                }
            }
        }
        "sql-source" => {
            if let Some(count) = integer("inspected_calls") {
                lines.push(format!("{count} inspected candidate calls"));
            }
            if let Some(rows) = value.get("observations").and_then(Value::as_array) {
                for row in rows.iter().take(MAX_OBSERVATIONS_PREVIEW) {
                    let kind = match row.get("kind").and_then(Value::as_str) {
                        Some("dynamic-sql-construction") => "Possible inline string assembly",
                        Some("literal-bound-parameters") => {
                            "Literal plus apparent separate bindings"
                        }
                        Some("literal-query") => "Literal argument",
                        Some("unresolved-query") => "Unresolved argument",
                        _ => continue,
                    };
                    if let (Some(line), Some(column)) = (
                        row.get("line").and_then(Value::as_u64),
                        row.get("column").and_then(Value::as_u64),
                    ) {
                        lines.push(format!("Line {line}:{column}  •  {kind}"));
                    }
                }
                append_more(&mut lines, rows.len());
            }
        }
        "cve-references" => {
            if let Some(count) = integer("rows") {
                lines.push(format!("{count} supplied metadata rows reviewed"));
            }
            if let Some(rows) = value.get("matches").and_then(Value::as_array) {
                for row in rows.iter().take(MAX_OBSERVATIONS_PREVIEW) {
                    let Some(cve) = row
                        .get("cve")
                        .and_then(Value::as_str)
                        .filter(|id| valid_cve(id))
                    else {
                        continue;
                    };
                    if let (Some(references), Some(marked)) = (
                        row.get("references").and_then(Value::as_u64),
                        row.get("verified_marked").and_then(Value::as_u64),
                    ) {
                        lines.push(format!(
                            "{cve}: {references} references; {marked} source-marked"
                        ));
                    }
                }
                append_more(&mut lines, rows.len());
            }
        }
        _ => (),
    }
    lines
}

fn valid_cve(id: &str) -> bool {
    let Some((year, serial)) = id
        .strip_prefix("CVE-")
        .and_then(|rest| rest.split_once('-'))
    else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=19).contains(&serial.len())
        && serial.bytes().all(|b| b.is_ascii_digit())
}

fn hash_prefix(step: &StepReport) -> Option<&str> {
    if step.status != StepStatus::Completed {
        return None;
    }
    let digest = step.result_sha256.as_deref()?;
    if digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(&digest[..12])
    } else {
        None
    }
}

fn step_card(ui: &mut Ui, step: &StepReport, p: Palette) {
    let color = status_color(step.status, ui, p);
    panel(ui, p, |ui| {
        ui.horizontal_wrapped(|ui| {
            text(ui, status_name(step.status), 13.0, color, true);
            text(
                ui,
                bounded_text(step.title, 100).into_owned(),
                17.0,
                p.text,
                true,
            );
        });
        text(
            ui,
            bounded_text(step.id, 64).into_owned(),
            12.0,
            p.muted,
            false,
        );
        if step.status == StepStatus::Completed {
            text(
                ui,
                format!("{} observations / aggregate items", step.observation_count),
                14.0,
                p.text,
                true,
            );
        } else {
            text(ui, "Not assessed", 14.0, p.muted, true);
        }
        text(
            ui,
            bounded_text(step.detail, MAX_DETAIL_CHARS).into_owned(),
            14.0,
            p.muted,
            false,
        );
        if step.status == StepStatus::Completed {
            for line in evidence_preview(step) {
                text(ui, line, 13.0, p.text, false);
            }
            if let Some(prefix) = hash_prefix(step) {
                text(
                    ui,
                    format!("Sanitized result SHA-256 prefix: {prefix}…"),
                    12.0,
                    p.muted,
                    false,
                );
            }
        }
    });
}

/// Render coverage and terminal steps, not a vulnerability score. The caller
/// supplies the main scrolling surface; this function is read-only and
/// never reopens artifacts or invokes an analyzer.
pub fn show(ui: &mut Ui, report: &PlanReport, p: Palette) {
    text(ui, "LOCAL REVIEW / PLAN RESULTS", 12.0, p.accent2, true);
    text(ui, "Assessment coverage", 25.0, p.text, true);
    let case = if auditglass::scope::validate_case_id(&report.case_id).is_ok() {
        report.case_id.as_str()
    } else {
        "(invalid case label)"
    };
    ui.horizontal_wrapped(|ui| {
        text(ui, format!("Case: {case}"), 13.0, p.muted, false);
        text(
            ui,
            format!("Profile: {}", report.profile.name()),
            13.0,
            p.muted,
            false,
        );
    });
    let (completed, included, ratio) = coverage(report);
    panel(ui, p, |ui| {
        if included == 0 {
            text(ui, "No included steps", 16.0, p.text, true);
        } else {
            text(
                ui,
                format!("{completed} of {included} included steps completed"),
                16.0,
                p.text,
                true,
            );
            ui.add(egui::ProgressBar::new(ratio).desired_width(ui.available_width()));
        }
        text(
            ui,
            "Completion means a local assessment ran on supplied evidence. It does not establish security, vulnerability, freshness, or coverage of the live system.",
            14.0,
            p.muted,
            false,
        );
    });
    count_cards(ui, report, p);
    ui.add_space(6.0);
    text(ui, "Step evidence", 19.0, p.text, true);
    text(
        ui,
        "Missing, failed, excluded and cancelled steps provide no assessment. Observation counts differ by evidence type and are not a risk score. Previews are bounded; the export retains the complete sanitized results and checksums.",
        13.0,
        p.muted,
        false,
    );
    for step in report.steps.iter().take(MAX_STEPS_PREVIEW) {
        step_card(ui, step, p);
    }
    if report.steps.len() > MAX_STEPS_PREVIEW {
        text(
            ui,
            format!(
                "{} additional steps not displayed; review the complete export.",
                report.steps.len() - MAX_STEPS_PREVIEW
            ),
            13.0,
            p.muted,
            true,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Theme;
    use auditglass::plan::Profile;
    use serde_json::json;

    fn step(id: &'static str, status: StepStatus, evidence: Option<Value>) -> StepReport {
        StepReport {
            id,
            title: "Test observation",
            status,
            observation_count: usize::from(status == StepStatus::Completed),
            detail: "Synthetic evidence; not a security claim.",
            evidence,
            result_sha256: Some("a".repeat(64)),
        }
    }

    #[test]
    fn previews_allowlist_fields_and_bound_rows() {
        let accepted = json!({
            "id": "browser.mixed-content",
            "severity": "medium",
            "detail": "secret_marker",
            "title": "secret_marker"
        });
        let mut findings = vec![accepted; 1000];
        findings[1] = json!({"id":"secret_marker", "severity":"secret_marker"});
        let completed = step(
            "browser",
            StepStatus::Completed,
            Some(json!({
                "findings":findings,
                "source":"secret_marker"
            })),
        );
        let lines = evidence_preview(&completed);
        assert_eq!(lines.len(), MAX_OBSERVATIONS_PREVIEW);
        assert!(lines[0].contains("Potential mixed-content references"));
        assert!(lines.last().unwrap().contains("992 more"));
        assert!(lines.iter().all(|line| !line.contains("secret_marker")));
        assert_eq!(hash_prefix(&completed), Some("aaaaaaaaaaaa"));
        let mut failed = completed;
        failed.status = StepStatus::Failed;
        assert!(evidence_preview(&failed).is_empty());
        assert_eq!(hash_prefix(&failed), None);
        let mut malicious = step(
            "cve-references",
            StepStatus::Completed,
            Some(json!({
                "rows":20,
                "matches":[{"cve":"secret_marker","references":99,"verified_marked":99},
                    {"cve":"CVE-2025-1234","references":0,"verified_marked":0}]
            })),
        );
        malicious.result_sha256 = Some("secret_marker".into());
        assert_eq!(hash_prefix(&malicious), None);
        assert_eq!(
            evidence_preview(&malicious),
            [
                "20 supplied metadata rows reviewed",
                "CVE-2025-1234: 0 references; 0 source-marked"
            ]
        );
    }

    #[test]
    fn bounded_text_handles_unicode_controls_and_coverage_excludes_excluded() {
        assert_eq!(bounded_text("abc\u{202e}\nDEF", 5), "abc  …");
        assert_eq!(bounded_text("é中🙂z", 3), "é中🙂…");
        let mut report = PlanReport {
            schema: 1,
            case_id: "fixture".into(),
            profile: Profile::Full,
            steps: Vec::new(),
            completed: 2,
            missing: 1,
            failed: 1,
            excluded: 80,
            cancelled: 1,
        };
        assert_eq!(coverage(&report), (2, 5, 0.4));
        report.completed = 0;
        report.missing = 0;
        report.failed = 0;
        report.cancelled = 0;
        assert_eq!(coverage(&report), (0, 0, 0.0));
    }

    #[test]
    fn renders_all_statuses_in_narrow_and_regular_layout() {
        fn texts<'a>(shape: &'a egui::Shape, output: &mut Vec<&'a str>) {
            match shape {
                egui::Shape::Text(text) => output.push(text.galley.text()),
                egui::Shape::Vec(children) => {
                    for child in children {
                        texts(child, output);
                    }
                }
                _ => (),
            }
        }
        let report = PlanReport {
            schema: 1,
            case_id: "fixture".into(),
            profile: Profile::Full,
            steps: vec![
                step(
                    "browser",
                    StepStatus::Completed,
                    Some(json!({"findings":[]})),
                ),
                step("headers", StepStatus::Missing, None),
                step("indicators", StepStatus::Failed, None),
                step("sql-source", StepStatus::Excluded, None),
                step("assets", StepStatus::Cancelled, None),
            ],
            completed: 1,
            missing: 1,
            failed: 1,
            excluded: 1,
            cancelled: 1,
        };
        let ctx = egui::Context::default();
        for theme in Theme::ALL {
            theme.apply(&ctx);
            for width in [340.0, 920.0] {
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 2000.0),
                    )),
                    ..Default::default()
                };
                let output = ctx.run_ui(input, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| show(ui, &report, theme.palette()));
                });
                let mut labels = Vec::new();
                for shape in &output.shapes {
                    texts(&shape.shape, &mut labels);
                }
                for expected in [
                    "Completed",
                    "Missing",
                    "Failed",
                    "Excluded",
                    "Cancelled",
                    "1 of 4 included steps completed",
                    "1 observations / aggregate items",
                    "Not assessed",
                ] {
                    assert!(
                        labels.contains(&expected),
                        "{} at width {width}: missing {expected}",
                        theme.name()
                    );
                }
                output.drop_without_applying_deltas();
            }
        }
    }
}
