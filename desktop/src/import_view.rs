//! External Reports workspace: normalize explicitly chosen local reports.
//! Native file dialogs are opened only by operator actions; no scanner,
//! external process, network service or raw-report viewer is available.

use crate::theme::{self, Palette};
use auditglass::{
    artifact,
    imports::{self, Format, Report, Summary},
};
use eframe::egui::{self, Color32, Label, RichText, Ui};
use std::{
    path::PathBuf,
    sync::{Arc, mpsc},
};

const FORMAT_COUNT: usize = Format::ALL.len();

fn slot(format: Format) -> usize {
    match format {
        Format::CycloneDx => 0,
        Format::Trivy => 1,
        Format::Sarif => 2,
        Format::Zap => 3,
    }
}

fn title(format: Format) -> &'static str {
    match format {
        Format::CycloneDx => "CycloneDX",
        Format::Trivy => "Trivy",
        Format::Sarif => "SARIF",
        Format::Zap => "ZAP",
    }
}

fn description(format: Format) -> &'static str {
    match format {
        Format::CycloneDx => "Local SBOM / vulnerability report metadata.",
        Format::Trivy => "Local scanner result metadata.",
        Format::Sarif => "Local static-analysis result metadata.",
        Format::Zap => "Local web-review alert metadata.",
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Coverage {
    NoReport,
    NoResultSections,
    EmptyResultSections,
    ReportedRecords,
}

fn coverage(summary: Option<&Summary>) -> Coverage {
    match summary {
        None => Coverage::NoReport,
        Some(summary) if summary.result_sections == 0 => Coverage::NoResultSections,
        Some(summary) if summary.records == 0 => Coverage::EmptyResultSections,
        Some(_) => Coverage::ReportedRecords,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkKind {
    Import,
    Save,
}

enum WorkResult {
    Imported(Report),
    Saved,
}

struct Pending {
    receive: mpsc::Receiver<Result<WorkResult, &'static str>>,
    format: Format,
    kind: WorkKind,
}

struct Notice {
    format: Option<Format>,
    text: &'static str,
    error: bool,
}

#[derive(Default)]
pub struct ImportState {
    selected: Format,
    // At most one successful normalized summary of each format. Raw report
    // text and paths are never retained in this session's UI state.
    reports: [Option<Arc<Report>>; FORMAT_COUNT],
    failed_import: [bool; FORMAT_COUNT],
    pending: Option<Pending>,
    notice: Option<Notice>,
}

/// Serialize only the normalized core Report, never the source file or path.
fn normalized_json(report: &Report) -> Result<String, &'static str> {
    let mut json = serde_json::to_string_pretty(report)
        .map_err(|_| "Cannot serialize the normalized report.")?;
    if !json.ends_with('\n') {
        json.push('\n');
    }
    Ok(json)
}

impl ImportState {
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }

    fn notice(&mut self, format: Option<Format>, text: &'static str, error: bool) {
        self.notice = Some(Notice {
            format,
            text,
            error,
        });
    }

    fn spawn(
        &mut self,
        ctx: &egui::Context,
        format: Format,
        kind: WorkKind,
        job: impl FnOnce() -> Result<WorkResult, &'static str> + Send + 'static,
    ) -> bool {
        if self.busy() {
            return false;
        }
        let (send, receive) = mpsc::channel();
        let wake = ctx.clone();
        if std::thread::Builder::new()
            .name("auditglass-report-import".into())
            .spawn(move || {
                let _ = send.send(job());
                wake.request_repaint();
            })
            .is_err()
        {
            self.notice(
                Some(format),
                "Could not start the local report worker.",
                true,
            );
            return false;
        }
        self.pending = Some(Pending {
            receive,
            format,
            kind,
        });
        true
    }

    fn import(&mut self, ctx: &egui::Context, format: Format, path: PathBuf) {
        if self.spawn(ctx, format, WorkKind::Import, move || {
            let text = artifact::read_text(&path, imports::MAX_IMPORT_BYTES)?;
            // The input bytes and JSON tree are temporary worker data.
            imports::parse(format, &text).map(WorkResult::Imported)
        }) {
            self.notice(
                Some(format),
                "Reading and normalizing the selected local JSON…",
                false,
            );
        }
    }

    fn save(&mut self, ctx: &egui::Context, format: Format, path: PathBuf) {
        let Some(report) = self.reports[slot(format)].clone() else {
            return;
        };
        if self.spawn(ctx, format, WorkKind::Save, move || {
            let json = normalized_json(&report)?;
            artifact::write_new(&path, json.as_bytes())?;
            Ok(WorkResult::Saved)
        }) {
            self.notice(Some(format), "Writing a new normalized JSON file…", false);
        }
    }

    pub fn poll(&mut self) {
        let Some(pending) = &self.pending else { return };
        let result = match pending.receive.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Disconnected) => {
                Err("The local report worker ended unexpectedly.")
            }
            Err(mpsc::TryRecvError::Empty) => return,
        };
        let format = pending.format;
        let kind = pending.kind;
        self.pending = None;
        let index = slot(format);
        match (kind, result) {
            (WorkKind::Import, Ok(WorkResult::Imported(report))) if report.format == format => {
                self.reports[index] = Some(Arc::new(report));
                self.failed_import[index] = false;
                self.notice(
                    Some(format),
                    "Normalized report imported. Any previous summary of this format was replaced.",
                    false,
                );
            }
            (WorkKind::Save, Ok(WorkResult::Saved)) => self.notice(
                Some(format),
                "Normalized JSON saved to a new file. Existing files were not overwritten.",
                false,
            ),
            (_, result) => {
                if kind == WorkKind::Import {
                    // A failed attempt does not erase the previous valid
                    // report and must never turn into a zero-findings result.
                    self.failed_import[index] = true;
                }
                let message = result.err().unwrap_or("Unexpected local report result.");
                self.notice(Some(format), message, true);
            }
        }
    }

    fn clear(&mut self, format: Format) {
        if !self.busy() {
            let index = slot(format);
            self.reports[index] = None;
            self.failed_import[index] = false;
            self.notice(
                Some(format),
                "Normalized summary cleared from the session.",
                false,
            );
        }
    }

    fn clear_all(&mut self) {
        if !self.busy() {
            self.reports = Default::default();
            self.failed_import = [false; FORMAT_COUNT];
            self.notice(
                None,
                "All normalized summaries cleared from the session.",
                false,
            );
        }
    }
}

fn text(ui: &mut Ui, value: impl Into<String>, size: f32, color: Color32, strong: bool) {
    let rich = RichText::new(value).size(size).color(color);
    ui.add(
        Label::new(if strong { rich.strong() } else { rich })
            .wrap()
            .selectable(false),
    );
}

fn card(ui: &mut Ui, p: Palette, inner: impl FnOnce(&mut Ui)) {
    theme::card(p).show(ui, |ui| {
        ui.set_min_width(ui.available_width().max(0.0));
        inner(ui);
    });
}

fn import_controls(ui: &mut Ui, state: &mut ImportState, p: Palette) {
    card(ui, p, |ui| {
        text(ui, "01  /  Choose report format", 18.0, p.text, true);
        ui.add_enabled_ui(!state.busy(), |ui| {
            ui.horizontal_wrapped(|ui| {
                for format in Format::ALL {
                    ui.selectable_value(&mut state.selected, format, title(format));
                }
            });
            text(ui, description(state.selected), 13.0, p.muted, false);
            text(ui, "Select a trusted local JSON file (maximum 16 MiB). Only the normalized summary is retained.", 13.0, p.muted, false);
            let import = egui::Button::new(RichText::new("Choose JSON and import…").strong().color(p.on_accent)).fill(p.accent);
            if ui.add(import).clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .set_title("Select local external report")
                    .add_filter("JSON report", &["json", "sarif"])
                    .pick_file() {
                state.import(ui.ctx(), state.selected, path);
            }
        });
        if let Some(pending) = &state.pending {
            ui.horizontal_wrapped(|ui| {
                ui.spinner();
                text(
                    ui,
                    format!(
                        "{} · {}",
                        title(pending.format),
                        if pending.kind == WorkKind::Import {
                            "Normalizing local report"
                        } else {
                            "Saving normalized JSON"
                        }
                    ),
                    13.0,
                    p.text,
                    true,
                );
            });
        }
        if let Some(notice) = &state.notice {
            let value = notice.format.map_or_else(
                || notice.text.to_owned(),
                |format| format!("{} · {}", title(format), notice.text),
            );
            text(
                ui,
                value,
                13.0,
                if notice.error {
                    Color32::from_rgb(248, 145, 145)
                } else {
                    p.accent2
                },
                true,
            );
        }
    });
}

fn severity_metrics(ui: &mut Ui, summary: &Summary, p: Palette) {
    let metrics = [
        (
            "Critical",
            summary.critical,
            Color32::from_rgb(248, 145, 145),
        ),
        ("High", summary.high, Color32::from_rgb(239, 154, 97)),
        ("Medium", summary.medium, Color32::from_rgb(240, 189, 102)),
        ("Low", summary.low, p.accent2),
        ("Info", summary.info, p.muted),
        ("Unknown", summary.unknown, p.muted),
    ];
    let count = if ui.available_width() >= 300.0 { 3 } else { 2 };
    for row in metrics.chunks(count) {
        ui.columns(row.len(), |cols| {
            for (ui, (name, value, color)) in cols.iter_mut().zip(row) {
                text(ui, *name, 12.0, *color, true);
                text(ui, value.to_string(), 19.0, p.text, true);
            }
        });
        ui.add_space(3.0);
    }
}

fn report_summary(ui: &mut Ui, summary: &Summary, p: Palette) {
    match coverage(Some(summary)) {
        Coverage::NoReport => unreachable!("a summary is present"),
        Coverage::NoResultSections => {
            text(
                ui,
                "NO RESULT SECTIONS SUPPLIED",
                13.0,
                Color32::from_rgb(240, 189, 102),
                true,
            );
            text(
                ui,
                "Records and severity coverage unavailable in this imported report.",
                13.0,
                p.muted,
                false,
            );
        }
        Coverage::EmptyResultSections | Coverage::ReportedRecords => {
            text(
                ui,
                format!("{} reported records", summary.records),
                23.0,
                p.text,
                true,
            );
            text(
                ui,
                format!("{} supplied result section(s)", summary.result_sections),
                12.5,
                p.accent2,
                false,
            );
            if summary.records == 0 {
                text(
                    ui,
                    "Supplied sections contain zero supported records. This is not proof of clean or complete coverage.",
                    12.5,
                    Color32::from_rgb(240, 189, 102),
                    false,
                );
            }
            ui.separator();
            severity_metrics(ui, summary, p);
        }
    }
    ui.separator();
    text(
        ui,
        format!("{} reported component records", summary.components),
        13.0,
        p.text,
        true,
    );
    if summary.components == 0 {
        text(
            ui,
            "A zero component count may mean no component inventory was supplied or supported by this format.",
            12.0,
            p.muted,
            false,
        );
    }
    if summary.result_sections > 0 {
        text(
            ui,
            format!("{} distinct CVE labels in this source", summary.cves.len()),
            13.0,
            p.text,
            true,
        );
    } else {
        text(
            ui,
            "CVE label coverage unavailable (no result sections).",
            13.0,
            p.muted,
            false,
        );
    }
}

fn source_card(ui: &mut Ui, state: &mut ImportState, format: Format, p: Palette) {
    card(ui, p, |ui| {
        let index = slot(format);
        ui.horizontal_wrapped(|ui| {
            text(ui, title(format), 19.0, p.text, true);
            if state.selected == format {
                text(ui, "SELECTED FORMAT", 11.0, p.accent2, true);
            }
        });
        if state.failed_import[index] {
            text(
                ui,
                if state.reports[index].is_some() {
                    "REPLACEMENT FAILED · PREVIOUS SUMMARY RETAINED"
                } else {
                    "IMPORT FAILED · NO REPORT COVERAGE"
                },
                12.0,
                Color32::from_rgb(248, 145, 145),
                true,
            );
        }
        if let Some(report) = state.reports[index].clone() {
            if !state.failed_import[index] {
                text(ui, "IMPORTED LOCAL REPORT", 11.5, p.accent2, true);
            }
            ui.add_space(4.0);
            report_summary(ui, &report.summary, p);
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(!state.busy(), egui::Button::new("Save normalized JSON…"))
                    .clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .set_title("Create normalized report JSON")
                        .set_file_name(format!("auditglass-{}-normalized.json", format.name()))
                        .add_filter("JSON report", &["json"])
                        .save_file()
                {
                    state.save(ui.ctx(), format, path);
                }
                if ui
                    .add_enabled(!state.busy(), egui::Button::new("Remove summary"))
                    .clicked()
                {
                    state.clear(format);
                }
            });
        } else {
            if !state.failed_import[index] {
                text(
                    ui,
                    "NOT IMPORTED · COVERAGE UNAVAILABLE",
                    12.0,
                    p.muted,
                    true,
                );
            }
            text(
                ui,
                "No normalized report for this source. Record and severity counts are not measured.",
                13.0,
                p.muted,
                false,
            );
            if state.failed_import[index]
                && ui
                    .add_enabled(!state.busy(), egui::Button::new("Clear failure"))
                    .clicked()
            {
                state.clear(format);
            }
        }
    });
}

/// Display per-source coverage and counts only. There is deliberately no
/// cross-source sum, merged unique-finding claim, risk score or live action.
pub fn show(ui: &mut Ui, state: &mut ImportState, palette: Palette) {
    let p = palette;
    state.poll();
    text(
        ui,
        "EVIDENCE STUDIO  /  LOCAL IMPORT",
        12.0,
        p.accent2,
        true,
    );
    text(ui, "External reports", 26.0, p.text, true);
    text(
        ui,
        "Import existing local CycloneDX, Trivy, SARIF or ZAP JSON. Compare source-reported aggregates without running a scanner or opening an external service.",
        14.0,
        p.muted,
        false,
    );
    ui.add_space(8.0);
    import_controls(ui, state, p);
    ui.add_space(12.0);
    card(ui, p, |ui| {
        text(ui, "02  /  Compare source totals", 18.0, p.text, true);
        let loaded = state.reports.iter().flatten().count();
        let with_sections = state
            .reports
            .iter()
            .flatten()
            .filter(|report| report.summary.result_sections > 0)
            .count();
        ui.horizontal_wrapped(|ui| {
            text(
                ui,
                format!("{loaded} of {FORMAT_COUNT} source formats imported"),
                15.0,
                p.accent2,
                true,
            );
            text(
                ui,
                format!("{with_sections} with supplied result sections"),
                13.0,
                p.text,
                false,
            );
        });
        text(
            ui,
            "Each source uses its own report model and coverage. Counts may overlap, repeat or describe different observations. No merged unique vulnerabilities or cross-source total are calculated.",
            13.0,
            p.muted,
            false,
        );
        text(
            ui,
            "Severity reflects the imported source, not a verified vulnerability or demonstrated exploitability. Unknown severity remains unknown.",
            12.5,
            p.muted,
            false,
        );
        let has_state = loaded > 0 || state.failed_import.iter().any(|failed| *failed);
        if ui
            .add_enabled(
                has_state && !state.busy(),
                egui::Button::new("Clear all summaries"),
            )
            .clicked()
        {
            state.clear_all();
        }
    });
    ui.add_space(8.0);
    if ui.available_width() >= 740.0 {
        for pair in Format::ALL.chunks(2) {
            ui.columns(pair.len(), |cols| {
                for (col, format) in cols.iter_mut().zip(pair.iter().copied()) {
                    source_card(col, state, format, p);
                }
            });
            ui.add_space(6.0);
        }
    } else {
        for format in Format::ALL {
            source_card(ui, state, format, p);
            ui.add_space(6.0);
        }
    }
    text(
        ui,
        "Session only. Saving creates a per-source normalized JSON report; it never includes the original report, file path, payload, or raw finding description.",
        12.5,
        p.muted,
        false,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(format: Format, sections: usize, records: usize) -> Report {
        Report {
            schema: 1,
            format,
            summary: Summary {
                result_sections: sections,
                records,
                high: records,
                ..Default::default()
            },
        }
    }

    #[test]
    fn missing_coverage_is_distinct_from_supplied_empty_sections() {
        assert!(coverage(None) == Coverage::NoReport);
        assert!(
            coverage(Some(&report(Format::CycloneDx, 0, 0).summary)) == Coverage::NoResultSections
        );
        assert!(
            coverage(Some(&report(Format::Trivy, 2, 0).summary)) == Coverage::EmptyResultSections
        );
        assert!(coverage(Some(&report(Format::Sarif, 1, 3).summary)) == Coverage::ReportedRecords);
    }

    #[test]
    fn failed_replacement_preserves_old_summary_and_worker_slot() {
        let mut state = ImportState::default();
        let format = Format::Trivy;
        let index = slot(format);
        let older = Arc::new(report(format, 1, 3));
        state.reports[index] = Some(Arc::clone(&older));
        let (send, receive) = mpsc::channel();
        state.pending = Some(Pending {
            receive,
            format,
            kind: WorkKind::Import,
        });
        state.poll();
        assert!(state.busy());
        send.send(Err("synthetic invalid JSON")).unwrap();
        state.poll();
        assert!(!state.busy());
        assert!(state.failed_import[index]);
        assert!(Arc::ptr_eq(state.reports[index].as_ref().unwrap(), &older));

        let (send, receive) = mpsc::channel();
        state.pending = Some(Pending {
            receive,
            format,
            kind: WorkKind::Import,
        });
        send.send(Ok(WorkResult::Imported(report(format, 1, 0))))
            .unwrap();
        state.poll();
        assert!(!state.failed_import[index]);
        assert_eq!(state.reports[index].as_ref().unwrap().summary.records, 0);
        state.clear(format);
        assert!(state.reports[index].is_none());
    }

    #[test]
    fn normalized_export_preserves_source_and_coverage_without_raw_report() {
        let normalized = normalized_json(&report(Format::Zap, 0, 0)).unwrap();
        assert!(normalized.ends_with('\n'));
        let value: serde_json::Value = serde_json::from_str(&normalized).unwrap();
        assert_eq!(value["format"], "zap");
        assert_eq!(value["summary"]["result_sections"], 0);
        assert!(value.get("source_path").is_none());
        assert!(value.get("raw").is_none());
    }

    #[test]
    fn every_coverage_state_renders_at_narrow_and_regular_width_without_io() {
        let mut state = ImportState::default();
        state.reports[slot(Format::CycloneDx)] = Some(Arc::new(report(Format::CycloneDx, 0, 0)));
        state.reports[slot(Format::Trivy)] = Some(Arc::new(report(Format::Trivy, 1, 0)));
        state.reports[slot(Format::Sarif)] = Some(Arc::new(report(Format::Sarif, 2, 7)));
        state.failed_import[slot(Format::Zap)] = true;
        let p = crate::theme::Theme::NetworkStudio.palette();
        for width in [340.0, 960.0] {
            let ctx = egui::Context::default();
            let output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 600.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| show(ui, &mut state, p));
                },
            );
            assert!(!output.shapes.is_empty());
            output.drop_without_applying_deltas();
            assert!(!state.busy());
        }
    }
}
