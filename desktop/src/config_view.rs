//! Configuration Review: explicit local Dockerfile/Kubernetes/npm/Cargo
//! metadata review. No build, package installation, runtime inspection,
//! scanner execution, network access or raw source display.

use crate::theme::{self, Palette};
use auditglass::{
    Severity, artifact,
    config::{self, Format, Observation, Report},
};
use eframe::egui::{self, Align, Color32, Label, Layout, RichText, ScrollArea, Ui, vec2};
use std::{
    io::{self, Write},
    path::PathBuf,
    sync::{Arc, mpsc},
};

// Output can exceed source bytes because every normalized observation has
// a fixed diagnostic description. Bound serialization before creating the
// destination; never accept an unbounded allocation or overwrite a file.
const MAX_NORMALIZED_BYTES: usize = 64 * 1024 * 1024;
const ROW_HEIGHT: f32 = 76.0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkKind {
    Review,
    Save,
}

enum WorkResult {
    Reviewed(Report),
    Saved,
}

struct Pending {
    receive: mpsc::Receiver<Result<WorkResult, &'static str>>,
    format: Format,
    kind: WorkKind,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Filter {
    #[default]
    Any,
    High,
    Medium,
    Low,
    Info,
}

impl Filter {
    fn includes(self, severity: Severity) -> bool {
        match self {
            Self::Any => true,
            Self::High => severity == Severity::High,
            Self::Medium => severity == Severity::Medium,
            Self::Low => severity == Severity::Low,
            Self::Info => severity == Severity::Info,
        }
    }
}

#[derive(Default)]
pub struct ConfigState {
    selected: Format,
    report: Option<Arc<Report>>,
    pending: Option<Pending>,
    notice: Option<(&'static str, bool)>,
    visible: Vec<usize>,
    filter: Filter,
    severity_counts: [usize; 4],
}

fn title(format: Format) -> &'static str {
    match format {
        Format::Dockerfile => "Dockerfile",
        Format::Kubernetes => "Kubernetes JSON",
        Format::NpmLock => "npm lockfile",
        Format::CargoMetadata => "Cargo metadata",
    }
}

fn description(format: Format) -> &'static str {
    match format {
        Format::Dockerfile => {
            "Select local Dockerfile text. Instructions are reviewed, never executed or built."
        }
        Format::Kubernetes => {
            "Select a local Kubernetes JSON manifest or object list, not YAML. No cluster or kubectl access is performed."
        }
        Format::NpmLock => {
            "Select a supplied npm package-lock JSON. Nothing is installed or queried."
        }
        Format::CargoMetadata => {
            "Select previously exported Cargo metadata JSON. Cargo is not invoked and no registries are contacted."
        }
    }
}

fn location_caption(format: Format, location: usize) -> String {
    if location == 0 {
        return "Location unavailable".to_owned();
    }
    match format {
        Format::Dockerfile => format!("Instruction start line {location}"),
        Format::Kubernetes => format!("Manifest object #{location}"),
        Format::NpmLock => format!("Sorted package record #{location} (excluding root)"),
        Format::CargoMetadata => format!("Package array record #{location}"),
    }
}

fn severity_index(severity: Severity) -> usize {
    match severity {
        Severity::High => 0,
        Severity::Medium => 1,
        Severity::Low => 2,
        Severity::Info => 3,
    }
}

fn filtered_rows(report: &Report, filter: Filter) -> Vec<usize> {
    // Retain indices rather than duplicate observation descriptions.
    report
        .scan
        .observations
        .iter()
        .enumerate()
        .filter_map(|(index, item)| filter.includes(item.severity).then_some(index))
        .collect()
}

struct BoundedJson {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for BoundedJson {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other(
                "normalized configuration report exceeds byte limit",
            ));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn normalized_json(report: &Report, limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut buffer = BoundedJson {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut buffer, report)
        .and_then(|_| buffer.write_all(b"\n").map_err(serde_json::Error::io))
        .map_err(|_| "Cannot serialize normalized configuration JSON within its byte limit.")?;
    Ok(buffer.bytes)
}

impl ConfigState {
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }

    fn spawn(
        &mut self,
        ctx: &egui::Context,
        format: Format,
        kind: WorkKind,
        work: impl FnOnce() -> Result<WorkResult, &'static str> + Send + 'static,
    ) -> bool {
        if self.busy() {
            return false;
        }
        let (send, receive) = mpsc::channel();
        let wake = ctx.clone();
        if std::thread::Builder::new()
            .name("auditglass-config-review".into())
            .spawn(move || {
                let _ = send.send(work());
                wake.request_repaint();
            })
            .is_err()
        {
            self.notice = Some(("Could not start the local configuration worker.", true));
            return false;
        }
        self.pending = Some(Pending {
            receive,
            format,
            kind,
        });
        true
    }

    fn review(&mut self, ctx: &egui::Context, format: Format, path: PathBuf) {
        if self.spawn(ctx, format, WorkKind::Review, move || {
            let source = artifact::read_exact(&path, config::MAX_CONFIG_BYTES)?;
            // Only the normalized Report returns to the UI; source, parsed
            // intermediate values and path drop with this local worker.
            config::parse(format, &source).map(WorkResult::Reviewed)
        }) {
            self.report = None;
            self.visible.clear();
            self.severity_counts = [0; 4];
            self.filter = Filter::Any;
            self.notice = Some((
                "Reviewing the explicitly selected bounded local file…",
                false,
            ));
        }
    }

    fn save(&mut self, ctx: &egui::Context, path: PathBuf) {
        let Some(report) = self.report.clone() else {
            return;
        };
        let format = report.format;
        if self.spawn(ctx, format, WorkKind::Save, move || {
            let data = normalized_json(&report, MAX_NORMALIZED_BYTES)?;
            artifact::write_new(&path, &data)?;
            Ok(WorkResult::Saved)
        }) {
            self.notice = Some(("Writing a new normalized configuration JSON…", false));
        }
    }

    fn clear(&mut self) {
        if !self.busy() {
            self.report = None;
            self.visible.clear();
            self.severity_counts = [0; 4];
            self.filter = Filter::Any;
            self.notice = Some(("Normalized review cleared from this session.", false));
        }
    }

    fn rebuild_filter(&mut self) {
        self.visible = self
            .report
            .as_ref()
            .map_or_else(Vec::new, |report| filtered_rows(report, self.filter));
    }

    pub fn poll(&mut self) {
        let Some(pending) = &self.pending else { return };
        let kind = pending.kind;
        let format = pending.format;
        let result = match pending.receive.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Disconnected) => {
                Err("The local review worker ended unexpectedly.")
            }
            Err(mpsc::TryRecvError::Empty) => return,
        };
        self.pending = None;
        match (kind, result) {
            (WorkKind::Review, Ok(WorkResult::Reviewed(report))) if report.format == format => {
                self.severity_counts = [0; 4];
                for observation in &report.scan.observations {
                    self.severity_counts[severity_index(observation.severity)] += 1;
                }
                self.report = Some(Arc::new(report));
                self.rebuild_filter();
                self.notice = Some((
                    "Local configuration review completed. Review the observation and unknown counts.",
                    false,
                ));
            }
            (WorkKind::Save, Ok(WorkResult::Saved)) => {
                self.notice = Some((
                    "Normalized JSON saved to a new file. Existing files were not overwritten.",
                    false,
                ));
            }
            (_, result) => {
                // Failed admission or parsing is not a zero-review result.
                self.notice = Some((
                    result.err().unwrap_or("Unexpected local review result."),
                    true,
                ));
            }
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

fn severity_color(severity: Severity, p: Palette) -> Color32 {
    match severity {
        Severity::High => Color32::from_rgb(248, 145, 145),
        Severity::Medium => Color32::from_rgb(240, 189, 102),
        Severity::Low => p.accent2,
        Severity::Info => p.muted,
    }
}

fn coverage_note(inspected: usize, unknown: usize, observations: usize) -> &'static str {
    if inspected == 0 {
        "No inspected records were reported. Coverage is unavailable; this is not a clean result."
    } else if unknown > 0 {
        "Unresolved or unsupported controls remain unknown. Unknown does not mean safe, fixed or vulnerable."
    } else if observations == 0 {
        "No applied rule produced an observation in the supplied file. This is not a security certification or runtime assessment."
    } else {
        "These are rule observations in the supplied evidence, not verified exploitability or a runtime safety verdict."
    }
}

fn controls(ui: &mut Ui, state: &mut ConfigState, p: Palette) {
    card(ui, p, |ui| {
        text(
            ui,
            "01  /  Choose local configuration evidence",
            18.0,
            p.text,
            true,
        );
        ui.add_enabled_ui(!state.busy(), |ui| {
            ui.horizontal_wrapped(|ui| {
                for format in Format::ALL {
                    ui.selectable_value(&mut state.selected, format, title(format));
                }
            });
            text(ui, description(state.selected), 13.0, p.muted, false);
            text(ui, "Maximum local source size: 4 MiB. Source text is never shown or retained in the review.", 12.5, p.muted, false);
            ui.horizontal_wrapped(|ui| {
                let review = egui::Button::new(RichText::new("Choose file and review…").strong().color(p.on_accent)).fill(p.accent);
                if ui.add_enabled(!state.busy(), review).clicked() {
                    let format = state.selected;
                    let dialog = rfd::FileDialog::new().set_title("Choose local configuration metadata");
                    // Dockerfiles commonly have no extension; do not make a
                    // native picker extension filter hide them.
                    let dialog = if format == Format::Dockerfile {
                        dialog
                    } else {
                        dialog.add_filter("Local JSON metadata", &["json"])
                    };
                    if let Some(path) = dialog.pick_file() {
                        state.review(ui.ctx(), format, path);
                    }
                }
                if ui.add_enabled(!state.busy() && state.report.is_some(), egui::Button::new("Clear review")).clicked() {
                    state.clear();
                }
            });
        });
        if let Some(pending) = &state.pending {
            ui.horizontal_wrapped(|ui| {
                ui.spinner();
                text(
                    ui,
                    format!(
                        "{} · {}",
                        title(pending.format),
                        if pending.kind == WorkKind::Review {
                            "Reviewing local file"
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
        if let Some((notice, error)) = state.notice {
            text(
                ui,
                notice,
                13.0,
                if error {
                    Color32::from_rgb(248, 145, 145)
                } else {
                    p.accent2
                },
                true,
            );
        }
    });
}

fn metrics(ui: &mut Ui, counts: [usize; 4], p: Palette) {
    let values = [
        ("High", counts[0], severity_color(Severity::High, p)),
        ("Medium", counts[1], severity_color(Severity::Medium, p)),
        ("Low", counts[2], severity_color(Severity::Low, p)),
        ("Info", counts[3], severity_color(Severity::Info, p)),
    ];
    let columns = if ui.available_width() >= 560.0 { 4 } else { 2 };
    for row in values.chunks(columns) {
        ui.columns(row.len(), |cols| {
            for (ui, (name, value, color)) in cols.iter_mut().zip(row) {
                text(ui, *name, 12.5, *color, true);
                text(ui, value.to_string(), 24.0, p.text, true);
            }
        });
    }
}

fn observation_row(ui: &mut Ui, format: Format, observation: &Observation, p: Palette) {
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), ROW_HEIGHT),
        Layout::top_down(Align::LEFT),
        |ui| {
            // Fixed-height, single-line labels preserve virtualization.
            // Native label tooltips reveal full static descriptions when
            // truncated on a narrow panel. No raw text is reconstructed.
            ui.add(
                Label::new(
                    RichText::new(format!(
                        "{}  /  {}",
                        observation.severity,
                        location_caption(format, observation.location)
                    ))
                    .size(12.5)
                    .strong()
                    .color(severity_color(observation.severity, p)),
                )
                .truncate()
                .selectable(false),
            );
            ui.add(
                Label::new(
                    RichText::new(observation.id)
                        .monospace()
                        .size(13.0)
                        .strong()
                        .color(p.text),
                )
                .truncate()
                .selectable(false),
            );
            ui.add(
                Label::new(RichText::new(observation.detail).size(13.0).color(p.text))
                    .truncate()
                    .selectable(false),
            );
        },
    );
}

fn observation_table(ui: &mut Ui, report: &Report, visible: &[usize], p: Palette) -> usize {
    // The row callback is only invoked for the actual visible range, even
    // with the maximum supported 100,000 normalized observations.
    ScrollArea::vertical()
        .id_salt("ag-config-observation-list")
        .max_height(380.0)
        .auto_shrink([false, true])
        .show_rows(ui, ROW_HEIGHT, visible.len(), |ui, rows| {
            let laid_out = rows.len();
            for index in rows {
                observation_row(
                    ui,
                    report.format,
                    &report.scan.observations[visible[index]],
                    p,
                );
            }
            laid_out
        })
        .inner
}

fn results(ui: &mut Ui, state: &mut ConfigState, p: Palette) {
    let Some(report) = state.report.clone() else {
        card(ui, p, |ui| {
            text(ui, "02  /  Review results", 18.0, p.text, true);
            text(
                ui,
                "No successful configuration review is loaded. Select a local file and explicitly run a review to see observations.",
                14.0,
                p.muted,
                false,
            );
        });
        return;
    };
    card(ui, p, |ui| {
        text(
            ui,
            format!("02  /  {} review", title(report.format)),
            19.0,
            p.text,
            true,
        );
        text(
            ui,
            "Last successful local review, not the current format selection.",
            12.5,
            p.muted,
            false,
        );
        ui.horizontal_wrapped(|ui| {
            text(
                ui,
                format!("{} inspected records", report.scan.inspected),
                18.0,
                p.text,
                true,
            );
            text(
                ui,
                format!("{} unknown", report.scan.unknown),
                17.0,
                Color32::from_rgb(240, 189, 102),
                true,
            );
            text(
                ui,
                format!("{} rule observations", report.scan.observations.len()),
                16.0,
                p.accent2,
                true,
            );
        });
        text(
            ui,
            coverage_note(
                report.scan.inspected,
                report.scan.unknown,
                report.scan.observations.len(),
            ),
            13.0,
            p.muted,
            false,
        );
        text(
            ui,
            "The unknown count is format-specific and is not a severity, risk score, or count of verified vulnerabilities.",
            12.5,
            p.muted,
            false,
        );
        ui.separator();
        metrics(ui, state.severity_counts, p);
        ui.add_space(6.0);
        if ui
            .add_enabled(
                !state.busy(),
                egui::Button::new("Save normalized review JSON…"),
            )
            .clicked()
            && let Some(path) = rfd::FileDialog::new()
                .set_title("Create normalized configuration review JSON")
                .set_file_name(format!("auditglass-config-{}.json", report.format.name()))
                .add_filter("JSON report", &["json"])
                .save_file()
        {
            state.save(ui.ctx(), path);
        }
        text(
            ui,
            "The saved JSON contains normalized static diagnostics and positions only, no source strings or path.",
            12.0,
            p.muted,
            false,
        );
    });
    ui.add_space(8.0);
    card(ui, p, |ui| {
        text(ui, "03  /  Observations", 18.0, p.text, true);
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            for (filter, name) in [
                (Filter::Any, "All"),
                (Filter::High, "High"),
                (Filter::Medium, "Medium"),
                (Filter::Low, "Low"),
                (Filter::Info, "Info"),
            ] {
                changed |= ui
                    .selectable_value(&mut state.filter, filter, name)
                    .changed();
            }
        });
        if changed {
            state.rebuild_filter();
        }
        text(
            ui,
            format!(
                "Showing {} of {} normalized observations",
                state.visible.len(),
                report.scan.observations.len()
            ),
            12.5,
            p.accent2,
            true,
        );
        if state.visible.is_empty() {
            text(
                ui,
                "No observations match the selected severity filter. This does not establish safety.",
                13.0,
                p.muted,
                false,
            );
        } else {
            observation_table(ui, &report, &state.visible, p);
            text(
                ui,
                "Locations are 1-based in the selected format. Hover a truncated label to read its full static diagnostic.",
                12.0,
                p.muted,
                false,
            );
        }
    });
}

pub fn show(ui: &mut Ui, state: &mut ConfigState, palette: Palette) {
    let p = palette;
    state.poll();
    text(
        ui,
        "REVIEW STUDIO  /  OFFLINE CONFIGURATION",
        12.0,
        p.accent2,
        true,
    );
    text(ui, "Configuration review", 26.0, p.text, true);
    text(
        ui,
        "Review supplied Dockerfile, Kubernetes JSON, npm lockfile or Cargo metadata for local configuration and dependency-control observations.",
        14.0,
        p.muted,
        false,
    );
    text(
        ui,
        "The workbench does not run commands, install packages, deploy services, fetch advisory data, or contact targets.",
        13.0,
        p.muted,
        false,
    );
    ui.add_space(8.0);
    controls(ui, state, p);
    ui.add_space(10.0);
    results(ui, state, p);
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditglass::config::Scan;

    fn fixture(format: Format, observations: Vec<Observation>) -> Report {
        Report {
            schema: 1,
            format,
            scan: Scan {
                inspected: observations.len(),
                unknown: 2,
                observations,
            },
        }
    }

    fn item(severity: Severity, location: usize) -> Observation {
        Observation {
            id: "fixture.rule",
            severity,
            detail: "Synthetic static diagnostic.",
            location,
        }
    }

    #[test]
    fn location_and_missing_coverage_labels_preserve_semantics() {
        assert_eq!(
            location_caption(Format::Dockerfile, 3),
            "Instruction start line 3"
        );
        assert_eq!(
            location_caption(Format::Kubernetes, 3),
            "Manifest object #3"
        );
        assert!(location_caption(Format::NpmLock, 3).contains("excluding root"));
        assert_eq!(
            location_caption(Format::CargoMetadata, 3),
            "Package array record #3"
        );
        assert_eq!(
            location_caption(Format::Dockerfile, 0),
            "Location unavailable"
        );
        assert!(coverage_note(0, 0, 0).contains("Coverage is unavailable"));
        assert!(coverage_note(3, 2, 0).contains("Unknown does not mean safe"));
        assert!(coverage_note(3, 0, 0).contains("not a security certification"));
    }

    #[test]
    fn worker_result_filters_and_counts_without_treating_error_as_zero() {
        let mut state = ConfigState::default();
        let format = Format::Kubernetes;
        let (send, receive) = mpsc::channel();
        state.pending = Some(Pending {
            receive,
            format,
            kind: WorkKind::Review,
        });
        state.poll();
        assert!(state.busy());
        send.send(Ok(WorkResult::Reviewed(fixture(
            format,
            vec![
                item(Severity::Info, 1),
                item(Severity::High, 2),
                item(Severity::Medium, 3),
                item(Severity::High, 3),
            ],
        ))))
        .unwrap();
        state.poll();
        assert!(!state.busy());
        assert_eq!(state.severity_counts, [2, 1, 0, 1]);
        assert_eq!(state.visible, [0, 1, 2, 3]);
        state.filter = Filter::High;
        state.rebuild_filter();
        assert_eq!(state.visible, [1, 3]);
        state.clear();
        assert!(state.report.is_none());
        let (send, receive) = mpsc::channel();
        state.pending = Some(Pending {
            receive,
            format,
            kind: WorkKind::Review,
        });
        send.send(Err("synthetic invalid source")).unwrap();
        state.poll();
        assert!(state.report.is_none());
        assert!(state.notice.is_some_and(|(_, error)| error));
    }

    #[test]
    fn normalized_export_is_bounded_and_contains_no_raw_input() {
        let report = fixture(Format::Dockerfile, vec![item(Severity::Low, 9)]);
        let bytes = normalized_json(&report, 1024).unwrap();
        assert_eq!(bytes.last(), Some(&b'\n'));
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["scan"]["observations"][0]["location"], 9);
        assert!(value.get("source").is_none() && value.get("path").is_none());
        assert!(normalized_json(&report, bytes.len() - 1).is_err());
        assert_eq!(normalized_json(&report, bytes.len()).unwrap(), bytes);
    }

    #[test]
    fn observation_viewport_is_bounded_for_maximum_supported_rows() {
        let report = fixture(
            Format::NpmLock,
            (1..=100_000)
                .map(|location| item(Severity::Low, location))
                .collect(),
        );
        let visible = filtered_rows(&report, Filter::Any);
        let p = crate::theme::Theme::NetworkStudio.palette();
        for width in [340.0, 960.0] {
            let ctx = egui::Context::default();
            let mut laid_out = 0;
            let output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(width, 600.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    laid_out = laid_out.max(observation_table(ui, &report, &visible, p));
                },
            );
            output.drop_without_applying_deltas();
            assert!(laid_out > 0 && laid_out <= 12, "laid out {laid_out} rows");
        }
    }

    #[test]
    fn empty_configuration_screen_renders_without_io() {
        let ctx = egui::Context::default();
        let p = crate::theme::Theme::NetworkStudio.palette();
        let mut state = ConfigState::default();
        let output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(340.0, 600.0),
                )),
                ..Default::default()
            },
            |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| show(ui, &mut state, p));
            },
        );
        assert!(!output.shapes.is_empty());
        output.drop_without_applying_deltas();
        assert!(!state.busy() && state.report.is_none());
    }
}
