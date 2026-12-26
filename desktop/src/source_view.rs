//! Offline, single-file source review. The only input is an explicitly
//! selected local file plus a chosen syntax grammar. No discovery, external
//! process, import resolution, source execution, or network activity occurs.
//! Raw source and the selected filesystem path never reach the result view.

use crate::theme::{self, Palette};
use auditglass::{
    artifact,
    source_review::{Language, MAX_SOURCE_BYTES, SourceReview, review},
    sql_review::SqlObservation,
};
use eframe::egui::{self, Align, Color32, Label, Layout, RichText, ScrollArea, Ui, vec2};
use std::{
    io::{self, Write},
    path::PathBuf,
    sync::{Arc, mpsc},
};

const MAX_REPORT_BYTES: usize = 8 * 1024 * 1024;
const ROW_HEIGHT: f32 = 96.0;
const AMBER: Color32 = Color32::from_rgb(240, 189, 102);
const RED: Color32 = Color32::from_rgb(248, 145, 145);

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkKind {
    Review,
    Save,
}

enum WorkResult {
    Reviewed(SourceReview),
    Saved,
}

struct Pending {
    receive: mpsc::Receiver<Result<WorkResult, &'static str>>,
    language: Language,
    kind: WorkKind,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Filter {
    #[default]
    All,
    NonInformational,
    Informational,
    Unresolved,
}

impl Filter {
    fn includes(self, observation: &SqlObservation) -> bool {
        match self {
            Self::All => true,
            Self::NonInformational => observation.severity != "info",
            Self::Informational => observation.severity == "info",
            Self::Unresolved => observation.kind == "unresolved-query",
        }
    }
}

#[derive(Default)]
struct Counts {
    non_info: usize,
    info: usize,
    unresolved: usize,
}

#[derive(Default)]
pub struct SourceState {
    selected_language: Language,
    report: Option<Arc<SourceReview>>,
    pending: Option<Pending>,
    notice: Option<(&'static str, bool)>,
    filter: Filter,
    visible: Vec<usize>,
    selected_row: Option<usize>,
    counts: Counts,
}

fn language_title(language: Language) -> &'static str {
    match language {
        Language::Python => "Python",
        Language::JavaScript => "JavaScript",
        Language::TypeScript => "TypeScript",
        Language::Tsx => "TSX",
        Language::Java => "Java",
        Language::Php => "PHP",
    }
}

fn extension_filter(language: Language) -> &'static [&'static str] {
    match language {
        Language::Python => &["py", "pyw", "pyi"],
        Language::JavaScript => &["js", "mjs", "cjs", "jsx"],
        Language::TypeScript => &["ts", "mts", "cts"],
        Language::Tsx => &["tsx"],
        Language::Java => &["java"],
        Language::Php => &["php", "phtml", "inc"],
    }
}

fn coverage_note(report: &SourceReview) -> &'static str {
    if !report.parse_complete {
        "Syntax review is incomplete. Observations, if any, are partial; absence of a candidate is not evidence that the file is safe."
    } else if report.observations.is_empty() {
        "No candidate observations were returned by the supported syntax rules. This does not establish safety or absence of vulnerabilities."
    } else {
        "Bounded syntax traversal completed. Candidate shapes do not verify receiver types, data flow, runtime behavior, driver parameterization, or exploitability."
    }
}

struct BoundedJson {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for BoundedJson {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other(
                "source-review report exceeds the byte limit",
            ));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn normalized_json(report: &SourceReview, limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut buffer = BoundedJson {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut buffer, report)
        .and_then(|_| buffer.write_all(b"\n").map_err(serde_json::Error::io))
        .map_err(|_| "Cannot encode normalized source review within the byte limit.")?;
    Ok(buffer.bytes)
}

impl SourceState {
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }

    fn reset_report(&mut self) {
        self.report = None;
        self.visible.clear();
        self.selected_row = None;
        self.filter = Filter::All;
        self.counts = Counts::default();
    }

    fn rebuild_filter(&mut self) {
        self.visible = self.report.as_ref().map_or_else(Vec::new, |report| {
            report
                .observations
                .iter()
                .enumerate()
                .filter_map(|(index, item)| self.filter.includes(item).then_some(index))
                .collect()
        });
        if !self
            .selected_row
            .is_some_and(|index| self.visible.contains(&index))
        {
            self.selected_row = self.visible.first().copied();
        }
    }

    fn accept_report(&mut self, report: SourceReview) {
        self.reset_report();
        for item in &report.observations {
            if item.severity == "info" {
                self.counts.info += 1;
            } else {
                self.counts.non_info += 1;
            }
            if item.kind == "unresolved-query" {
                self.counts.unresolved += 1;
            }
        }
        self.report = Some(Arc::new(report));
        self.rebuild_filter();
    }

    fn spawn(
        &mut self,
        ctx: &egui::Context,
        language: Language,
        kind: WorkKind,
        work: impl FnOnce() -> Result<WorkResult, &'static str> + Send + 'static,
    ) -> bool {
        if self.busy() {
            return false;
        }
        let (send, receive) = mpsc::channel();
        let wake = ctx.clone();
        if std::thread::Builder::new()
            .name("auditglass-source-review".into())
            .spawn(move || {
                let _ = send.send(work());
                wake.request_repaint();
            })
            .is_err()
        {
            self.notice = Some(("Could not start the local source-review worker.", true));
            return false;
        }
        self.pending = Some(Pending {
            receive,
            language,
            kind,
        });
        true
    }

    fn run(&mut self, ctx: &egui::Context, language: Language, path: PathBuf) {
        if self.busy() {
            return;
        }
        // Clear any older result even when a new selection fails admission or
        // the worker cannot be started. A failed parse is not a clean finding.
        self.reset_report();
        if self.spawn(ctx, language, WorkKind::Review, move || {
            // Preserve exact UTF-8 input; the core handles at most one leading BOM
            // and returns coordinates in the parsed text. Only the normalized
            // SourceReview crosses back to the desktop.
            let source = artifact::read_exact(&path, MAX_SOURCE_BYTES)?;
            review(language, &source).map(WorkResult::Reviewed)
        }) {
            self.notice = Some((
                "Reading and reviewing the explicitly selected single local file…",
                false,
            ));
        }
    }

    fn save(&mut self, ctx: &egui::Context, path: PathBuf) {
        let Some(report) = self.report.clone() else {
            return;
        };
        if self.spawn(ctx, report.language, WorkKind::Save, move || {
            let data = normalized_json(&report, MAX_REPORT_BYTES)?;
            artifact::write_new(&path, &data)?;
            Ok(WorkResult::Saved)
        }) {
            self.notice = Some(("Creating a new normalized source-review JSON file…", false));
        }
    }

    fn clear(&mut self) {
        if !self.busy() {
            self.reset_report();
            self.notice = Some(("Source-review result cleared from the session.", false));
        }
    }

    pub fn poll(&mut self) {
        let Some(pending) = &self.pending else { return };
        let kind = pending.kind;
        let language = pending.language;
        let result = match pending.receive.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Disconnected) => {
                Err("The local source-review worker ended unexpectedly.")
            }
            Err(mpsc::TryRecvError::Empty) => return,
        };
        self.pending = None;
        match (kind, result) {
            (WorkKind::Review, Ok(WorkResult::Reviewed(report))) if report.language == language => {
                let complete = report.parse_complete;
                self.accept_report(report);
                self.notice = Some((
                    if complete {
                        "Local syntax review finished. Inspect the candidate observations and limitations."
                    } else {
                        "Local syntax review returned incomplete coverage; treat observations as partial."
                    },
                    false,
                ));
            }
            (WorkKind::Save, Ok(WorkResult::Saved)) => {
                self.notice = Some((
                    "Normalized JSON saved to a new file; no existing file was overwritten.",
                    false,
                ));
            }
            (_, result) => {
                self.notice = Some((
                    result
                        .err()
                        .unwrap_or("Unexpected local source-review result."),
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

fn severity_color(severity: &str, p: Palette) -> Color32 {
    match severity {
        "high" => RED,
        "medium" => AMBER,
        "low" => p.accent2,
        "info" => p.muted,
        _ => AMBER,
    }
}

fn location(observation: &SqlObservation) -> String {
    format!(
        "Line {} · UTF-8 byte column {}",
        observation.line, observation.column
    )
}

fn controls(ui: &mut Ui, state: &mut SourceState, p: Palette) {
    card(ui, p, |ui| {
        text(
            ui,
            "01  /  Select syntax and local source",
            18.0,
            p.text,
            true,
        );
        ui.add_enabled_ui(!state.busy(), |ui| {
            ui.horizontal_wrapped(|ui| {
                for language in Language::ALL {
                    ui.selectable_value(&mut state.selected_language, language, language_title(language));
                }
            });
            text(ui, format!("{} grammar · bounded UTF-8 file (maximum {} MiB).", language_title(state.selected_language), MAX_SOURCE_BYTES / (1024 * 1024)), 13.0, p.muted, false);
            text(ui, "The selected grammar is used explicitly, regardless of the filename. One file only; adjacent files, imports and dependencies are not resolved.", 12.5, p.muted, false);
            ui.horizontal_wrapped(|ui| {
                let choose = egui::Button::new(RichText::new("Choose source file and review…").strong().color(p.on_accent)).fill(p.accent);
                if ui.add_enabled(!state.busy(), choose).clicked() {
                    let language = state.selected_language;
                    if let Some(path) = rfd::FileDialog::new()
                        .set_title("Choose one local source file")
                        .add_filter(language_title(language), extension_filter(language))
                        .add_filter("All files", &["*"])
                        .pick_file()
                    {
                        state.run(ui.ctx(), language, path);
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
                        language_title(pending.language),
                        if pending.kind == WorkKind::Review {
                            "Reviewing one local source file"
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
            text(ui, notice, 13.0, if error { RED } else { p.accent2 }, true);
        }
    });
}

fn summary(ui: &mut Ui, report: &SourceReview, counts: &Counts, p: Palette) {
    let stats = [
        (
            "Candidate calls inspected",
            report.inspected_calls,
            p.accent2,
        ),
        ("Candidate observations", report.observations.len(), p.text),
        ("Non-info review hints", counts.non_info, AMBER),
        ("Informational hints", counts.info, p.muted),
    ];
    let cols = if ui.available_width() >= 660.0 { 4 } else { 2 };
    for row in stats.chunks(cols) {
        ui.columns(row.len(), |columns| {
            for (ui, (key, value, color)) in columns.iter_mut().zip(row) {
                text(ui, *key, 12.5, *color, true);
                text(ui, value.to_string(), 24.0, p.text, true);
            }
        });
    }
    text(
        ui,
        format!("{} unresolved-query observations", counts.unresolved),
        13.0,
        AMBER,
        true,
    );
    text(
        ui,
        if report.parse_complete {
            "Syntax coverage: completed"
        } else {
            "Syntax coverage: incomplete"
        },
        14.0,
        if report.parse_complete {
            p.accent2
        } else {
            AMBER
        },
        true,
    );
    text(ui, coverage_note(report), 13.0, p.muted, false);
    text(
        ui,
        "Hint levels and candidate counts are not verified vulnerabilities or a safety score. Even a literal input with apparent binding warrants checking the actual driver contract.",
        12.5,
        p.muted,
        false,
    );
}

fn observation_table(
    ui: &mut Ui,
    report: &SourceReview,
    visible: &[usize],
    selected: &mut Option<usize>,
    p: Palette,
) -> usize {
    ScrollArea::vertical()
        .id_salt("ag-source-observations")
        .max_height(380.0)
        .auto_shrink([false, true])
        .show_rows(ui, ROW_HEIGHT, visible.len(), |ui, rows| {
            let count = rows.len();
            for row in rows {
                let index = visible[row];
                let item = &report.observations[index];
                ui.allocate_ui_with_layout(vec2(ui.available_width(), ROW_HEIGHT), Layout::top_down(Align::LEFT), |ui| {
                    let button = egui::Button::selectable(*selected == Some(index), RichText::new(location(item)).size(13.0).strong().color(p.text)).truncate().min_size(vec2(ui.available_width(), 0.0));
                    if ui.add(button).on_hover_text("Select this candidate to read the full normalized explanation below.").clicked() {
                        *selected = Some(index);
                    }
                    ui.add(Label::new(RichText::new(format!("{}  ·  {} review hint", item.kind, item.severity)).monospace().size(12.5).color(severity_color(item.severity, p))).selectable(false).truncate()).on_hover_text(item.kind);
                    ui.add(Label::new(RichText::new(item.summary).size(12.5).color(p.muted)).truncate().selectable(false)).on_hover_text(item.summary);
                });
            }
            count
        }).inner
}

fn selected_observation(ui: &mut Ui, item: &SqlObservation, p: Palette) {
    text(ui, "Selected candidate", 12.0, p.accent2, true);
    text(ui, location(item), 16.0, p.text, true);
    text(
        ui,
        format!("{} · {} review hint", item.kind, item.severity),
        13.0,
        severity_color(item.severity, p),
        true,
    );
    text(ui, item.summary, 14.0, p.text, false);
    text(
        ui,
        "Position refers to the candidate name in the parsed source: 1-based line and UTF-8 byte column after any single leading UTF-8 BOM, not a Unicode character offset. Source snippets are never shown.",
        12.5,
        p.muted,
        false,
    );
}

fn results(ui: &mut Ui, state: &mut SourceState, p: Palette) {
    let Some(report) = state.report.clone() else {
        card(ui, p, |ui| {
            text(ui, "02  /  Source-review results", 18.0, p.text, true);
            text(
                ui,
                "No review result is loaded. A missing, failed, or pending parse is not a clean result.",
                13.0,
                p.muted,
                false,
            );
        });
        return;
    };
    card(ui, p, |ui| {
        text(
            ui,
            format!("02  /  {} source review", language_title(report.language)),
            19.0,
            p.text,
            true,
        );
        text(
            ui,
            "Result belongs to the reviewed file and grammar, not a later grammar selection.",
            12.5,
            p.muted,
            false,
        );
        summary(ui, &report, &state.counts, p);
        if ui
            .add_enabled(
                !state.busy(),
                egui::Button::new("Save normalized review JSON…"),
            )
            .clicked()
            && let Some(path) = rfd::FileDialog::new()
                .set_title("Create normalized source-review JSON")
                .set_file_name(format!("auditglass-source-{}.json", report.language.name()))
                .add_filter("JSON report", &["json"])
                .save_file()
        {
            state.save(ui.ctx(), path);
        }
        text(
            ui,
            "Export contains language, coverage, counts, candidate coordinates and bounded static diagnostics only. It excludes source code and local file paths.",
            12.5,
            p.muted,
            false,
        );
    });
    ui.add_space(10.0);
    card(ui, p, |ui| {
        text(ui, "03  /  Inspect candidates", 18.0, p.text, true);
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            for (filter, name) in [
                (Filter::All, "All"),
                (Filter::NonInformational, "Non-info"),
                (Filter::Informational, "Info"),
                (Filter::Unresolved, "Unresolved queries"),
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
                "{} of {} candidate observations",
                state.visible.len(),
                report.observations.len()
            ),
            12.5,
            p.accent2,
            true,
        );
        if state.visible.is_empty() {
            text(
                ui,
                "No observations match the selected filter. This does not establish safety.",
                13.0,
                p.muted,
                false,
            );
        } else {
            observation_table(ui, &report, &state.visible, &mut state.selected_row, p);
            if let Some(item) = state
                .selected_row
                .and_then(|index| report.observations.get(index))
            {
                ui.separator();
                selected_observation(ui, item, p);
            }
        }
    });
}

pub fn show(ui: &mut Ui, state: &mut SourceState, p: Palette) {
    state.poll();
    text(
        ui,
        "SOURCE INTELLIGENCE  /  OFFLINE SYNTAX REVIEW",
        12.0,
        p.accent2,
        true,
    );
    text(ui, "Source Review", 26.0, p.text, true);
    text(
        ui,
        "Identify conservative candidate SQL call patterns in explicitly supplied Python, JavaScript, TypeScript, TSX, Java and PHP source. Review static syntax, not the running application.",
        14.0,
        p.muted,
        false,
    );
    text(
        ui,
        "No source execution, package installation, import traversal, network requests or payload generation.",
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

    fn item(kind: &'static str, level: &'static str, line: usize) -> SqlObservation {
        SqlObservation {
            line,
            column: 7,
            kind,
            severity: level,
            summary: "Synthetic candidate explanation. Confirm the actual receiver and driver contract.",
        }
    }

    fn fixture(
        language: Language,
        parse_complete: bool,
        observations: Vec<SqlObservation>,
    ) -> SourceReview {
        SourceReview {
            schema: 1,
            language,
            inspected_calls: observations.len(),
            parse_complete,
            observations,
        }
    }

    fn painted_labels(output: &egui::FullOutput) -> Vec<String> {
        use egui::epaint::Shape;
        fn add(shape: &Shape, out: &mut Vec<String>) {
            match shape {
                Shape::Text(text) => out.push(text.galley.text().to_owned()),
                Shape::Vec(children) => {
                    for child in children {
                        add(child, out);
                    }
                }
                _ => {}
            }
        }
        let mut labels = Vec::new();
        for clipped in &output.shapes {
            add(&clipped.shape, &mut labels);
        }
        labels
    }

    fn input(width: f32, height: f32) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                vec2(width, height),
            )),
            ..Default::default()
        }
    }

    #[test]
    fn filters_and_static_coverage_notes_preserve_unknowns() {
        let mut state = SourceState::default();
        state.accept_report(fixture(
            Language::JavaScript,
            false,
            vec![
                item("dynamic-sql-construction", "medium", 1),
                item("unresolved-query", "info", 2),
                item("literal-query", "info", 3),
            ],
        ));
        assert_eq!(
            (
                state.counts.non_info,
                state.counts.info,
                state.counts.unresolved
            ),
            (1, 2, 1)
        );
        assert_eq!(state.visible, [0, 1, 2]);
        assert_eq!(state.selected_row, Some(0));
        state.filter = Filter::Unresolved;
        state.rebuild_filter();
        assert_eq!(state.visible, [1]);
        assert_eq!(state.selected_row, Some(1));
        state.filter = Filter::Informational;
        state.rebuild_filter();
        assert_eq!(state.visible, [1, 2]);
        assert_eq!(state.selected_row, Some(1));
        assert!(coverage_note(state.report.as_ref().unwrap()).contains("incomplete"));
        assert!(
            coverage_note(&fixture(Language::Python, true, vec![]))
                .contains("does not establish safety")
        );
        assert!(
            coverage_note(&fixture(
                Language::Java,
                true,
                vec![item("unresolved-query", "info", 1)]
            ))
            .contains("data flow")
        );
    }

    #[test]
    fn worker_result_and_failure_do_not_masquerade_as_current_review() {
        let mut state = SourceState::default();
        let (send, receive) = mpsc::channel();
        state.pending = Some(Pending {
            receive,
            language: Language::Php,
            kind: WorkKind::Review,
        });
        assert!(state.busy());
        state.poll();
        assert!(state.busy() && state.report.is_none());
        send.send(Ok(WorkResult::Reviewed(fixture(
            Language::Php,
            true,
            vec![item("literal-query", "info", 1)],
        ))))
        .unwrap();
        state.poll();
        assert!(!state.busy());
        assert_eq!(state.report.as_ref().unwrap().language, Language::Php);
        assert_eq!(state.selected_language, Language::Python);
        state.reset_report();
        let (send, receive) = mpsc::channel();
        state.pending = Some(Pending {
            receive,
            language: Language::Java,
            kind: WorkKind::Review,
        });
        send.send(Err("Synthetic parse failure.")).unwrap();
        state.poll();
        assert!(!state.busy() && state.report.is_none());
        assert!(state.notice.is_some_and(|(_, error)| error));
        assert!(state.visible.is_empty());
    }

    #[test]
    fn normalized_export_enforces_byte_limit_and_omits_raw_source() {
        // Actual parser output, containing a deliberately synthetic literal.
        // Review is pure, with no file/HTTP activity in this test.
        let source = "\u{feff}cursor.execute(\"synthetic-private-source-token\")\n";
        let report = review(Language::Python, source).unwrap();
        assert_eq!(report.inspected_calls, 1);
        let bytes = normalized_json(&report, MAX_REPORT_BYTES).unwrap();
        assert_eq!(bytes.last(), Some(&b'\n'));
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(value["parse_complete"].as_bool().unwrap());
        assert_eq!(value["observations"][0]["column"], 8);
        let output = std::str::from_utf8(&bytes).unwrap();
        assert!(!output.contains("synthetic-private-source-token"));
        assert!(!output.contains("\"path\"") && !output.contains("\"source\""));
        assert!(normalized_json(&report, bytes.len() - 1).is_err());
        assert_eq!(normalized_json(&report, bytes.len()).unwrap(), bytes);
    }

    #[test]
    fn virtualized_candidate_list_lays_out_only_visible_rows() {
        let report = fixture(
            Language::TypeScript,
            true,
            (1..=4096)
                .map(|line| item("unresolved-query", "info", line))
                .collect(),
        );
        let visible: Vec<_> = (0..report.observations.len()).collect();
        let p = crate::theme::Theme::NetworkStudio.palette();
        for width in [340.0, 960.0] {
            let ctx = egui::Context::default();
            crate::theme::Theme::NetworkStudio.apply(&ctx);
            let mut selected = Some(0);
            let mut drawn = 0;
            let output = ctx.run_ui(input(width, 600.0), |ui| {
                drawn = drawn.max(observation_table(ui, &report, &visible, &mut selected, p));
            });
            output.drop_without_applying_deltas();
            assert!(drawn > 0 && drawn <= 12, "laid out {drawn} of 4096 rows");
        }
    }

    #[test]
    fn headless_render_is_idle_and_reports_language_location_and_uncertainty() {
        let p = crate::theme::Theme::NetworkStudio.palette();
        let mut state = SourceState::default();
        for width in [340.0, 960.0] {
            let ctx = egui::Context::default();
            crate::theme::Theme::NetworkStudio.apply(&ctx);
            state.reset_report();
            let output = ctx.run_ui(input(width, 900.0), |ui| show(ui, &mut state, p));
            let labels = painted_labels(&output).join(" ");
            for required in [
                "Source Review",
                "Python",
                "JavaScript",
                "TypeScript",
                "TSX",
                "Java",
                "PHP",
                "No review result is loaded",
            ] {
                assert!(labels.contains(required));
            }
            output.drop_without_applying_deltas();
            assert!(!state.busy() && state.report.is_none());
            state.accept_report(fixture(
                Language::Java,
                false,
                vec![item("unresolved-query", "info", 4)],
            ));
            let output = ctx.run_ui(input(width, 2000.0), |ui| show(ui, &mut state, p));
            let labels = painted_labels(&output).join(" ");
            for required in [
                "Java source review",
                "Syntax coverage: incomplete",
                "Line 4 · UTF-8 byte column 7",
                "not verified vulnerabilities",
                "not a Unicode character offset",
                "Confirm the actual receiver and driver contract",
            ] {
                assert!(labels.contains(required), "missing label: {required}");
            }
            output.drop_without_applying_deltas();
            assert!(!state.busy() && state.report.is_some());
        }
    }
}
