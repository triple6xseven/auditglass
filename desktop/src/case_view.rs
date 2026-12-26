//! Explicit, local case archives and before/after comparison. Only validated
//! normalized reports enter a portable archive; no raw artifact or scanner
//! report viewer, automatic persistence, network calls or external tools.

use crate::theme::{self, Palette};
use auditglass::{
    artifact,
    cases::{self, CaseDiff, CaseFile, CasePaths},
    scope,
};
use eframe::egui::{self, Color32, Label, RichText, TextEdit, Ui};
use serde::Serialize;
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, mpsc},
};

const MAX_EXTERNAL_FILES: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkKind {
    Build,
    Compare,
    SaveCase,
    SaveDiff,
}

enum WorkResult {
    Built(CaseFile),
    Compared(CaseDiff),
    Saved,
}

struct Pending {
    receive: mpsc::Receiver<Result<WorkResult, &'static str>>,
    kind: WorkKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Area {
    Build,
    Compare,
}

struct Notice {
    area: Area,
    message: &'static str,
    attention: bool,
}

#[derive(Default)]
pub struct CaseState {
    case_id: String,
    draft: CasePaths,
    before: Option<PathBuf>,
    after: Option<PathBuf>,
    archive: Option<Arc<CaseFile>>,
    comparison: Option<Arc<CaseDiff>>,
    pending: Option<Pending>,
    notice: Option<Notice>,
}

// Bound output allocation to the same limit as a portable case import.
// Serialization failure precedes file creation. Compact JSON avoids a large
// pretty-print expansion while preserving every normalized field.
struct BoundedJson {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for BoundedJson {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("normalized JSON exceeds byte limit"));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn normalized_json(value: &impl Serialize, limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut buffer = BoundedJson {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut buffer, value)
        .and_then(|_| buffer.write_all(b"\n").map_err(serde_json::Error::io))
        .map_err(|_| "Cannot serialize normalized JSON within the case byte limit.")?;
    Ok(buffer.bytes)
}

fn write_normalized(path: &Path, value: &impl Serialize) -> Result<(), &'static str> {
    let data = normalized_json(value, cases::MAX_CASE_BYTES)?;
    artifact::write_new(path, &data)
}

impl CaseState {
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }

    fn notice(&mut self, area: Area, message: &'static str, attention: bool) {
        self.notice = Some(Notice {
            area,
            message,
            attention,
        });
    }

    fn build_ready(&self) -> Result<(), &'static str> {
        scope::validate_case_id(&self.case_id)?;
        if self.draft.plan.is_none() && self.draft.external.is_empty() {
            return Err("Select at least one normalized evidence source.");
        }
        if self.draft.external.len() > MAX_EXTERNAL_FILES {
            return Err("At most four normalized external summaries may be selected.");
        }
        Ok(())
    }

    fn add_external(&mut self, paths: Vec<PathBuf>) -> Result<(), &'static str> {
        // A multi-select is committed all-or-nothing. Exact path duplicates
        // are rejected here; duplicate file formats are rejected by the core
        // after explicit build, not inferred from names.
        if paths.len() > MAX_EXTERNAL_FILES.saturating_sub(self.draft.external.len()) {
            return Err("At most four normalized external summaries may be selected.");
        }
        for (index, path) in paths.iter().enumerate() {
            artifact::validate_path(path)?;
            if self.draft.external.contains(path) || paths[..index].contains(path) {
                return Err("That local summary file is already selected.");
            }
        }
        self.draft.external.extend(paths);
        Ok(())
    }

    fn spawn(
        &mut self,
        ctx: &egui::Context,
        kind: WorkKind,
        work: impl FnOnce() -> Result<WorkResult, &'static str> + Send + 'static,
    ) -> bool {
        if self.busy() {
            return false;
        }
        let (send, receive) = mpsc::channel();
        let wake = ctx.clone();
        if std::thread::Builder::new()
            .name("auditglass-case-worker".into())
            .spawn(move || {
                let _ = send.send(work());
                wake.request_repaint();
            })
            .is_err()
        {
            self.notice(kind.area(), "Could not start the local case worker.", true);
            return false;
        }
        self.pending = Some(Pending { receive, kind });
        true
    }

    fn build(&mut self, ctx: &egui::Context) {
        if let Err(message) = self.build_ready() {
            self.notice(Area::Build, message, true);
            return;
        }
        let id = self.case_id.clone();
        let paths = self.draft.clone();
        if self.spawn(ctx, WorkKind::Build, move || {
            cases::build_paths(&id, &paths).map(WorkResult::Built)
        }) {
            self.archive = None;
            self.notice(
                Area::Build,
                "Validating explicitly selected normalized local reports…",
                false,
            );
        }
    }

    fn compare_selected(&mut self, ctx: &egui::Context) {
        let (Some(before), Some(after)) = (self.before.clone(), self.after.clone()) else {
            self.notice(
                Area::Compare,
                "Select both before and after case files.",
                true,
            );
            return;
        };
        if self.spawn(ctx, WorkKind::Compare, move || {
            let before = cases::read_case(&before)?;
            let after = cases::read_case(&after)?;
            cases::compare(&before, &after).map(WorkResult::Compared)
        }) {
            self.comparison = None;
            self.notice(
                Area::Compare,
                "Reading two bounded case files and comparing their normalized observations…",
                false,
            );
        }
    }

    fn save_case(&mut self, ctx: &egui::Context, path: PathBuf) {
        let Some(archive) = self.archive.clone() else {
            return;
        };
        if self.spawn(ctx, WorkKind::SaveCase, move || {
            write_normalized(&path, &*archive)?;
            Ok(WorkResult::Saved)
        }) {
            self.notice(Area::Build, "Writing a new normalized case file…", false);
        }
    }

    fn save_diff(&mut self, ctx: &egui::Context, path: PathBuf) {
        let Some(comparison) = self.comparison.clone() else {
            return;
        };
        if self.spawn(ctx, WorkKind::SaveDiff, move || {
            write_normalized(&path, &*comparison)?;
            Ok(WorkResult::Saved)
        }) {
            self.notice(
                Area::Compare,
                "Writing a new normalized comparison file…",
                false,
            );
        }
    }

    pub fn poll(&mut self) {
        let Some(pending) = &self.pending else { return };
        let kind = pending.kind;
        let result = match pending.receive.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Disconnected) => {
                Err("The local case worker ended unexpectedly.")
            }
            Err(mpsc::TryRecvError::Empty) => return,
        };
        self.pending = None;
        match (kind, result) {
            (WorkKind::Build, Ok(WorkResult::Built(archive))) => {
                self.archive = Some(Arc::new(archive));
                self.notice(
                    Area::Build,
                    "Normalized case archive assembled in memory; no file has been saved yet.",
                    false,
                );
            }
            (WorkKind::Compare, Ok(WorkResult::Compared(comparison))) => {
                self.comparison = Some(Arc::new(comparison));
                self.notice(
                    Area::Compare,
                    "Case comparison completed. Review coverage and observation changes.",
                    false,
                );
            }
            (WorkKind::SaveCase | WorkKind::SaveDiff, Ok(WorkResult::Saved)) => {
                self.notice(
                    kind.area(),
                    "Normalized JSON saved to a new file. Existing files were not overwritten.",
                    false,
                );
            }
            (_, result) => {
                self.notice(
                    kind.area(),
                    result.err().unwrap_or("Unexpected local case result."),
                    true,
                );
            }
        }
    }

    fn clear_build(&mut self) {
        if !self.busy() {
            self.case_id.clear();
            self.draft = CasePaths::default();
            self.archive = None;
            self.notice(
                Area::Build,
                "Archive selections and in-memory result cleared.",
                false,
            );
        }
    }

    fn clear_comparison(&mut self) {
        if !self.busy() {
            self.before = None;
            self.after = None;
            self.comparison = None;
            self.notice(
                Area::Compare,
                "Comparison selections and in-memory result cleared.",
                false,
            );
        }
    }
}

impl WorkKind {
    fn area(self) -> Area {
        match self {
            Self::Build | Self::SaveCase => Area::Build,
            Self::Compare | Self::SaveDiff => Area::Compare,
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

fn notice(ui: &mut Ui, state: &CaseState, area: Area, p: Palette) {
    if let Some(pending) = &state.pending
        && pending.kind.area() == area
    {
        ui.horizontal_wrapped(|ui| {
            ui.spinner();
            text(ui, "One local worker in progress", 13.0, p.text, true);
        });
    }
    if let Some(notice) = state.notice.as_ref().filter(|notice| notice.area == area) {
        text(
            ui,
            notice.message,
            13.0,
            if notice.attention {
                Color32::from_rgb(248, 145, 145)
            } else {
                p.accent2
            },
            true,
        );
    }
}

fn file_caption(path: &Path) -> String {
    // Basenames help disambiguate before/after selections; the full paths
    // remain in local session state and never enter a normalized result.
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let mut chars = name.chars();
    let mut short: String = chars.by_ref().take(96).map(|ch| {
        if ch.is_control() || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') { '�' } else { ch }
    }).collect();
    if chars.next().is_some() {
        short.push('…');
    }
    short
}

fn select_file(
    ui: &mut Ui,
    title: &'static str,
    path: &mut Option<PathBuf>,
    p: Palette,
) -> Option<&'static str> {
    let mut error = None;
    text(ui, title, 13.5, p.text, true);
    ui.horizontal_wrapped(|ui| {
        if let Some(path) = path {
            text(
                ui,
                format!("SELECTED · {}", file_caption(path)),
                12.5,
                p.accent2,
                true,
            );
        } else {
            text(ui, "Not selected", 12.5, p.muted, false);
        }
        if ui.button("Choose JSON…").clicked()
            && let Some(chosen) = rfd::FileDialog::new()
                .set_title(title)
                .add_filter("Normalized JSON", &["json"])
                .pick_file()
        {
            match artifact::validate_path(&chosen) {
                Ok(()) => *path = Some(chosen),
                Err(message) => error = Some(message),
            }
        }
        if ui
            .add_enabled(path.is_some(), egui::Button::new("Remove"))
            .clicked()
        {
            *path = None;
        }
    });
    error
}

fn archive_inputs(ui: &mut Ui, state: &mut CaseState, p: Palette) {
    card(ui, p, |ui| {
        text(ui, "01  /  Assemble archive", 19.0, p.text, true);
        text(
            ui,
            "Use only previously exported Audit Plan JSON and normalized External Reports summaries. Raw scanner JSON is not accepted here.",
            13.0,
            p.muted,
            false,
        );
        ui.add_enabled_ui(!state.busy(), |ui| {
            text(ui, "Case ID (matches any supplied plan)", 13.5, p.text, true);
            ui.add(TextEdit::singleline(&mut state.case_id).char_limit(64).hint_text("case-local-001").desired_width(ui.available_width()));
            if let Some(error) = select_file(ui, "Optional normalized Audit Plan JSON", &mut state.draft.plan, p) {
                state.notice(Area::Build, error, true);
            }
            ui.separator();
            text(ui, format!("External normalized summaries  /  {} of {}", state.draft.external.len(), MAX_EXTERNAL_FILES), 13.5, p.text, true);
            text(ui, "At most one of each format. Files are validated at build time, not inferred from filenames.", 12.5, p.muted, false);
            let mut remove = None;
            for (index, path) in state.draft.external.iter().enumerate() {
                ui.push_id(index, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        text(ui, file_caption(path), 12.5, p.accent2, false);
                        if ui.button("Remove").clicked() { remove = Some(index); }
                    });
                });
            }
            if let Some(index) = remove {
                state.draft.external.remove(index);
            }
            if ui.add_enabled(state.draft.external.len() < MAX_EXTERNAL_FILES, egui::Button::new("Add normalized summary JSON…")).clicked()
                && let Some(paths) = rfd::FileDialog::new().set_title("Select normalized External Reports JSON")
                    .add_filter("Normalized JSON", &["json"]).pick_files()
                && let Err(message) = state.add_external(paths) {
                state.notice(Area::Build, message, true);
            }
            ui.add_space(6.0);
            let ready = state.build_ready();
            if let Err(message) = ready {
                text(ui, message, 12.5, p.muted, false);
            }
            ui.horizontal_wrapped(|ui| {
                let button = egui::Button::new(RichText::new("Build case archive").strong().color(p.on_accent)).fill(p.accent);
                if ui.add_enabled(ready.is_ok() && !state.busy(), button).clicked() {
                    state.build(ui.ctx());
                }
                if ui.add_enabled(!state.busy(), egui::Button::new("Clear archive workspace")).clicked() {
                    state.clear_build();
                }
            });
        });
        notice(ui, state, Area::Build, p);
    });
}

fn archive_summary(ui: &mut Ui, archive: &CaseFile, p: Palette) {
    text(ui, format!("Case {}", archive.case_id), 20.0, p.text, true);
    text(
        ui,
        format!(
            "Portable case schema {}  /  {} external source summary(s)",
            archive.schema,
            archive.external.len()
        ),
        12.5,
        p.muted,
        false,
    );
    if let Some(plan) = &archive.plan {
        text(
            ui,
            format!("Audit Plan profile: {}", plan.profile),
            14.0,
            p.accent2,
            true,
        );
        let count = |status: &str| {
            plan.steps
                .iter()
                .filter(|step| step.status == status)
                .count()
        };
        text(
            ui,
            format!(
                "{} completed / {} missing / {} failed / {} excluded / {} cancelled",
                count("completed"),
                count("missing"),
                count("failed"),
                count("excluded"),
                count("cancelled")
            ),
            13.0,
            p.text,
            false,
        );
    } else {
        text(
            ui,
            "Audit Plan: absent (no plan coverage)",
            13.0,
            p.muted,
            false,
        );
    }
    if archive.external.is_empty() {
        text(
            ui,
            "External report summaries: absent",
            13.0,
            p.muted,
            false,
        );
    }
    for source in &archive.external {
        ui.separator();
        text(ui, source.format.as_str(), 14.0, p.accent2, true);
        let summary = &source.summary;
        if summary.result_sections == 0 {
            text(
                ui,
                "No result sections supplied; findings coverage unavailable.",
                13.0,
                p.muted,
                false,
            );
        } else {
            text(
                ui,
                format!(
                    "{} reported records in {} section(s) / {} distinct source CVE labels",
                    summary.records,
                    summary.result_sections,
                    summary.cves.len()
                ),
                13.0,
                p.text,
                false,
            );
        }
        text(
            ui,
            format!(
                "{} reported component records (where supplied)",
                summary.components
            ),
            12.5,
            p.muted,
            false,
        );
    }
}

fn archive_result(ui: &mut Ui, state: &mut CaseState, p: Palette) {
    let Some(archive) = state.archive.clone() else {
        return;
    };
    card(ui, p, |ui| {
        text(ui, "Normalized case archive", 18.0, p.text, true);
        text(
            ui,
            "Last successful assembly, not the current editable selections. It contains normalized summaries, not the original evidence.",
            12.5,
            p.muted,
            false,
        );
        ui.add_space(5.0);
        archive_summary(ui, &archive, p);
        ui.add_space(8.0);
        text(
            ui,
            "A digest or saved archive is not a signature, authenticity proof or security certification.",
            12.5,
            p.muted,
            false,
        );
        if ui
            .add_enabled(!state.busy(), egui::Button::new("Save new case JSON…"))
            .clicked()
            && let Some(path) = rfd::FileDialog::new()
                .set_title("Create portable case JSON")
                .set_file_name("auditglass-case.json")
                .add_filter("Case archive JSON", &["json"])
                .save_file()
        {
            state.save_case(ui.ctx(), path);
        }
    });
}

fn comparison_inputs(ui: &mut Ui, state: &mut CaseState, p: Palette) {
    card(ui, p, |ui| {
        text(ui, "02  /  Compare saved archives", 19.0, p.text, true);
        text(
            ui,
            "Select the earlier and later normalized case files with the same case ID. The comparison never reopens source scanner reports.",
            13.0,
            p.muted,
            false,
        );
        ui.add_enabled_ui(!state.busy(), |ui| {
            if let Some(error) = select_file(ui, "Before — earlier case JSON", &mut state.before, p)
            {
                state.notice(Area::Compare, error, true);
            }
            if let Some(error) = select_file(ui, "After — later case JSON", &mut state.after, p) {
                state.notice(Area::Compare, error, true);
            }
            ui.horizontal_wrapped(|ui| {
                let ready = state.before.is_some() && state.after.is_some() && !state.busy();
                if ui
                    .add_enabled(ready, egui::Button::new("Compare cases"))
                    .clicked()
                {
                    state.compare_selected(ui.ctx());
                }
                if ui
                    .add_enabled(
                        !state.busy(),
                        egui::Button::new("Clear comparison workspace"),
                    )
                    .clicked()
                {
                    state.clear_comparison();
                }
            });
        });
        notice(ui, state, Area::Compare, p);
    });
}

fn step_state(status: Option<&cases::StepState>) -> String {
    match status {
        None => "Absent".to_owned(),
        Some(state) if state.status == "completed" => {
            format!("Completed · {} observation(s)", state.observations)
        }
        Some(state) => format!("{} · not assessed", state.status),
    }
}

fn source_counts(counts: Option<&cases::ExternalCounts>) -> String {
    match counts {
        None => "Absent source · coverage unavailable".to_owned(),
        Some(counts) if counts.result_sections == 0 => format!(
            "No result sections supplied · {} component record(s) · findings coverage unavailable",
            counts.components
        ),
        Some(counts) => format!(
            "{} records / {} section(s) / {} CVE labels\nCritical {} · High {} · Medium {} · Low {} · Info {} · Unknown {}\n{} component records (where supplied)",
            counts.records,
            counts.result_sections,
            counts.cves,
            counts.critical,
            counts.high,
            counts.medium,
            counts.low,
            counts.info,
            counts.unknown,
            counts.components
        ),
    }
}

fn comparison_summary(ui: &mut Ui, comparison: &CaseDiff, p: Palette) {
    text(
        ui,
        format!("Case {}", comparison.case_id),
        20.0,
        p.text,
        true,
    );
    text(
        ui,
        "Missing, excluded, cancelled, or not observed later never means fixed.",
        14.0,
        Color32::from_rgb(240, 189, 102),
        true,
    );
    let plan = &comparison.plan;
    text(ui, "Plan coverage and observations", 17.0, p.text, true);
    text(
        ui,
        format!(
            "Before profile: {}  /  After profile: {}  /  Relation: {}",
            plan.before_profile.as_deref().unwrap_or("Absent"),
            plan.after_profile.as_deref().unwrap_or("Absent"),
            plan.profile_relation.name()
        ),
        13.0,
        p.muted,
        false,
    );
    if plan.steps.is_empty() {
        text(
            ui,
            "No plan steps available for comparison.",
            13.0,
            p.muted,
            false,
        );
    }
    for step in &plan.steps {
        ui.separator();
        text(
            ui,
            format!("{}  /  {}", step.id, step.change.name()),
            14.0,
            p.text,
            true,
        );
        text(
            ui,
            format!("Comparison basis: {}", step.basis.name()),
            12.5,
            p.accent2,
            true,
        );
        text(
            ui,
            format!("Before: {}", step_state(step.before.as_ref())),
            13.0,
            p.muted,
            false,
        );
        text(
            ui,
            format!("After: {}", step_state(step.after.as_ref())),
            13.0,
            p.muted,
            false,
        );
    }
    ui.add_space(10.0);
    text(ui, "External source summaries", 17.0, p.text, true);
    if comparison.external.is_empty() {
        text(
            ui,
            "No external report sources present in either archive.",
            13.0,
            p.muted,
            false,
        );
    }
    for source in &comparison.external {
        ui.separator();
        text(
            ui,
            format!("{}  /  {}", source.format, source.change.name()),
            14.0,
            p.text,
            true,
        );
        if ui.available_width() >= 560.0 {
            ui.columns(2, |cols| {
                text(&mut cols[0], "Before", 12.5, p.accent2, true);
                text(
                    &mut cols[0],
                    source_counts(source.before.as_ref()),
                    13.0,
                    p.text,
                    false,
                );
                text(&mut cols[1], "After", 12.5, p.accent2, true);
                text(
                    &mut cols[1],
                    source_counts(source.after.as_ref()),
                    13.0,
                    p.text,
                    false,
                );
            });
        } else {
            text(ui, "Before", 12.5, p.accent2, true);
            text(
                ui,
                source_counts(source.before.as_ref()),
                13.0,
                p.text,
                false,
            );
            text(ui, "After", 12.5, p.accent2, true);
            text(
                ui,
                source_counts(source.after.as_ref()),
                13.0,
                p.text,
                false,
            );
        }
        match (
            source.cve_sets_observed,
            &source.added_cves,
            &source.not_observed_cves,
        ) {
            (true, Some(added), Some(not_observed)) => text(
                ui,
                format!(
                    "Distinct source CVE labels: {} added / {} not observed later. These are label counts, not confirmed unique vulnerabilities.",
                    added.len(),
                    not_observed.len()
                ),
                12.5,
                p.muted,
                false,
            ),
            _ => text(
                ui,
                "CVE label delta unavailable when either source/result coverage is absent.",
                12.5,
                p.muted,
                false,
            ),
        }
    }
    ui.add_space(6.0);
    text(ui, comparison.limitation, 12.5, p.muted, false);
}

fn comparison_result(ui: &mut Ui, state: &mut CaseState, p: Palette) {
    let Some(comparison) = state.comparison.clone() else {
        return;
    };
    card(ui, p, |ui| {
        text(ui, "Normalized case comparison", 18.0, p.text, true);
        text(
            ui,
            "Last completed comparison. Current selections do not alter this stored result.",
            12.5,
            p.muted,
            false,
        );
        if ui
            .add_enabled(
                !state.busy(),
                egui::Button::new("Save new comparison JSON…"),
            )
            .clicked()
            && let Some(path) = rfd::FileDialog::new()
                .set_title("Create normalized case comparison JSON")
                .set_file_name("auditglass-case-comparison.json")
                .add_filter("Comparison JSON", &["json"])
                .save_file()
        {
            state.save_diff(ui.ctx(), path);
        }
        ui.add_space(6.0);
        comparison_summary(ui, &comparison, p);
    });
}

pub fn show(ui: &mut Ui, state: &mut CaseState, palette: Palette) {
    let p = palette;
    state.poll();
    text(
        ui,
        "EVIDENCE STUDIO  /  PORTABLE CASES",
        12.0,
        p.accent2,
        true,
    );
    text(ui, "Case archive", 26.0, p.text, true);
    text(
        ui,
        "Assemble compact indexes of normalized reports, save them explicitly and compare two revisions. No raw scanner files, target access, or automatic history.",
        14.0,
        p.muted,
        false,
    );
    ui.add_space(8.0);
    archive_inputs(ui, state, p);
    archive_result(ui, state, p);
    ui.add_space(12.0);
    comparison_inputs(ui, state, p);
    comparison_result(ui, state, p);
    ui.add_space(8.0);
    text(
        ui,
        "Session only until you explicitly save a new JSON file. Existing files are never overwritten.",
        12.5,
        p.muted,
        false,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draft_requires_valid_case_and_at_least_one_normalized_source() {
        let mut state = CaseState::default();
        assert!(state.build_ready().is_err());
        state.case_id = "case-fixture".into();
        assert!(state.build_ready().is_err());
        state.draft.plan = Some("normalized-plan.json".into());
        assert!(state.build_ready().is_ok());
        state.case_id = "invalid/path".into();
        assert!(state.build_ready().is_err());
    }

    #[test]
    fn external_selection_limit_and_duplicates_are_atomic() {
        let mut state = CaseState::default();
        state
            .add_external(vec!["one.json".into(), "two.json".into()])
            .unwrap();
        assert!(
            state
                .add_external(vec!["three.json".into(), "one.json".into()])
                .is_err()
        );
        assert_eq!(state.draft.external.len(), 2);
        assert!(
            state
                .add_external(vec![
                    "three.json".into(),
                    "four.json".into(),
                    "five.json".into()
                ])
                .is_err()
        );
        assert_eq!(state.draft.external.len(), 2);
        assert!(
            state
                .add_external(vec!["three.json".into(), "three.json".into()])
                .is_err()
        );
        assert_eq!(state.draft.external.len(), 2);
        state
            .add_external(vec!["three.json".into(), "four.json".into()])
            .unwrap();
        assert_eq!(state.draft.external.len(), MAX_EXTERNAL_FILES);
    }

    #[test]
    fn worker_slot_stays_busy_and_normalized_json_is_bounded() {
        let mut state = CaseState::default();
        let (send, receive) = mpsc::channel();
        state.pending = Some(Pending {
            receive,
            kind: WorkKind::Build,
        });
        state.case_id = "case-fixture".into();
        state.clear_build();
        assert_eq!(state.case_id, "case-fixture");
        state.poll();
        assert!(state.busy());
        send.send(Ok(WorkResult::Built(CaseFile {
            schema: 1,
            case_id: "case-fixture".into(),
            plan: None,
            external: Vec::new(),
        })))
        .unwrap();
        state.poll();
        assert!(!state.busy());
        let archive = state.archive.as_ref().unwrap();
        let value = normalized_json(&**archive, 128).unwrap();
        assert_eq!(value.last(), Some(&b'\n'));
        assert!(normalized_json(&**archive, value.len() - 1).is_err());
        assert_eq!(normalized_json(&**archive, value.len()).unwrap(), value);
    }

    #[test]
    fn empty_workspace_renders_at_two_widths_without_starting_io() {
        let mut state = CaseState::default();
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
            assert!(!state.busy() && state.archive.is_none() && state.comparison.is_none());
        }
    }
}
