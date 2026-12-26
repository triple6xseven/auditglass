//! Explicit, one-shot offline audit plans. The worker receives only typed
//! selected local paths. There are no targets, network calls, payloads, or
//! external tools in this workflow.

use crate::{
    plan_results,
    theme::{self, Palette},
};
use auditglass::{
    artifact,
    plan::{PlanReport, Profile, StepReport, StepStatus},
    plan_io::{self, PlanPaths},
    scope,
};
use eframe::egui::{self, Color32, Label, ProgressBar, RichText, TextEdit, Ui};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};

const CVE_TEXT_BYTES: usize = 8192;
const MAX_CVES: usize = 256;
const PLAN_STEPS: usize = 7;

#[derive(Clone, Copy)]
enum InputKind {
    Headers,
    Browser,
    Indicators,
    Advisories,
    Source,
    Metadata,
    Assets,
}

struct InputSpec {
    kind: InputKind,
    id: &'static str,
    title: &'static str,
    description: &'static str,
    extensions: &'static [&'static str],
}

const INPUTS: &[InputSpec] = &[
    InputSpec {
        kind: InputKind::Headers,
        id: "headers",
        title: "HTTP response headers",
        description: "Full header text or filtered JSON; coverage-aware review.",
        extensions: &["txt", "http", "json"],
    },
    InputSpec {
        kind: InputKind::Browser,
        id: "browser",
        title: "Browser inventory",
        description: "Aggregate page observations from a local JSON file.",
        extensions: &["json"],
    },
    InputSpec {
        kind: InputKind::Indicators,
        id: "indicators",
        title: "Indicator list",
        description: "Explicit IP, domain and SHA-256 text records.",
        extensions: &["txt"],
    },
    InputSpec {
        kind: InputKind::Advisories,
        id: "advisories",
        title: "Component advisories",
        description: "Local exact-version inventory and advisory JSON.",
        extensions: &["json"],
    },
    InputSpec {
        kind: InputKind::Source,
        id: "sql-source",
        title: "Python source review",
        description: "Static local source analysis; no code or SQL execution.",
        extensions: &["py"],
    },
    InputSpec {
        kind: InputKind::Metadata,
        id: "cve-references",
        title: "CVE reference metadata",
        description: "Local CSV metadata only; requires explicit CVE identifiers.",
        extensions: &["csv"],
    },
    InputSpec {
        kind: InputKind::Assets,
        id: "assets",
        title: "Asset inventory",
        description: "Imported service observation JSON, not discovery or scanning.",
        extensions: &["json"],
    },
];

impl InputKind {
    fn path(self, paths: &PlanPaths) -> &Option<PathBuf> {
        match self {
            Self::Headers => &paths.headers,
            Self::Browser => &paths.browser,
            Self::Indicators => &paths.indicators,
            Self::Advisories => &paths.advisories,
            Self::Source => &paths.source,
            Self::Metadata => &paths.metadata,
            Self::Assets => &paths.assets,
        }
    }

    fn path_mut(self, paths: &mut PlanPaths) -> &mut Option<PathBuf> {
        match self {
            Self::Headers => &mut paths.headers,
            Self::Browser => &mut paths.browser,
            Self::Indicators => &mut paths.indicators,
            Self::Advisories => &mut paths.advisories,
            Self::Source => &mut paths.source,
            Self::Metadata => &mut paths.metadata,
            Self::Assets => &mut paths.assets,
        }
    }
}

#[derive(Clone, Copy)]
struct ProgressStep {
    title: &'static str,
    status: StepStatus,
    observation_count: usize,
    detail: &'static str,
}

impl From<&StepReport> for ProgressStep {
    fn from(step: &StepReport) -> Self {
        // Progress carries terminal metadata only, not copies of potentially
        // large sanitized evidence values. The final report owns evidence.
        Self {
            title: step.title,
            status: step.status,
            observation_count: step.observation_count,
            detail: step.detail,
        }
    }
}

enum WorkerEvent {
    Step(ProgressStep),
    Finished(Result<PlanReport, &'static str>),
    Saved(Result<(), &'static str>),
}

struct Pending {
    receive: mpsc::Receiver<WorkerEvent>,
    cancel: Option<Arc<AtomicBool>>,
}

#[derive(Default)]
pub struct PlanState {
    profile: Profile,
    case_id: String,
    paths: PlanPaths,
    cve_text: String,
    pending: Option<Pending>,
    progress: Vec<ProgressStep>,
    report: Option<Arc<PlanReport>>,
    notice: Option<(&'static str, bool)>,
}

fn parse_cves(input: &str) -> Result<Vec<String>, &'static str> {
    if input.len() > CVE_TEXT_BYTES {
        return Err("CVE list is limited to 8192 UTF-8 bytes.");
    }
    let mut ids = BTreeSet::new();
    for token in input
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter(|v| !v.is_empty())
    {
        let Some((year, serial)) = token.strip_prefix("CVE-").and_then(|v| v.split_once('-'))
        else {
            return Err("Use explicit canonical CVE-YYYY-NNNN identifiers.");
        };
        if year.len() != 4
            || !year.bytes().all(|v| v.is_ascii_digit())
            || !(4..=19).contains(&serial.len())
            || !serial.bytes().all(|v| v.is_ascii_digit())
        {
            return Err("Use explicit canonical CVE-YYYY-NNNN identifiers.");
        }
        if !ids.insert(token) {
            return Err("Duplicate CVE identifier; keep each requested ID once.");
        }
        if ids.len() > MAX_CVES {
            return Err("At most 256 explicit CVE identifiers are supported.");
        }
    }
    Ok(ids.into_iter().map(str::to_owned).collect())
}

impl PlanState {
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }

    fn selected_count(&self) -> usize {
        INPUTS
            .iter()
            .filter(|spec| self.profile.includes(spec.id) && spec.kind.path(&self.paths).is_some())
            .count()
    }

    fn draft_ready(&self) -> Result<(), &'static str> {
        scope::validate_case_id(&self.case_id)?;
        let ordinary = INPUTS.iter().any(|spec| {
            spec.id != "cve-references"
                && self.profile.includes(spec.id)
                && spec.kind.path(&self.paths).is_some()
        });
        let reference = if self.profile.includes("cve-references") && self.paths.metadata.is_some()
        {
            !parse_cves(&self.cve_text)?.is_empty()
        } else {
            false
        };
        if ordinary || reference {
            Ok(())
        } else {
            Err(
                "Select at least one complete included input. CVE references require both a file and explicit IDs.",
            )
        }
    }

    fn run_paths(&self) -> Result<PlanPaths, &'static str> {
        self.draft_ready()?;
        let mut selected = PlanPaths::default();
        for spec in INPUTS {
            if self.profile.includes(spec.id) {
                *spec.kind.path_mut(&mut selected) = spec.kind.path(&self.paths).clone();
            }
        }
        if self.profile.includes("cve-references") && selected.metadata.is_some() {
            selected.cves = parse_cves(&self.cve_text)?;
            // A jointly incomplete reference step is not a request to read
            // the metadata file (which can be large). Other ready skills
            // still run; the reference step is explicitly Missing.
            if selected.cves.is_empty() {
                selected.metadata = None;
            }
        }
        Ok(selected)
    }

    fn start(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        let paths = match self.run_paths() {
            Ok(paths) => paths,
            Err(message) => {
                self.notice = Some((message, true));
                return;
            }
        };
        let case_id = self.case_id.clone();
        let profile = self.profile;
        let (send, receive) = mpsc::channel();
        let wake = ctx.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let started = std::thread::Builder::new()
            .name("auditglass-offline-plan".into())
            .spawn(move || {
                let report = plan_io::run_paths(&case_id, profile, &paths, &mut |step| {
                    let accepted = send
                        .send(WorkerEvent::Step(ProgressStep::from(step)))
                        .is_ok();
                    wake.request_repaint();
                    accepted && !worker_cancel.load(Ordering::Acquire)
                });
                let _ = send.send(WorkerEvent::Finished(report));
                wake.request_repaint();
            })
            .is_ok();
        if started {
            self.pending = Some(Pending {
                receive,
                cancel: Some(cancel),
            });
            self.report = None;
            self.progress.clear();
            self.notice = Some((
                "Opening selected bounded local evidence; awaiting the first terminal step.",
                false,
            ));
        } else {
            self.notice = Some(("Could not start the offline audit worker.", true));
        }
    }

    fn cancel(&mut self) {
        if let Some(cancel) = self
            .pending
            .as_ref()
            .and_then(|pending| pending.cancel.as_ref())
        {
            cancel.store(true, Ordering::Release);
            self.notice = Some((
                "Cancellation requested. Loading or the current skill may finish; remaining selected skills stop at the next boundary.",
                false,
            ));
        }
    }

    fn save(&mut self, ctx: &egui::Context, path: PathBuf) {
        if self.busy() {
            return;
        }
        let Some(report) = self.report.clone() else {
            return;
        };
        let (send, receive) = mpsc::channel();
        let wake = ctx.clone();
        if std::thread::Builder::new()
            .name("auditglass-save-plan".into())
            .spawn(move || {
                let result = serde_json::to_string_pretty(&*report)
                    .map_err(|_| "Cannot serialize the sanitized plan report.")
                    .and_then(|mut data| {
                        if !data.ends_with('\n') {
                            data.push('\n');
                        }
                        artifact::write_new(&path, data.as_bytes())
                    });
                let _ = send.send(WorkerEvent::Saved(result));
                wake.request_repaint();
            })
            .is_ok()
        {
            self.pending = Some(Pending {
                receive,
                cancel: None,
            });
            self.notice = Some((
                "Writing a new sanitized JSON report. Existing files are not overwritten.",
                false,
            ));
        } else {
            self.notice = Some(("Could not start the local report writer.", true));
        }
    }

    pub fn poll(&mut self) {
        // The core emits one terminal update per registered step, then one
        // final report. Draining these small updates does not block the UI.
        while let Some(pending) = &self.pending {
            match pending.receive.try_recv() {
                Ok(WorkerEvent::Step(step)) => {
                    if self.progress.len() < PLAN_STEPS {
                        self.progress.push(step);
                    }
                }
                Ok(WorkerEvent::Finished(result)) => {
                    self.pending = None;
                    match result {
                        Ok(report) => {
                            let incomplete =
                                report.cancelled > 0 || report.failed > 0 || report.missing > 0;
                            self.report = Some(Arc::new(report));
                            self.notice = Some((
                                if incomplete {
                                    "Plan ended with missing, failed or cancelled steps. Review the report."
                                } else {
                                    "All included steps completed. Excluded checks were not run."
                                },
                                incomplete,
                            ));
                        }
                        Err(message) => self.notice = Some((message, true)),
                    }
                }
                Ok(WorkerEvent::Saved(result)) => {
                    self.pending = None;
                    self.notice = Some(match result {
                        Ok(()) => ("Sanitized plan JSON saved to a new file.", false),
                        Err(message) => (message, true),
                    });
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.pending = None;
                    self.notice = Some(("The local worker ended unexpectedly.", true));
                }
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }
    }
}

fn label(ui: &mut Ui, value: impl Into<String>, size: f32, color: Color32, strong: bool) {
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

fn profile_label(profile: Profile) -> &'static str {
    match profile {
        Profile::Web => "Web",
        Profile::Code => "Code",
        Profile::Inventory => "Inventory",
        Profile::Full => "Full",
    }
}

fn profile_description(profile: Profile) -> &'static str {
    match profile {
        Profile::Web => "Response headers, browser inventory and supplied indicators.",
        Profile::Code => "Python source review, component advisories and CVE reference metadata.",
        Profile::Inventory => {
            "Asset observations, indicators, advisories and CVE reference metadata."
        }
        Profile::Full => {
            "All seven offline checks using only the applicable, selected evidence files."
        }
    }
}

fn file_caption(path: &Path) -> String {
    // Display only the basename in the selection UI, never the full path.
    // Keep the original PathBuf unchanged for the subsequent explicit read.
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    name.chars()
        .take(96)
        .map(|ch| if ch.is_control() { '�' } else { ch })
        .collect()
}

fn choose_input(ui: &mut Ui, state: &mut PlanState, spec: &InputSpec, p: Palette) {
    card(ui, p, |ui| {
        label(ui, spec.title, 15.0, p.text, true);
        label(ui, spec.description, 12.5, p.muted, false);
        ui.horizontal_wrapped(|ui| {
            if let Some(path) = spec.kind.path(&state.paths) {
                label(
                    ui,
                    format!("SELECTED · {}", file_caption(path)),
                    12.5,
                    p.accent2,
                    true,
                );
            } else {
                label(ui, "UNSELECTED · step will be missing", 12.5, p.muted, true);
            }
            if ui.button("Choose file…").clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .set_title(spec.title)
                    .add_filter("Local evidence", spec.extensions)
                    .pick_file()
            {
                match artifact::validate_path(&path) {
                    Ok(()) => *spec.kind.path_mut(&mut state.paths) = Some(path),
                    Err(message) => state.notice = Some((message, true)),
                }
            }
            if ui
                .add_enabled(
                    spec.kind.path(&state.paths).is_some(),
                    egui::Button::new("Remove"),
                )
                .clicked()
            {
                *spec.kind.path_mut(&mut state.paths) = None;
            }
        });
        if spec.id == "cve-references" {
            label(
                ui,
                "Explicit CVEs (comma or space separated)",
                12.5,
                p.text,
                true,
            );
            ui.add(
                TextEdit::singleline(&mut state.cve_text)
                    .char_limit(CVE_TEXT_BYTES)
                    .hint_text("CVE-2026-1234, CVE-2026-5678")
                    .desired_width(ui.available_width()),
            );
            if state.paths.metadata.is_some() {
                match parse_cves(&state.cve_text) {
                    Ok(ids) if ids.is_empty() => label(
                        ui,
                        "Missing CVEs: the reference step remains missing; this file is not read.",
                        12.0,
                        p.muted,
                        false,
                    ),
                    Ok(ids) => label(
                        ui,
                        format!("{} explicit identifiers", ids.len()),
                        12.0,
                        p.accent2,
                        false,
                    ),
                    Err(message) => {
                        label(ui, message, 12.0, Color32::from_rgb(248, 145, 145), false)
                    }
                }
            } else {
                label(
                    ui,
                    "A metadata file and at least one explicit ID are both required for this step.",
                    12.0,
                    p.muted,
                    false,
                );
            }
        }
    });
}

fn status_text(status: StepStatus) -> &'static str {
    match status {
        StepStatus::Completed => "COMPLETED",
        StepStatus::Missing => "MISSING",
        StepStatus::Failed => "FAILED",
        StepStatus::Excluded => "EXCLUDED",
        StepStatus::Cancelled => "CANCELLED",
    }
}

fn status_color(status: StepStatus, p: Palette) -> Color32 {
    match status {
        StepStatus::Completed => p.accent2,
        StepStatus::Missing | StepStatus::Cancelled => Color32::from_rgb(240, 189, 102),
        StepStatus::Failed => Color32::from_rgb(248, 145, 145),
        StepStatus::Excluded => p.muted,
    }
}

fn progress_view(ui: &mut Ui, state: &mut PlanState, p: Palette) {
    card(ui, p, |ui| {
        label(ui, "Offline plan progress", 19.0, p.text, true);
        ui.add(
            ProgressBar::new(state.progress.len() as f32 / PLAN_STEPS as f32).text(format!(
                "{} / {} terminal steps (including excluded)",
                state.progress.len(),
                PLAN_STEPS
            )),
        );
        let cancelling = state
            .pending
            .as_ref()
            .and_then(|pending| pending.cancel.as_ref())
            .is_some_and(|flag| flag.load(Ordering::Acquire));
        if state.progress.is_empty() {
            label(
                ui,
                "Loading selected bounded evidence. Step completion will appear as the worker reports it.",
                13.0,
                p.muted,
                false,
            );
        }
        for step in &state.progress {
            ui.horizontal_wrapped(|ui| {
                label(
                    ui,
                    status_text(step.status),
                    12.0,
                    status_color(step.status, p),
                    true,
                );
                label(ui, step.title, 13.0, p.text, true);
                if step.status == StepStatus::Completed {
                    label(
                        ui,
                        format!("{} observation(s)", step.observation_count),
                        12.0,
                        p.muted,
                        false,
                    );
                }
            });
            label(ui, step.detail, 12.0, p.muted, false);
        }
        if ui
            .add_enabled(!cancelling, egui::Button::new("Cancel after current skill"))
            .clicked()
        {
            state.cancel();
        }
        if cancelling {
            label(
                ui,
                "Cancellation requested; waiting for a skill boundary.",
                13.0,
                p.accent2,
                true,
            );
        }
        ui.horizontal(|ui| {
            ui.spinner();
            label(
                ui,
                "One local worker only. No target traffic.",
                12.0,
                p.muted,
                false,
            );
        });
    });
}

/// Render the one-click local evidence plan. File I/O is only triggered by
/// explicit Run/Save actions and takes place on a typed worker.
pub fn show(ui: &mut Ui, state: &mut PlanState, palette: Palette) {
    let p = palette;
    state.poll();
    label(ui, "AUDIT STUDIO  /  OFFLINE PLAN", 12.0, p.accent2, true);
    label(ui, "Run a structured audit plan", 26.0, p.text, true);
    label(
        ui,
        "Select a profile and local evidence once. One explicit run executes the included checks in a fixed order; missing or excluded inputs never become successful checks.",
        14.0,
        p.muted,
        false,
    );
    label(
        ui,
        "This plan never sends a request. Use the separate Live Web Check for a single explicitly authorized endpoint.",
        13.0,
        p.muted,
        false,
    );
    ui.add_space(8.0);
    ui.add_enabled_ui(!state.busy(), |ui| {
        card(ui, p, |ui| {
            label(ui, "01  /  Profile and case", 18.0, p.text, true);
            ui.horizontal_wrapped(|ui| {
                for profile in Profile::ALL {
                    ui.selectable_value(&mut state.profile, profile, profile_label(profile));
                }
            });
            label(ui, profile_description(state.profile), 13.0, p.accent2, false);
            label(ui, "Case ID (1–64 ASCII letters, digits, hyphens or underscores)", 12.5, p.muted, false);
            ui.add(TextEdit::singleline(&mut state.case_id).char_limit(64).hint_text("case-local-001").desired_width(ui.available_width()));
        });
        ui.add_space(10.0);
        label(ui, "02  /  Included local inputs", 18.0, p.text, true);
        let profile = state.profile;
        for spec in INPUTS {
            if profile.includes(spec.id) {
                choose_input(ui, state, spec, p);
                ui.add_space(4.0);
            }
        }
        let excluded: Vec<_> = INPUTS.iter().filter(|spec| !state.profile.includes(spec.id)).map(|spec| spec.title).collect();
        if !excluded.is_empty() {
            label(ui, format!("Excluded by {} profile (not read): {}", profile_label(state.profile), excluded.join(", ")), 12.0, p.muted, false);
        }
        ui.add_space(8.0);
        card(ui, p, |ui| {
            let included = INPUTS.iter().filter(|spec| state.profile.includes(spec.id)).count();
            label(ui, format!("03  /  {} of {} included files selected", state.selected_count(), included), 18.0, p.text, true);
            label(ui, "Selections are local session data. The worker reads only included paths, and no raw inputs are exported.", 12.5, p.muted, false);
            let ready = state.draft_ready();
            if let Err(message) = ready {
                label(ui, message, 13.0, p.muted, false);
            }
            ui.horizontal_wrapped(|ui| {
                let run = egui::Button::new(RichText::new("Run plan").strong().color(p.on_accent)).fill(p.accent);
                if ui.add_enabled(ready.is_ok(), run).clicked() {
                    state.start(ui.ctx());
                }
                if ui.add_enabled(!state.busy(), egui::Button::new("Clear selections and results")).clicked() {
                    *state = PlanState::default();
                }
            });
        });
    });
    ui.add_space(10.0);
    if state
        .pending
        .as_ref()
        .is_some_and(|pending| pending.cancel.is_some())
    {
        progress_view(ui, state, p);
    } else if state.pending.is_some() {
        ui.horizontal(|ui| {
            ui.spinner();
            label(ui, "Writing local sanitized report…", 13.0, p.muted, false);
        });
    }
    if let Some((notice, error)) = state.notice {
        label(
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
    if let Some(report) = state.report.clone() {
        ui.add_space(10.0);
        card(ui, p, |ui| {
            label(ui, "04  /  Last run report", 18.0, p.text, true);
            label(
                ui,
                "This is the stored result of the last run, not the current editable draft. A partial plan is not a security certification.",
                12.5,
                p.muted,
                false,
            );
            if ui
                .add_enabled(
                    !state.busy(),
                    egui::Button::new("Save sanitized plan JSON…"),
                )
                .clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .set_title("Create sanitized plan report")
                    .set_file_name("auditglass-plan.json")
                    .add_filter("JSON report", &["json"])
                    .save_file()
            {
                state.save(ui.ctx(), path);
            }
        });
        plan_results::show(ui, &report, p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_profile_passes_only_web_paths_even_when_other_draft_files_are_selected() {
        let state = PlanState {
            profile: Profile::Web,
            case_id: "case-fixture".into(),
            paths: PlanPaths {
                headers: Some("selected-headers.txt".into()),
                source: Some("excluded.py".into()),
                metadata: Some("excluded.csv".into()),
                assets: Some("excluded.json".into()),
                ..Default::default()
            },
            cve_text: "unrelated invalid text".into(),
            ..Default::default()
        };
        let run = state.run_paths().unwrap();
        assert_eq!(
            run.headers.as_deref(),
            Some(Path::new("selected-headers.txt"))
        );
        assert!(
            run.source.is_none()
                && run.metadata.is_none()
                && run.assets.is_none()
                && run.cves.is_empty()
        );
        assert_eq!(state.selected_count(), 1);
    }

    #[test]
    fn cves_validate_exact_bounded_syntax_and_allow_missing_joint_input() {
        assert_eq!(
            parse_cves("CVE-2026-1234, CVE-2025-0001").unwrap(),
            ["CVE-2025-0001", "CVE-2026-1234"]
        );
        for bad in [
            "CVE-2026-123",
            "cve-2026-1234",
            "CVE-2026-1234;foo",
            "CVE-2026-1234 CVE-2026-1234",
        ] {
            assert!(parse_cves(bad).is_err());
        }
        assert!(parse_cves(&"x".repeat(CVE_TEXT_BYTES + 1)).is_err());
        let state = PlanState {
            profile: Profile::Code,
            case_id: "case-fixture".into(),
            paths: PlanPaths {
                metadata: Some("selected.csv".into()),
                source: Some("selected.py".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let run = state.run_paths().unwrap();
        assert!(run.cves.is_empty() && run.metadata.is_none());
        assert_eq!(run.source.as_deref(), Some(Path::new("selected.py")));
    }

    #[test]
    fn cancellation_keeps_worker_slot_and_marks_boundary_flag() {
        let mut state = PlanState::default();
        let (send, receive) = mpsc::channel();
        let flag = Arc::new(AtomicBool::new(false));
        state.pending = Some(Pending {
            receive,
            cancel: Some(Arc::clone(&flag)),
        });
        state.cancel();
        assert!(flag.load(Ordering::Acquire));
        state.poll();
        assert!(state.busy());
        send.send(WorkerEvent::Finished(Err("synthetic result")))
            .unwrap();
        state.poll();
        assert!(!state.busy());
        assert!(state.report.is_none());
    }

    #[test]
    fn profiles_render_without_opening_any_artifact_or_target() {
        let p = crate::theme::Theme::NetworkStudio.palette();
        for profile in Profile::ALL {
            let mut state = PlanState {
                profile,
                case_id: "fixture".into(),
                ..Default::default()
            };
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
                assert!(!state.busy() && state.report.is_none());
            }
        }
    }
}
