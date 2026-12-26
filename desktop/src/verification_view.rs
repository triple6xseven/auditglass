//! Explicit local-lab verification. Loading a manifest only parses a bounded
//! local file. A separate, single-use authorization is required before a
//! sequential run against exactly the admitted numeric-loopback endpoints.
//! No raw HTTP data, endpoint paths, or manifest file paths are exported.

use crate::{
    theme::{self, Palette},
    verification_runner,
};
use auditglass::{
    artifact,
    verification::{
        LabManifest, LabReport, MAX_MANIFEST_BYTES, ProbeResult, ProbeState, parse_manifest,
    },
};
use eframe::egui::{self, Color32, Label, RichText, Ui};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};

// Four admitted probes and bounded, catalog-only rule sets give a much smaller
// normal report; keep a second explicit export cap across the desktop boundary.
const MAX_REPORT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkKind {
    Load,
    Verify,
    Save,
}

enum WorkResult {
    Loaded(LabManifest),
    Verified(LabReport),
    Saved,
}

struct Progress {
    id: String,
    state: ProbeState,
    recorded: usize,
}

enum Event {
    Progress(Progress),
    Finished(Result<WorkResult, &'static str>),
}

struct Pending {
    receive: mpsc::Receiver<Event>,
    kind: WorkKind,
    cancel: Option<Arc<AtomicBool>>,
    progress: Option<Progress>,
}

#[derive(Default)]
pub struct VerificationState {
    manifest: Option<Arc<LabManifest>>,
    authorized: bool,
    report: Option<Arc<LabReport>>,
    pending: Option<Pending>,
    notice: Option<(&'static str, bool)>,
}

impl Drop for VerificationState {
    fn drop(&mut self) {
        // On application exit, request that the runner stop at its next
        // boundary. Do not treat cancellation as aborting in-flight HTTP.
        self.cancel();
    }
}

fn normalized_json(report: &LabReport) -> Result<Vec<u8>, &'static str> {
    // All report fields come from the bounded canonical core report builder,
    // not the source file or untrusted raw HTTP response.
    let mut bytes = serde_json::to_vec(report).map_err(|_| "Cannot encode verification JSON.")?;
    if bytes.len() >= MAX_REPORT_BYTES {
        return Err("Normalized verification report exceeds the byte limit.");
    }
    bytes.push(b'\n');
    Ok(bytes)
}

impl VerificationState {
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }

    fn can_run(&self) -> bool {
        !self.busy()
            && self.authorized
            && self
                .manifest
                .as_ref()
                .is_some_and(|manifest| !manifest.probes().is_empty())
    }

    fn take_admission(&mut self) -> Option<Arc<LabManifest>> {
        if !self.can_run() {
            return None;
        }
        // A fresh run always requires a fresh confirmation. The admitted
        // manifest is immutable and bound to this particular authorization.
        self.authorized = false;
        self.manifest.clone()
    }

    fn replace_manifest(&mut self, manifest: Option<LabManifest>) {
        self.authorized = false;
        self.manifest = manifest.map(Arc::new);
        self.report = None;
    }

    fn spawn(
        &mut self,
        ctx: &egui::Context,
        kind: WorkKind,
        cancel: Option<Arc<AtomicBool>>,
        work: impl FnOnce(&mpsc::Sender<Event>, &egui::Context) -> Result<WorkResult, &'static str>
        + Send
        + 'static,
    ) -> bool {
        if self.busy() {
            return false;
        }
        let (send, receive) = mpsc::channel();
        let wake = ctx.clone();
        if std::thread::Builder::new()
            .name("auditglass-verification".into())
            .spawn(move || {
                let result = work(&send, &wake);
                let _ = send.send(Event::Finished(result));
                wake.request_repaint();
            })
            .is_err()
        {
            self.notice = Some(("Could not start the verification worker.", true));
            return false;
        }
        self.pending = Some(Pending {
            receive,
            kind,
            cancel,
            progress: None,
        });
        true
    }

    fn load(&mut self, ctx: &egui::Context, path: PathBuf) {
        if self.busy() {
            return;
        }
        // Choosing a new file discards the old authorization, even when the
        // selection fails validation or the worker cannot be started.
        self.replace_manifest(None);
        if self.spawn(ctx, WorkKind::Load, None, move |_, _| {
            let text = artifact::read_exact(&path, MAX_MANIFEST_BYTES)?;
            parse_manifest(&text).map(WorkResult::Loaded)
        }) {
            self.notice = Some((
                "Reading and validating the local lab manifest; no requests are sent.",
                false,
            ));
        }
    }

    fn run(&mut self, ctx: &egui::Context) {
        let Some(manifest) = self.take_admission() else {
            return;
        };
        // Never allow an older report to masquerade as an in-progress or
        // failed repeat. The confirmation was already consumed above.
        self.report = None;
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        if self.spawn(ctx, WorkKind::Verify, Some(cancel), move |send, wake| {
            let mut recorded = 0usize;
            let report =
                verification_runner::run(&manifest, true, &worker_cancel, &mut |result| {
                    recorded += 1;
                    let _ = send.send(Event::Progress(Progress {
                        id: result.id.clone(),
                        state: result.state,
                        recorded,
                    }));
                    wake.request_repaint();
                })?;
            Ok(WorkResult::Verified(report))
        }) {
            self.notice = Some((
                "Running the explicitly authorized loopback verification.",
                false,
            ));
        }
    }

    fn cancel(&self) {
        if let Some(cancel) = self
            .pending
            .as_ref()
            .and_then(|pending| pending.cancel.as_ref())
        {
            cancel.store(true, Ordering::Release);
        }
    }

    fn save(&mut self, ctx: &egui::Context, path: PathBuf) {
        let Some(report) = self.report.clone() else {
            return;
        };
        if self.spawn(ctx, WorkKind::Save, None, move |_, _| {
            let bytes = normalized_json(&report)?;
            artifact::write_new(&path, &bytes)?;
            Ok(WorkResult::Saved)
        }) {
            self.notice = Some(("Writing a new normalized verification report…", false));
        }
    }

    fn clear(&mut self) {
        if !self.busy() {
            self.replace_manifest(None);
            self.notice = Some((
                "Manifest, authorization and results cleared from this session.",
                false,
            ));
        }
    }

    pub fn poll(&mut self) {
        // One worker can emit at most four progress rows and one terminal
        // event. Read all available events so completion never waits a frame.
        loop {
            let Some(pending) = self.pending.as_mut() else {
                return;
            };
            let event = match pending.receive.try_recv() {
                Ok(event) => event,
                Err(mpsc::TryRecvError::Empty) => return,
                Err(mpsc::TryRecvError::Disconnected) => {
                    Event::Finished(Err("The verification worker ended unexpectedly."))
                }
            };
            match event {
                Event::Progress(progress) => {
                    if pending.kind == WorkKind::Verify {
                        pending.progress = Some(progress);
                    }
                }
                Event::Finished(result) => {
                    let kind = pending.kind;
                    self.pending = None;
                    match (kind, result) {
                        (WorkKind::Load, Ok(WorkResult::Loaded(manifest))) => {
                            self.replace_manifest(Some(manifest));
                            self.notice = Some((
                                "Manifest admitted. Review the exact requests and confirm before running.",
                                false,
                            ));
                        }
                        (WorkKind::Verify, Ok(WorkResult::Verified(report))) => {
                            self.report = Some(Arc::new(report));
                            self.notice = Some((
                                "Verification ended. Inspect matches, mismatches and unassessed probes separately.",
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
                                    .unwrap_or("Unexpected verification worker result."),
                                true,
                            ));
                        }
                    }
                    return;
                }
            }
        }
    }
}

const AMBER: Color32 = Color32::from_rgb(240, 189, 102);
const RED: Color32 = Color32::from_rgb(248, 145, 145);

fn text(ui: &mut Ui, value: impl Into<String>, size: f32, color: Color32, bold: bool) {
    let rich = RichText::new(value).size(size).color(color);
    ui.add(
        Label::new(if bold { rich.strong() } else { rich })
            .wrap()
            .selectable(false),
    );
}

fn code(ui: &mut Ui, value: impl Into<String>, color: Color32) {
    ui.add(
        Label::new(RichText::new(value).monospace().size(13.0).color(color))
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

fn state_label(state: ProbeState) -> &'static str {
    match state {
        ProbeState::Matched => "Matched",
        ProbeState::Mismatched => "Mismatched",
        ProbeState::Partial => "Partial",
        ProbeState::Error => "Error / unassessed",
        ProbeState::Cancelled => "Cancelled / unassessed",
    }
}

fn state_color(state: ProbeState, p: Palette) -> Color32 {
    match state {
        ProbeState::Matched => p.accent2,
        ProbeState::Partial => AMBER,
        ProbeState::Mismatched => AMBER,
        ProbeState::Error => RED,
        ProbeState::Cancelled => p.muted,
    }
}

fn rule_list(ui: &mut Ui, name: &str, values: &[String], empty: &str, p: Palette) {
    text(ui, name, 12.5, p.muted, true);
    if values.is_empty() {
        text(ui, empty, 13.0, p.text, false);
    } else {
        code(ui, values.join(", "), p.text);
    }
}

fn input_controls(ui: &mut Ui, state: &mut VerificationState, p: Palette) {
    card(ui, p, |ui| {
        text(ui, "01  /  Choose a local lab manifest", 18.0, p.text, true);
        text(
            ui,
            "Schema 1 JSON · one to four distinct probes · 32 KiB maximum. Loading a manifest never opens a connection. Only operator-owned test services are in scope.",
            13.0,
            p.muted,
            false,
        );
        ui.horizontal_wrapped(|ui| {
            let select = egui::Button::new(
                RichText::new("Choose manifest JSON…")
                    .strong()
                    .color(p.on_accent),
            )
            .fill(p.accent);
            if ui.add_enabled(!state.busy(), select).clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .set_title("Choose explicit local lab manifest")
                    .add_filter("Local manifest JSON", &["json"])
                    .pick_file()
            {
                state.load(ui.ctx(), path);
            }
            if ui
                .add_enabled(
                    !state.busy() && (state.manifest.is_some() || state.report.is_some()),
                    egui::Button::new("Clear session"),
                )
                .clicked()
            {
                state.clear();
            }
        });
        if let Some((notice, error)) = state.notice {
            text(ui, notice, 13.0, if error { RED } else { p.accent2 }, true);
        }
        if let Some(pending) = state.pending.as_ref() {
            match pending.kind {
                WorkKind::Load | WorkKind::Save => {
                    ui.horizontal_wrapped(|ui| {
                        ui.spinner();
                        text(
                            ui,
                            if pending.kind == WorkKind::Load {
                                "Validating local file"
                            } else {
                                "Saving new report"
                            },
                            13.0,
                            p.text,
                            false,
                        );
                    });
                }
                WorkKind::Verify => {} // displayed alongside run controls
            }
        }
    });
}

fn review_and_run(ui: &mut Ui, state: &mut VerificationState, p: Palette) {
    card(ui, p, |ui| {
        text(ui, "02  /  Review scope and authorize", 18.0, p.text, true);
        let Some(manifest) = state.manifest.clone() else {
            text(
                ui,
                "No admitted manifest. First choose a valid local JSON file; running verification is unavailable.",
                13.0,
                p.muted,
                false,
            );
            return;
        };
        text(
            ui,
            format!(
                "Case {}  ·  {} explicit requests",
                manifest.case_id(),
                manifest.probes().len()
            ),
            16.0,
            p.text,
            true,
        );
        text(
            ui,
            "Scope is exactly these HTTP HEAD requests to numeric loopback. Requests are sequential, with no redirects, retries, authentication, cookies, crawling, or endpoint discovery.",
            13.0,
            p.muted,
            false,
        );
        for (index, probe) in manifest.probes().iter().enumerate() {
            ui.separator();
            text(
                ui,
                format!("{:02}  /  {}", index + 1, probe.id()),
                13.0,
                p.accent2,
                true,
            );
            // Deliberately show the whole validated endpoint as non-clickable
            // text, including the path, before authorization. Never truncate
            // the scope preview or ask the user to infer it from a label.
            code(ui, format!("HEAD {}", probe.endpoint()), p.text);
            text(
                ui,
                format!("Expected HTTP {}", probe.expected_status()),
                14.0,
                p.text,
                true,
            );
            rule_list(
                ui,
                "Expected response-header rule IDs",
                probe.expected_rules(),
                "None expected (exact empty set).",
                p,
            );
        }
        ui.separator();
        ui.add_enabled_ui(!state.busy(), |ui| {
            ui.checkbox(&mut state.authorized, "I own or am explicitly authorized to test every listed local endpoint and approve these exact HEAD requests for one run.");
        });
        let run = egui::Button::new(
            RichText::new("Run authorized verification")
                .strong()
                .color(p.on_accent),
        )
        .fill(p.accent);
        if ui.add_enabled(state.can_run(), run).clicked() {
            state.run(ui.ctx());
        }
        text(
            ui,
            "Confirmation is consumed by each run. A new selection or repeat requires a new confirmation. Nothing runs automatically.",
            12.5,
            p.muted,
            false,
        );
        if let Some(pending) = &state.pending
            && pending.kind == WorkKind::Verify
        {
            let cancelled = pending
                .cancel
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire));
            let completed = pending
                .progress
                .as_ref()
                .map_or(0, |progress| progress.recorded);
            let total = manifest.probes().len();
            ui.add(
                egui::ProgressBar::new((completed as f32 / total as f32).clamp(0.0, 1.0))
                    .text(format!("{completed} / {total} outcomes recorded")),
            );
            if let Some(progress) = &pending.progress {
                text(
                    ui,
                    format!("Latest: {} · {}", progress.id, state_label(progress.state)),
                    13.0,
                    state_color(progress.state, p),
                    true,
                );
            }
            if ui
                .add_enabled(!cancelled, egui::Button::new("Cancel remaining requests"))
                .clicked()
            {
                state.cancel();
            }
            text(
                ui,
                if cancelled {
                    "Cancellation requested. The current request must finish or time out; later probes will be marked unassessed."
                } else {
                    "Cancellation stops at the next request boundary; the current request may finish or time out."
                },
                12.5,
                if cancelled { AMBER } else { p.muted },
                false,
            );
        }
    });
}

fn result_metrics(ui: &mut Ui, report: &LabReport, p: Palette) {
    let values = [
        ("Matched", report.matched, p.accent2),
        ("Mismatched", report.mismatched, AMBER),
        ("Partial", report.partial, AMBER),
        ("Errors", report.errors, RED),
        ("Cancelled", report.cancelled, p.muted),
    ];
    let columns = if ui.available_width() >= 660.0 { 5 } else { 2 };
    for row in values.chunks(columns) {
        ui.columns(row.len(), |cols| {
            for (ui, (name, count, color)) in cols.iter_mut().zip(row) {
                text(ui, *name, 12.5, *color, true);
                text(ui, count.to_string(), 24.0, p.text, true);
            }
        });
    }
}

fn probe_result(ui: &mut Ui, probe: &ProbeResult, p: Palette) {
    ui.horizontal_wrapped(|ui| {
        text(ui, &probe.id, 16.0, p.text, true);
        text(
            ui,
            state_label(probe.state),
            14.0,
            state_color(probe.state, p),
            true,
        );
    });
    text(
        ui,
        format!("Expected HTTP {}", probe.expected_status),
        13.0,
        p.text,
        true,
    );
    if let Some(status) = probe.status {
        text(ui, format!("Observed HTTP {status}"), 13.0, p.text, true);
        if let Some(elapsed) = probe.elapsed_ms {
            text(
                ui,
                format!("Elapsed request time: {elapsed} ms"),
                12.5,
                p.muted,
                false,
            );
        }
        if let Some(matches) = probe.matches {
            text(
                ui,
                if matches {
                    "Literal status and rule-ID sets match."
                } else {
                    "Literal status or rule-ID sets differ."
                },
                13.0,
                state_color(probe.state, p),
                true,
            );
        }
        if probe.state == ProbeState::Partial {
            text(
                ui,
                "Coverage remains partial even when the literal expectation matches.",
                13.0,
                AMBER,
                true,
            );
        }
        rule_list(
            ui,
            "Expected rule IDs",
            &probe.expected_rules,
            "None expected.",
            p,
        );
        rule_list(
            ui,
            "Observed rule IDs",
            &probe.observed_rules,
            "None recorded by the applied rules.",
            p,
        );
        rule_list(
            ui,
            "Expected but not observed",
            &probe.missing_rules,
            "None.",
            p,
        );
        rule_list(
            ui,
            "Unexpected observations",
            &probe.unexpected_rules,
            "None.",
            p,
        );
    } else {
        rule_list(
            ui,
            "Expected rule IDs",
            &probe.expected_rules,
            "None expected.",
            p,
        );
        text(
            ui,
            "No completed response available. Observed status and rules were not assessed; no missing or unexpected rule set is inferred.",
            13.0,
            AMBER,
            true,
        );
    }
    text(ui, probe.note, 12.5, p.muted, false);
}

fn report_results(ui: &mut Ui, state: &mut VerificationState, p: Palette) {
    card(ui, p, |ui| {
        text(ui, "03  /  Verification results", 18.0, p.text, true);
        let Some(report) = state.report.clone() else {
            text(
                ui,
                "No completed verification report in this session. Missing or pending results do not imply a clean service.",
                13.0,
                p.muted,
                false,
            );
            return;
        };
        text(
            ui,
            format!(
                "Case {}  ·  {} probe outcomes",
                report.case_id,
                report.probes.len()
            ),
            16.0,
            p.text,
            true,
        );
        result_metrics(ui, &report, p);
        text(
            ui,
            "Matched means a literal diagnostic expectation was met. This is not a safety certification, vulnerability validation, or remediation proof. Partial, error and cancelled outcomes are not successful full assessments.",
            13.0,
            p.muted,
            false,
        );
        if ui
            .add_enabled(
                !state.busy(),
                egui::Button::new("Save normalized verification JSON…"),
            )
            .clicked()
            && let Some(path) = rfd::FileDialog::new()
                .set_title("Create normalized local verification report")
                .set_file_name("auditglass-verification.json")
                .add_filter("JSON report", &["json"])
                .save_file()
        {
            state.save(ui.ctx(), path);
        }
        text(
            ui,
            "Export includes operator-defined case and probe IDs, expected/observed rule IDs and statuses, timing and outcome counts. It excludes endpoint paths, raw headers and the manifest source file path.",
            12.5,
            p.muted,
            false,
        );
        for probe in &report.probes {
            ui.separator();
            probe_result(ui, probe, p);
        }
    });
}

pub fn show(ui: &mut Ui, state: &mut VerificationState, p: Palette) {
    state.poll();
    text(
        ui,
        "LOCAL LAB  /  EXPLICIT VERIFICATION",
        12.0,
        p.accent2,
        true,
    );
    text(ui, "Verification lab", 26.0, p.text, true);
    text(
        ui,
        "Compare a finite set of declared HTTP status and header-rule expectations with observations from services you control on your own machine.",
        14.0,
        p.muted,
        false,
    );
    text(
        ui,
        "REVIEW   →   AUTHORIZE   →   VERIFY   →   SAVE",
        12.5,
        p.accent,
        true,
    );
    ui.add_space(8.0);
    input_controls(ui, state, p);
    ui.add_space(10.0);
    review_and_run(ui, state, p);
    ui.add_space(10.0);
    report_results(ui, state, p);
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditglass::{
        Finding, Severity,
        verification::{cancelled, error, evaluate, report},
    };

    fn fixture() -> LabManifest {
        parse_manifest(r#"{"schema":1,"case_id":"synthetic-lab","probes":[{"id":"a","port":39001,"path":"/explicit-source-path","expected_status":200,"expected_rules":["hsts.absent"]},{"id":"b","port":39002,"path":"/","expected_status":200,"expected_rules":["header.projection-redacted"]},{"id":"c","port":39003,"path":"/","expected_status":204,"expected_rules":[]},{"id":"d","port":39004,"path":"/","expected_status":200,"expected_rules":[]}]}"#).unwrap()
    }

    fn finding(id: &'static str) -> Finding {
        Finding {
            id,
            severity: Severity::Info,
            title: "",
            detail: String::new(),
        }
    }

    fn outcomes(manifest: &LabManifest) -> LabReport {
        let probes = manifest.probes();
        report(
            manifest,
            vec![
                evaluate(&probes[0], 200, 3, &[finding("hsts.absent")]).unwrap(),
                evaluate(&probes[1], 200, 4, &[finding("header.projection-redacted")]).unwrap(),
                error(&probes[2]),
                cancelled(&probes[3]),
            ],
        )
        .unwrap()
    }

    #[test]
    fn exact_manifest_authorization_is_single_use_and_replacement_invalidates_it() {
        // Only tests admission, never calls a runner with successful consent.
        let mut state = VerificationState::default();
        assert!(!state.can_run() && state.take_admission().is_none());
        state.replace_manifest(Some(fixture()));
        assert!(!state.can_run() && state.take_admission().is_none());
        state.authorized = true;
        assert!(state.can_run());
        let admitted = state.take_admission().unwrap();
        assert_eq!(
            admitted.probes()[0].endpoint(),
            "http://127.0.0.1:39001/explicit-source-path"
        );
        assert!(!state.authorized && state.take_admission().is_none());
        state.authorized = true;
        state.report = Some(Arc::new(outcomes(&admitted)));
        state.replace_manifest(Some(fixture()));
        assert!(!state.authorized && state.report.is_none());
        assert!(!state.busy());
        state.clear();
        assert!(state.manifest.is_none());
    }

    #[test]
    fn typed_events_keep_pending_until_terminal_and_cancel_only_sets_flag() {
        let manifest = fixture();
        let mut state = VerificationState::default();
        state.replace_manifest(Some(manifest.clone()));
        state.authorized = true;
        let (send, receive) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        state.pending = Some(Pending {
            receive,
            kind: WorkKind::Verify,
            cancel: Some(cancel.clone()),
            progress: None,
        });
        assert!(!state.can_run());
        state.cancel();
        assert!(cancel.load(Ordering::Acquire));
        assert!(state.busy());
        send.send(Event::Progress(Progress {
            id: "a".into(),
            state: ProbeState::Matched,
            recorded: 1,
        }))
        .unwrap();
        state.poll();
        assert!(state.busy() && state.report.is_none());
        assert_eq!(
            state
                .pending
                .as_ref()
                .unwrap()
                .progress
                .as_ref()
                .unwrap()
                .recorded,
            1
        );
        send.send(Event::Finished(Ok(WorkResult::Verified(outcomes(
            &manifest,
        )))))
        .unwrap();
        state.poll();
        assert!(!state.busy());
        assert_eq!(state.report.as_ref().unwrap().partial, 1);
    }

    #[test]
    fn normalized_export_omits_scope_paths_and_does_not_infer_missing_rules() {
        let report = outcomes(&fixture());
        let bytes = normalized_json(&report).unwrap();
        assert_eq!(bytes.last(), Some(&b'\n'));
        let text = std::str::from_utf8(&bytes).unwrap();
        for forbidden in [
            "127.0.0.1",
            "39001",
            "explicit-source-path",
            "\"path\"",
            "\"endpoint\"",
            "\"headers\"",
        ] {
            assert!(!text.contains(forbidden));
        }
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["partial"], 1);
        assert_eq!(json["errors"], 1);
        assert_eq!(json["cancelled"], 1);
        assert_eq!(json["probes"][1]["matches"], true);
        assert!(json["probes"][2]["status"].is_null());
        assert!(json["probes"][2]["matches"].is_null());
        assert_eq!(json["probes"][2]["missing_rules"], serde_json::json!([]));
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
        let mut out = Vec::new();
        for clipped in &output.shapes {
            add(&clipped.shape, &mut out);
        }
        out
    }

    fn input(width: f32, height: f32) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(width, height),
            )),
            ..Default::default()
        }
    }

    #[test]
    fn headless_render_is_idle_and_lists_exact_scope_without_consent() {
        let p = crate::theme::Theme::NetworkStudio.palette();
        let ctx = egui::Context::default();
        let mut state = VerificationState::default();
        for width in [340.0, 960.0] {
            state.replace_manifest(None);
            let output = ctx.run_ui(input(width, 1200.0), |ui| show(ui, &mut state, p));
            let labels = painted_labels(&output).join(" ");
            assert!(labels.contains("Loading a manifest never opens a connection"));
            assert!(labels.contains("No admitted manifest"));
            output.drop_without_applying_deltas();
            assert!(!state.busy() && state.report.is_none());
            state.replace_manifest(Some(fixture()));
            let output = ctx.run_ui(input(width, 2500.0), |ui| show(ui, &mut state, p));
            let labels = painted_labels(&output).join(" ");
            assert!(labels.contains("HEAD http://127.0.0.1:39001/explicit-source-path"));
            assert!(labels.contains("Expected HTTP 204"));
            assert!(labels.contains("header.projection-redacted"));
            assert!(labels.contains("approve these exact HEAD requests for one run"));
            output.drop_without_applying_deltas();
            assert!(
                !state.busy() && !state.authorized && !state.can_run() && state.report.is_none()
            );
        }
    }

    #[test]
    fn report_render_distinguishes_partial_error_cancelled_and_mismatch() {
        let manifest = fixture();
        let p = crate::theme::Theme::NetworkStudio.palette();
        let ctx = egui::Context::default();
        let mut state = VerificationState::default();
        state.report = Some(Arc::new(outcomes(&manifest)));
        for width in [340.0, 960.0] {
            let output = ctx.run_ui(input(width, 2500.0), |ui| report_results(ui, &mut state, p));
            let labels = painted_labels(&output).join(" ");
            for required in [
                "Matched",
                "Mismatched",
                "Coverage remains partial even when the literal expectation matches",
                "Error / unassessed",
                "Cancelled / unassessed",
                "Observed status and rules were not assessed",
                "not a safety certification",
            ] {
                assert!(labels.contains(required), "missing label: {required}");
            }
            assert!(!labels.contains("explicit-source-path") && !labels.contains("127.0.0.1"));
            output.drop_without_applying_deltas();
        }
        let mismatch = evaluate(&manifest.probes()[0], 404, 5, &[]).unwrap();
        let output = ctx.run_ui(input(500.0, 1000.0), |ui| probe_result(ui, &mismatch, p));
        let labels = painted_labels(&output).join(" ");
        assert!(labels.contains("Observed HTTP 404"));
        assert!(labels.contains("Literal status or rule-ID sets differ"));
        assert!(labels.contains("Expected but not observed"));
        output.drop_without_applying_deltas();
    }
}
