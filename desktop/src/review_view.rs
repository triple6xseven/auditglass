//! Session-only review workspace. Two offline workflows consume operator-selected
//! local source/metadata; a separately authorized fixed loopback check observes
//! ordinary input handling. Rendering performs no I/O, no Python/SQL execution,
//! no discovery or external lookup, and retains no raw evidence contents.

use crate::{
    sql_probe::{self, SqlProbeReport},
    theme::{self, Palette},
};
use auditglass::{
    artifact,
    exploit_refs::{self, ReferenceReport},
    sql_review,
};
use eframe::egui::{self, Label, RichText, ScrollArea, TextEdit, Ui};
use std::{collections::BTreeSet, path::PathBuf, sync::mpsc};

const CVE_TEXT_LIMIT: usize = 8192;
const CVE_COUNT_LIMIT: usize = 256;
const PATH_CHAR_LIMIT: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReviewKind {
    Sql,
    References,
    Probe,
}

struct SqlRow {
    line: usize,
    column: usize,
    kind: &'static str,
    severity: &'static str,
    summary: &'static str,
}

struct SqlView {
    // All values are aggregate counters or source coordinates, not code.
    inspected: usize,
    parse_complete: bool,
    rows: Vec<SqlRow>,
}

fn sql_view(report: sql_review::SqlReview) -> SqlView {
    SqlView {
        inspected: report.inspected_calls,
        parse_complete: report.parse_complete,
        rows: report
            .observations
            .into_iter()
            .map(|observation| SqlRow {
                line: observation.line,
                column: observation.column,
                kind: observation.kind,
                severity: observation.severity,
                summary: observation.summary,
            })
            .collect(),
    }
}

enum Job {
    Sql(PathBuf),
    References(PathBuf, Vec<String>),
    Probe {
        url: String,
        parameter: String,
        authorized: bool,
    },
}
enum JobOutput {
    Sql(SqlView),
    References(ReferenceReport),
    Probe(SqlProbeReport),
}

struct Pending {
    kind: ReviewKind,
    receiver: mpsc::Receiver<Result<JobOutput, &'static str>>,
}

#[derive(Default)]
pub struct ReviewState {
    source_path: String,
    metadata_path: String,
    cve_text: String,
    sql_result: Option<SqlView>,
    reference_result: Option<ReferenceReport>,
    sql_feedback: Option<(&'static str, bool)>,
    reference_feedback: Option<(&'static str, bool)>,
    probe_url: String,
    probe_parameter: String,
    probe_authorized: bool,
    probe_result: Option<SqlProbeReport>,
    probe_feedback: Option<(&'static str, bool)>,
    pending: Option<Pending>,
}

fn local_path(value: &str) -> Result<PathBuf, &'static str> {
    if value.trim().is_empty() {
        return Err("Choose a local file.");
    }
    if value.len() > PATH_CHAR_LIMIT * 4
        || value.chars().count() > PATH_CHAR_LIMIT
        || value.chars().any(char::is_control)
        || value.contains("://")
        || value.starts_with("//")
        || value.starts_with(r"\\")
    {
        return Err("Use a bounded local file path, not a URL or network/device path.");
    }
    let path = PathBuf::from(value);
    artifact::validate_path(&path)?;
    Ok(path)
}

fn valid_cve(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, serial)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=19).contains(&serial.len())
        && serial.bytes().all(|b| b.is_ascii_digit())
}

fn requested_cves(text: &str) -> Result<Vec<String>, &'static str> {
    if text.len() > CVE_TEXT_LIMIT {
        return Err("CVE list exceeds its byte limit.");
    }
    let mut ids = BTreeSet::new();
    for id in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if !valid_cve(id) {
            return Err("Enter one exact uppercase CVE identifier per line.");
        }
        if !ids.insert(id.to_owned()) {
            return Err("Duplicate CVE identifier.");
        }
        if ids.len() > CVE_COUNT_LIMIT {
            return Err("Review at most 256 distinct CVE identifiers.");
        }
    }
    if ids.is_empty() {
        return Err("Enter at least one exact CVE identifier.");
    }
    Ok(ids.into_iter().collect())
}

fn run(job: Job) -> Result<JobOutput, &'static str> {
    match job {
        Job::Sql(path) => {
            let code = artifact::read_text(&path, auditglass::scope::MAX_ARTIFACT_BYTES)?;
            let result = sql_review::review(&code)?;
            // Adapter: do not retain Python text or SQL string values here.
            Ok(JobOutput::Sql(sql_view(result)))
        }
        Job::References(path, cves) => {
            let text = artifact::read_text(&path, exploit_refs::MAX_METADATA_BYTES)?;
            Ok(JobOutput::References(exploit_refs::correlate(
                &text, &cves,
            )?))
        }
        Job::Probe {
            url,
            parameter,
            authorized,
        } => Ok(JobOutput::Probe(sql_probe::check(
            &url, &parameter, authorized,
        )?)),
    }
}

impl ReviewState {
    fn feedback(&mut self, kind: ReviewKind, message: &'static str, error: bool) {
        match kind {
            ReviewKind::Sql => self.sql_feedback = Some((message, error)),
            ReviewKind::References => self.reference_feedback = Some((message, error)),
            ReviewKind::Probe => self.probe_feedback = Some((message, error)),
        }
    }

    fn reset_result(&mut self, kind: ReviewKind) {
        match kind {
            ReviewKind::Sql => {
                self.sql_result = None;
                self.sql_feedback = None;
            }
            ReviewKind::References => {
                self.reference_result = None;
                self.reference_feedback = None;
            }
            ReviewKind::Probe => {
                self.probe_result = None;
                self.probe_feedback = None;
                self.probe_authorized = false;
            }
        }
    }

    fn start(&mut self, job: Job, ctx: &egui::Context) {
        if self.pending.is_some() {
            return;
        }
        let kind = match job {
            Job::Sql(_) => ReviewKind::Sql,
            Job::References(..) => ReviewKind::References,
            Job::Probe { .. } => ReviewKind::Probe,
        };
        self.reset_result(kind);
        let (sender, receiver) = mpsc::channel();
        let wake = ctx.clone();
        let spawn = std::thread::Builder::new()
            .name("auditglass-local-review".into())
            .spawn(move || {
                // One bounded explicit local job; the probe independently enforces loopback.
                let result = run(job);
                let _ = sender.send(result);
                wake.request_repaint();
            });
        if spawn.is_err() {
            self.feedback(kind, "Could not start the local review worker.", true);
            return;
        }
        self.pending = Some(Pending { kind, receiver });
    }

    fn poll(&mut self) {
        let Some(pending) = &self.pending else { return };
        let kind = pending.kind;
        let result = pending.receiver.try_recv();
        match result {
            Ok(Ok(JobOutput::Sql(result))) => {
                self.pending = None;
                self.sql_result = Some(result);
                self.feedback(kind, "Local source review completed.", false);
            }
            Ok(Ok(JobOutput::References(result))) => {
                self.pending = None;
                self.reference_result = Some(result);
                self.feedback(kind, "Local CVE metadata correlation completed.", false);
            }
            Ok(Ok(JobOutput::Probe(result))) => {
                self.pending = None;
                self.probe_result = Some(result);
                self.feedback(kind, "Fixed loopback input check completed.", false);
            }
            Ok(Err(message)) => {
                self.pending = None;
                self.feedback(kind, message, true);
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.pending = None;
                self.feedback(kind, "Local review worker ended unexpectedly.", true);
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }

    fn is_pending(&self, kind: ReviewKind) -> bool {
        self.pending.as_ref().is_some_and(|job| job.kind == kind)
    }
}

fn caption(ui: &mut Ui, p: Palette, title: &'static str, detail: &'static str) {
    ui.label(RichText::new(title).small().strong().color(p.accent2));
    ui.label(RichText::new(detail).color(p.muted));
}

fn feedback_label(ui: &mut Ui, p: Palette, feedback: Option<(&'static str, bool)>, busy: bool) {
    if busy {
        ui.horizontal_wrapped(|ui| {
            ui.spinner();
            ui.label("Reviewing local evidence…");
        });
    } else if let Some((message, error)) = feedback {
        ui.label(RichText::new(message).color(if error {
            ui.visuals().error_fg_color
        } else {
            p.accent2
        }));
    }
}

fn choose_file(ui: &mut Ui, path: &mut String, kind: ReviewKind) -> Result<bool, &'static str> {
    let hint = match kind {
        ReviewKind::Sql => "Optional Python source to inspect (.py)",
        ReviewKind::References => "Local CVE metadata (.csv)",
        ReviewKind::Probe => return Err("Loopback check does not use a file picker."),
    };
    let mut changed = false;
    let clicked = if ui.available_width() >= 230.0 {
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 83.0).max(64.0);
            changed = ui
                .add(
                    TextEdit::singleline(path)
                        .hint_text(hint)
                        .desired_width(width)
                        .char_limit(PATH_CHAR_LIMIT),
                )
                .changed();
            ui.button("Browse…").clicked()
        })
        .inner
    } else {
        changed = ui
            .add(
                TextEdit::singleline(path)
                    .hint_text(hint)
                    .desired_width(ui.available_width())
                    .char_limit(PATH_CHAR_LIMIT),
            )
            .changed();
        ui.button("Browse local file…").clicked()
    };
    if clicked {
        let dialog = match kind {
            ReviewKind::Sql => rfd::FileDialog::new()
                .set_title("Select local Python source")
                .add_filter("Python source", &["py"]),
            ReviewKind::References => rfd::FileDialog::new()
                .set_title("Select local reference metadata")
                .add_filter("CSV metadata", &["csv"]),
            ReviewKind::Probe => return Err("Loopback check does not use a file picker."),
        };
        if let Some(selected) = dialog.pick_file() {
            let selected = selected
                .to_str()
                .ok_or("Selected filename cannot be represented as Unicode.")?;
            local_path(selected)?;
            *path = selected.to_owned();
            changed = true;
        }
    }
    Ok(changed)
}

fn sql_panel(ui: &mut Ui, state: &mut ReviewState, p: Palette) {
    theme::card(p).show(ui, |ui| {
        ui.heading("SQL source review");
        caption(ui, p, "LOCAL PYTHON  /  HEURISTIC", "Choose an existing Python source file from your project only if applicable. This checks source syntax; neither Python nor SQL is executed. For JavaScript or other languages, use Source Review.");
        ui.add_space(10.0);
        let busy = state.pending.is_some();
        let mut launch = false;
        ui.add_enabled_ui(!busy, |ui| {
            match choose_file(ui, &mut state.source_path, ReviewKind::Sql) {
                Ok(true) => state.reset_result(ReviewKind::Sql),
                Ok(false) => {},
                Err(message) => { state.reset_result(ReviewKind::Sql); state.feedback(ReviewKind::Sql, message, true); },
            }
            ui.add_space(6.0);
            launch = ui.add_enabled(!state.source_path.trim().is_empty(), egui::Button::new("Review selected source")).clicked();
            if ui.button("Clear source review").clicked() {
                state.source_path.clear();
                state.reset_result(ReviewKind::Sql);
            }
        });
        if launch {
            match local_path(&state.source_path) {
                Ok(path) => state.start(Job::Sql(path), ui.ctx()),
                Err(message) => {
                    state.reset_result(ReviewKind::Sql);
                    state.feedback(ReviewKind::Sql, message, true);
                }
            }
        }
        feedback_label(ui, p, state.sql_feedback, state.is_pending(ReviewKind::Sql));
        ui.separator();
        if let Some(result) = &state.sql_result {
            ui.label(RichText::new(format!("{} reviewed call(s)  /  {} observation(s)", result.inspected, result.rows.len())).strong().color(p.text));
            ui.label(RichText::new(if result.parse_complete { "Bounded syntax review completed; this is not proof of vulnerability or safety. Locations identify candidate methods (one-based line and UTF-8 byte column)." } else { "Review incomplete. Do not rely on these observations as a security assessment." }).small().color(p.muted));
            if result.rows.is_empty() {
                ui.label("No listed observations in the reviewed source.");
            } else {
                ScrollArea::vertical().id_salt("sql-review-rows").max_height(280.0)
                    .auto_shrink([false, true]).show_rows(ui, 52.0, result.rows.len(), |ui, visible| {
                        for i in visible {
                            let row = &result.rows[i];
                            ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 52.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.monospace(format!("{}:{} ", row.line, row.column));
                                    ui.label(RichText::new(row.severity).strong().color(if row.severity == "medium" { ui.visuals().warn_fg_color } else { p.accent2 }));
                                    ui.label(row.kind);
                                });
                                ui.add(Label::new(RichText::new(row.summary).color(p.muted)).truncate()).on_hover_text(row.summary);
                            });
                        }
                    });
            }
        } else {
            ui.label(RichText::new("No source-review result loaded.").color(p.muted));
        }
    });
}

fn references_panel(ui: &mut Ui, state: &mut ReviewState, p: Palette) {
    theme::card(p).show(ui, |ui| {
        ui.heading("CVE reference metadata");
        caption(ui, p, "LOCAL CSV  /  EXACT CORRELATION", "Correlate public reference metadata you already have with explicit CVE identifiers. No Internet lookup or exploit download.");
        ui.add_space(10.0);
        let busy = state.pending.is_some();
        let mut launch = false;
        ui.add_enabled_ui(!busy, |ui| {
            match choose_file(ui, &mut state.metadata_path, ReviewKind::References) {
                Ok(true) => state.reset_result(ReviewKind::References),
                Ok(false) => {},
                Err(message) => { state.reset_result(ReviewKind::References); state.feedback(ReviewKind::References, message, true); },
            }
            ui.label("Exact CVE list (one uppercase identifier per line)");
            if ui.add(TextEdit::multiline(&mut state.cve_text).desired_rows(3)
                .desired_width(ui.available_width()).char_limit(CVE_TEXT_LIMIT)
                .hint_text("CVE-YYYY-NNNN")).changed() {
                state.reset_result(ReviewKind::References);
            }
            ui.label(RichText::new("CSV coverage depends on the supplied file. No exploit-record identifiers, names, source paths or payloads are displayed.").small().color(p.muted));
            ui.add_space(6.0);
            launch = ui.add_enabled(!state.metadata_path.trim().is_empty() && !state.cve_text.trim().is_empty(), egui::Button::new("Correlate selected metadata")).clicked();
            if ui.button("Clear metadata review").clicked() {
                state.metadata_path.clear();
                state.cve_text.clear();
                state.reset_result(ReviewKind::References);
            }
        });
        if launch {
            match local_path(&state.metadata_path).and_then(|path| requested_cves(&state.cve_text).map(|ids| (path, ids))) {
                Ok((path, ids)) => state.start(Job::References(path, ids), ui.ctx()),
                Err(message) => {
                    state.reset_result(ReviewKind::References);
                    state.feedback(ReviewKind::References, message, true);
                }
            }
        }
        feedback_label(ui, p, state.reference_feedback, state.is_pending(ReviewKind::References));
        ui.separator();
        if let Some(result) = &state.reference_result {
            ui.label(RichText::new(format!("{} CSV row(s)  /  {} requested CVE(s)", result.rows, result.matches.len())).strong().color(p.text));
            ui.label(RichText::new("“Marked verified” describes metadata only, not a validation result or applicability. Zero matches does not establish safety.").small().color(p.muted));
            ScrollArea::vertical().id_salt("cve-reference-rows").max_height(280.0)
                .auto_shrink([false, true]).show_rows(ui, 61.0, result.matches.len(), |ui, visible| {
                    for i in visible {
                        let row = &result.matches[i];
                        ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 61.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                            ui.label(RichText::new(&row.cve).monospace().strong().color(p.accent2));
                            ui.label(format!("{} reference(s)  /  {} marked verified", row.references, row.verified_marked));
                            ui.label(RichText::new(format!("Latest supplied date: {}", row.last_published.as_deref().unwrap_or("Unknown"))).small().color(p.muted));
                        });
                    }
                });
        } else {
            ui.label(RichText::new("No metadata correlation result loaded.").color(p.muted));
        }
    });
}

/// Enable the button only for a plausibly local explicit input. The probe
/// module independently verifies the full, exact loopback URL and parameters
/// before opening any socket; this lightweight check performs no I/O.
fn probe_inputs_ready(url: &str, parameter: &str) -> bool {
    let candidate = url
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| url.strip_prefix("http://[::1]:"));
    let port_and_path = candidate.and_then(|tail| tail.split_once('/'));
    let valid_port = port_and_path.is_some_and(|(port, _)| {
        !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|value| value != 0)
    });
    valid_port
        && url.len() <= 2048
        && !url.chars().any(|ch| ch.is_control() || ch.is_whitespace())
        && !url.contains(['?', '#'])
        && (1..=32).contains(&parameter.len())
        && parameter
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn probe_panel(ui: &mut Ui, state: &mut ReviewState, p: Palette) {
    theme::card(p).show(ui, |ui| {
        ui.heading("Local SQL input check");
        caption(ui, p, "NUMERIC LOOPBACK ONLY  /  EXPLICIT REQUEST",
            "A fixed, read-only check of ordinary input handling on your own local service. No custom payload, external hosts, cookies or credentials.");
        ui.add_space(8.0);
        let busy = state.pending.is_some();
        let mut launch = false;
        ui.add_enabled_ui(!busy, |ui| {
            ui.label("Exact HTTP loopback address (explicit port and path; no query or fragment)");
            let url_changed = ui.add(TextEdit::singleline(&mut state.probe_url)
                .desired_width(ui.available_width())
                .hint_text("http://127.0.0.1:8080/health")
                .char_limit(2048)).changed();
            ui.label("One parameter name (ASCII letters, digits or underscore, 1–32 bytes)");
            let parameter_changed = ui.add(TextEdit::singleline(&mut state.probe_parameter)
                .desired_width(ui.available_width())
                .hint_text("field")
                .char_limit(32)).changed();
            if url_changed || parameter_changed {
                state.reset_result(ReviewKind::Probe);
            }
            ui.checkbox(&mut state.probe_authorized,
                "I own this exact loopback service or have permission to test it.");
            let ready = state.probe_authorized
                && probe_inputs_ready(&state.probe_url, &state.probe_parameter);
            ui.horizontal_wrapped(|ui| {
                launch = ui.add_enabled(ready, egui::Button::new("Run fixed local check")).clicked();
                if ui.button("Clear local check").clicked() {
                    state.probe_url.clear();
                    state.probe_parameter.clear();
                    state.reset_result(ReviewKind::Probe);
                }
            });
        });
        if launch {
            let job = Job::Probe {
                url: state.probe_url.clone(),
                parameter: state.probe_parameter.clone(),
                authorized: state.probe_authorized,
            };
            // start() clears the authorization and prior result before spawning
            // this one explicit request batch; no authorization survives a run.
            state.start(job, ui.ctx());
        }
        feedback_label(ui, p, state.probe_feedback, state.is_pending(ReviewKind::Probe));
        if let Some(result) = &state.probe_result {
            ui.separator();
            ui.label(RichText::new(if result.input_handling_differs {
                "Input-handling difference observed. Review local server behavior; this is not verified SQL injection."
            } else {
                "No reported input-handling difference. This does not establish safety."
            }).strong().color(if result.input_handling_differs { ui.visuals().warn_fg_color } else { p.text }));
            ui.label(RichText::new(result.limitation).small().color(p.muted));
            egui::Grid::new("local-sql-fixed-cases").num_columns(3).striped(true).show(ui, |ui| {
                ui.label("Fixed check");
                ui.label("HTTP status");
                ui.label("Elapsed");
                ui.end_row();
                for case in &result.cases {
                    ui.monospace(case.label);
                    ui.label(case.status.to_string());
                    ui.label(format!("{} ms", case.elapsed_ms));
                    ui.end_row();
                }
            });
        }
    });
}

pub fn show(ui: &mut Ui, state: &mut ReviewState, p: Palette) {
    state.poll();
    caption(
        ui,
        p,
        "REVIEW WORKSPACE  /  LOCAL BY DEFAULT",
        "Choose local, authorized files from a trusted folder. Source contents and reference rows are not retained. The separate loopback check runs only on explicit authorization.",
    );
    ui.add_space(8.0);
    if ui.available_width() >= 860.0 {
        ui.columns(2, |cols| {
            sql_panel(&mut cols[0], state, p);
            references_panel(&mut cols[1], state, p);
        });
    } else {
        sql_panel(ui, state, p);
        ui.add_space(10.0);
        references_panel(ui, state, p);
    }
    ui.add_space(10.0);
    probe_panel(ui, state, p);
    ui.add_space(8.0);
    if ui
        .add_enabled(
            state.pending.is_none(),
            egui::Button::new("Clear review session"),
        )
        .clicked()
    {
        *state = ReviewState::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs, io,
        sync::atomic::{AtomicU64, Ordering},
    };

    #[test]
    fn path_and_cve_admission_accept_only_explicit_local_inputs_and_exact_ids() {
        for value in [
            "",
            "  ",
            "https://example.test/source.py",
            "//host/share",
            r"\\host\share",
            "a\0b",
            "a\nb",
        ] {
            assert!(local_path(value).is_err());
        }
        assert_eq!(local_path("源代码.py").unwrap(), PathBuf::from("源代码.py"));
        assert_eq!(
            requested_cves("CVE-2026-1234\r\n\n CVE-2025-1111 \n").unwrap(),
            ["CVE-2025-1111", "CVE-2026-1234"]
        );
        for value in [
            "",
            "cve-2026-1234",
            "CVE-2026-123",
            "CVE-2026-1234, CVE-2026-1235",
            "CVE-2026-1234\nCVE-2026-1234",
            "https://example.test/CVE-2026-1234",
        ] {
            assert!(requested_cves(value).is_err());
        }
        let max: String = (0..256).map(|i| format!("CVE-2026-{i:04}\n")).collect();
        assert_eq!(requested_cves(&max).unwrap().len(), 256);
        assert!(requested_cves(&(max + "CVE-2026-9999\n")).is_err());
    }

    #[test]
    fn loopback_button_gate_rejects_nonlocal_or_unbounded_inputs_and_reset_revokes_authorization() {
        for url in [
            "https://127.0.0.1:8080/",
            "http://localhost:8080/",
            "http://127.1:8080/",
            "http://example.test:8080/",
            "http://127.0.0.1:0/",
            "http://127.0.0.1:8080",
            "http://127.0.0.1:8080/a?b=1",
            "http://127.0.0.1:8080/a#b",
        ] {
            assert!(!probe_inputs_ready(url, "field"));
        }
        let url = "http://127.0.0.1:8080/health";
        assert!(probe_inputs_ready(url, "field_name"));
        assert!(probe_inputs_ready("http://[::1]:8080/health", "field"));
        for parameter in ["", "a b", "a;b", "é", "a&b"] {
            assert!(!probe_inputs_ready(url, parameter));
        }
        assert!(!probe_inputs_ready(url, &"a".repeat(33)));
        let mut state = ReviewState {
            probe_authorized: true,
            probe_feedback: Some(("test", false)),
            ..Default::default()
        };
        state.reset_result(ReviewKind::Probe);
        assert!(!state.probe_authorized);
        assert!(state.probe_result.is_none() && state.probe_feedback.is_none());
    }

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            loop {
                let path = std::env::temp_dir().join(format!(
                    "auditglass-review-ui-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                    Err(error) => panic!("test directory: {error}"),
                }
            }
        }
        fn file(&self, name: &str, body: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, body).unwrap();
            path
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn local_review_jobs_use_sanitized_core_results_and_render_at_two_widths() {
        let scratch = Scratch::new();
        let source = scratch.file(
            "source.py",
            "\u{feff}cursor.execute('SELECT ? PRIVATE_CANARY', (value,))\n",
        );
        let csv = scratch.file(
            "refs.csv",
            "id,codes,date_published,verified,title\n7,CVE-2026-1234,2026-01-02,1,PRIVATE_CANARY\n",
        );
        let JobOutput::Sql(sql) = run(Job::Sql(source)).unwrap() else {
            panic!("SQL result");
        };
        assert_eq!(sql.inspected, 1);
        assert!(sql.parse_complete);
        assert_eq!(sql.rows.len(), 1);
        assert!(
            sql.rows
                .iter()
                .all(|row| row.line == 1 && !row.summary.contains("PRIVATE_CANARY"))
        );
        let JobOutput::References(references) =
            run(Job::References(csv, vec!["CVE-2026-1234".into()])).unwrap()
        else {
            panic!("reference result");
        };
        assert_eq!(references.matches[0].references, 1);
        assert_eq!(references.matches[0].verified_marked, 1);
        assert_eq!(
            references.matches[0].last_published.as_deref(),
            Some("2026-01-02")
        );
        assert!(
            !serde_json::to_string(&references)
                .unwrap()
                .contains("PRIVATE_CANARY")
        );

        let mut state = ReviewState {
            sql_result: Some(sql),
            reference_result: Some(references),
            probe_result: Some(SqlProbeReport {
                schema: 1,
                cases: vec![sql_probe::CaseResult {
                    label: "plain_match",
                    status: 200,
                    elapsed_ms: 1,
                }],
                input_handling_differs: false,
                limitation: "Synthetic fixture only; not a vulnerability assessment.",
            }),
            ..Default::default()
        };
        for width in [620.0, 1000.0] {
            let ctx = egui::Context::default();
            let theme = crate::theme::Theme::NetworkStudio;
            theme.apply(&ctx);
            let output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 1000.0),
                    )),
                    ..Default::default()
                },
                |ui| show(ui, &mut state, theme.palette()),
            );
            assert!(!output.shapes.is_empty());
            output.drop_without_applying_deltas();
            assert!(state.pending.is_none());
            assert!(
                state.sql_result.is_some()
                    && state.reference_result.is_some()
                    && state.probe_result.is_some()
            );
        }
    }
}
