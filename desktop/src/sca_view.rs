//! Offline npm and Cargo dependency advisory matching. Only the chosen lockfile and
//! local OSV data are read; no package installation, project execution,
//! hidden traversal, remote query or automatic download.
use crate::theme::{self, Palette};
use auditglass::{
    artifact,
    sca::{self, Finding, Report},
    scope,
};
use eframe::egui::{self, Align, Color32, Label, Layout, RichText, ScrollArea, TextEdit, Ui, vec2};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, mpsc},
};

const MAX_REPORT_BYTES: usize = 64 * 1024 * 1024;
const ROW_HEIGHT: f32 = 96.0;
const AMBER: Color32 = Color32::from_rgb(240, 189, 102);
const RED: Color32 = Color32::from_rgb(248, 145, 145);

struct Database {
    path: PathBuf,
    directory: bool,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Job {
    Audit,
    Filter,
    Save,
}
#[derive(Clone, Default)]
struct Filter {
    query: String,
    exclude_dev: bool,
}
enum Work {
    Audited(Report),
    Filtered(Vec<usize>, Filter),
    Saved,
}
struct Pending {
    receive: mpsc::Receiver<Result<Work, &'static str>>,
    job: Job,
}

#[derive(Default)]
pub struct ScaState {
    ecosystem: sca::Ecosystem,
    case_id: String,
    lock: Option<PathBuf>,
    database: Option<Database>,
    report: Option<Arc<Report>>,
    filter: Filter,
    applied: Filter,
    visible: Vec<usize>,
    selected: Option<usize>,
    pending: Option<Pending>,
    notice: Option<(&'static str, bool)>,
}

// Case-insensitive ASCII substring matching over the validated metadata only.
// This is an explicit filter action on a worker; no full 100k-row scan occurs
// on each keystroke or rendered frame.
fn contains(haystack: &str, needle: &str) -> bool {
    needle.is_empty()
        || haystack
            .as_bytes()
            .windows(needle.len())
            .any(|part| part.eq_ignore_ascii_case(needle.as_bytes()))
}
fn filter_rows(report: &Report, filter: &Filter) -> Vec<usize> {
    let query = filter.query.trim();
    report
        .findings
        .iter()
        .enumerate()
        .filter_map(|(index, row)| {
            (!filter.exclude_dev || row.dev_only != Some(true)).then_some(())?;
            (contains(&row.package, query)
                || contains(&row.version, query)
                || contains(&row.advisory_id, query)
                || row.aliases.iter().any(|alias| contains(alias, query))
                || contains(row.severity.as_deref().unwrap_or("unknown"), query)
                || row.informational.is_some_and(|kind| contains(kind, query)))
            .then_some(index)
        })
        .collect()
}

struct BoundedWriter {
    bytes: Vec<u8>,
    limit: usize,
}
impl Write for BoundedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("normalized audit exceeds byte limit"));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn normalized_json(report: &Report, limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut buffer = BoundedWriter {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut buffer, report)
        .and_then(|_| buffer.write_all(b"\n").map_err(serde_json::Error::io))
        .map_err(|_| "Cannot encode normalized dependency audit within the byte limit.")?;
    Ok(buffer.bytes)
}

impl ScaState {
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    fn ready(&self) -> Result<(), &'static str> {
        scope::validate_case_id(&self.case_id)?;
        if self.lock.is_none() {
            return Err(match self.ecosystem {
                sca::Ecosystem::Npm => "Choose the application's local npm package-lock.json.",
                sca::Ecosystem::Cargo => "Choose the Rust project's local Cargo.lock.",
            });
        }
        if self.database.is_none() {
            return Err(match self.ecosystem {
                sca::Ecosystem::Npm => {
                    "Choose a local OSV npm ZIP, JSON file or extracted directory."
                }
                sca::Ecosystem::Cargo => {
                    "Choose local OSV crates.io ZIP, JSON or extracted directory."
                }
            });
        }
        Ok(())
    }
    fn reset_report(&mut self) {
        self.report = None;
        self.filter = Filter::default();
        self.applied = Filter::default();
        self.visible.clear();
        self.selected = None;
    }
    fn spawn(
        &mut self,
        ctx: &egui::Context,
        job: Job,
        work: impl FnOnce() -> Result<Work, &'static str> + Send + 'static,
    ) -> bool {
        if self.busy() {
            return false;
        }
        let (send, receive) = mpsc::channel();
        let wake = ctx.clone();
        if std::thread::Builder::new()
            .name("auditglass-local-sca".into())
            .spawn(move || {
                let _ = send.send(work());
                wake.request_repaint();
            })
            .is_err()
        {
            self.notice = Some(("Could not start the local dependency-audit worker.", true));
            return false;
        }
        self.pending = Some(Pending { receive, job });
        true
    }
    fn audit(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        if let Err(message) = self.ready() {
            self.notice = Some((message, true));
            return;
        }
        let (Some(lock), Some(database)) = (
            self.lock.clone(),
            self.database.as_ref().map(|d| d.path.clone()),
        ) else {
            return;
        };
        let case = self.case_id.clone();
        let ecosystem = self.ecosystem;
        self.reset_report();
        if self.spawn(ctx, Job::Audit, move || {
            sca::audit_for(ecosystem, &case, &lock, &database).map(Work::Audited)
        }) {
            self.notice = Some((
                "Reading the supplied lockfile and matching local advisory records…",
                false,
            ));
        }
    }
    fn apply_filter(&mut self, ctx: &egui::Context) {
        let Some(report) = self.report.clone() else {
            return;
        };
        let filter = self.filter.clone();
        if self.spawn(ctx, Job::Filter, move || {
            let rows = filter_rows(&report, &filter);
            Ok(Work::Filtered(rows, filter))
        }) {
            self.notice = Some(("Filtering normalized match rows…", false));
        }
    }
    fn save(&mut self, ctx: &egui::Context, path: PathBuf) {
        let Some(report) = self.report.clone() else {
            return;
        };
        if self.spawn(ctx, Job::Save, move || {
            artifact::write_new(&path, &normalized_json(&report, MAX_REPORT_BYTES)?)?;
            Ok(Work::Saved)
        }) {
            self.notice = Some(("Creating a new normalized dependency-audit JSON…", false));
        }
    }
    pub fn poll(&mut self) {
        let Some(pending) = &self.pending else { return };
        let job = pending.job;
        let result = match pending.receive.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => {
                Err("The local dependency-audit worker ended unexpectedly.")
            }
        };
        self.pending = None;
        match (job, result) {
            (Job::Audit, Ok(Work::Audited(report))) => {
                self.visible = (0..report.findings.len()).collect();
                self.selected = self.visible.first().copied();
                self.report = Some(Arc::new(report));
                self.notice = Some((
                    "Local matching finished. Review matches and coverage limitations separately.",
                    false,
                ));
            }
            (Job::Filter, Ok(Work::Filtered(rows, filter))) => {
                self.visible = rows;
                self.applied = filter;
                if !self
                    .selected
                    .is_some_and(|index| self.visible.contains(&index))
                {
                    self.selected = self.visible.first().copied();
                }
                self.notice = Some(("Filter applied to the current normalized report.", false));
            }
            (Job::Save, Ok(Work::Saved)) => {
                self.notice = Some((
                    "Normalized JSON saved to a new file without overwriting existing files.",
                    false,
                ))
            }
            (_, result) => {
                self.notice = Some((
                    result
                        .err()
                        .unwrap_or("Unexpected dependency-audit worker result."),
                    true,
                ))
            }
        }
    }
    fn switch_ecosystem(&mut self, next: sca::Ecosystem) {
        if self.busy() || next == self.ecosystem {
            return;
        }
        self.ecosystem = next;
        // Both public archives use all.zip. Never silently carry an old
        // lock/database path or report into an incompatible input format.
        self.lock = None;
        self.database = None;
        self.reset_report();
        self.notice = Some((
            "Select this ecosystem's own lockfile and advisory data.",
            false,
        ));
    }
    fn clear(&mut self) {
        if !self.busy() {
            self.case_id.clear();
            self.lock = None;
            self.database = None;
            self.reset_report();
            self.notice = Some(("Audit selections and in-memory result cleared.", false));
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
fn caption(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let mut chars = name.chars();
    let mut short:String=chars.by_ref().take(96).map(|c|if c.is_control()||matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'){'�'}else{c}).collect();
    if chars.next().is_some() {
        short.push('…');
    }
    short
}
fn selected_file(ui: &mut Ui, path: Option<&Path>, p: Palette) {
    if let Some(path) = path {
        text(ui, caption(path), 12.5, p.accent2, true)
    } else {
        text(ui, "Not selected", 12.5, p.muted, false)
    }
}
fn controls(ui: &mut Ui, state: &mut ScaState, p: Palette) {
    card(ui, p, |ui| {
        text(
            ui,
            "01 / Choose local dependency metadata",
            18.0,
            p.text,
            true,
        );
        ui.add_enabled_ui(!state.busy(), |ui| {
            ui.horizontal_wrapped(|ui| {
                for (ecosystem, label) in [
                    (sca::Ecosystem::Npm, "npm · Node.js"),
                    (sca::Ecosystem::Cargo, "Cargo · Rust"),
                ] {
                    if ui
                        .add(egui::Button::selectable(
                            state.ecosystem == ecosystem,
                            label,
                        ))
                        .clicked()
                    {
                        state.switch_ecosystem(ecosystem);
                    }
                }
            });
        });
        let npm = state.ecosystem.is_npm();
        text(
            ui,
            if npm {
                "Start in your own npm application project folder. Use package-lock.json, not a Python script, package.json or node_modules folder. AuditGlass does not install dependencies."
            } else {
                "Start with your own Rust project's Cargo.lock v3/v4. Use the actual resolved lockfile, not Cargo.toml or a source file. Git, local/workspace and alternative registries have unknown advisory coverage. AuditGlass does not invoke Cargo."
            },
            13.0,
            p.muted,
            false,
        );
        text(
            ui,
            if npm {
                "Download a public npm OSV advisory dataset once, then choose the local ZIP/JSON or extracted directory for repeated offline audits. Official npm OSV archive:"
            } else {
                "Choose the official crates.io OSV advisory archive or an explicit local copy. Do not mix it with the npm archive:"
            },
            12.5,
            p.muted,
            false,
        );
        ui.add(
            Label::new(
                RichText::new(if npm {
                    "https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip"
                } else {
                    "https://storage.googleapis.com/osv-vulnerabilities/crates.io/all.zip"
                })
                .monospace()
                .size(12.0)
                .color(p.accent),
            )
            .wrap()
            .selectable(true),
        );
        text(
            ui,
            "This is a reference address only; AuditGlass never downloads it automatically. No Python source selectors are required for this workflow.",
            12.5,
            p.muted,
            false,
        );
        ui.add_enabled_ui(!state.busy(), |ui| {
            text(ui, "Case ID", 13.0, p.text, true);
            ui.add(
                TextEdit::singleline(&mut state.case_id)
                    .char_limit(64)
                    .hint_text("application-lab")
                    .desired_width(ui.available_width()),
            );
            text(
                ui,
                format!(
                    "{} · maximum {} MiB",
                    if npm {
                        "npm package-lock.json"
                    } else {
                        "Cargo.lock"
                    },
                    sca::MAX_LOCK_BYTES / (1024 * 1024)
                ),
                13.0,
                p.text,
                true,
            );
            ui.horizontal_wrapped(|ui| {
                selected_file(ui, state.lock.as_deref(), p);
                if ui.button("Choose lockfile…").clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .set_title(if npm {
                            "Choose local npm package-lock.json"
                        } else {
                            "Choose local Cargo.lock"
                        })
                        .add_filter(
                            if npm {
                                "npm lockfile JSON"
                            } else {
                                "Cargo lockfile"
                            },
                            if npm { &["json"] } else { &["lock"] },
                        )
                        .pick_file()
                {
                    match artifact::validate_path(&path) {
                        Ok(()) => state.lock = Some(path),
                        Err(error) => state.notice = Some((error, true)),
                    }
                }
                if ui
                    .add_enabled(state.lock.is_some(), egui::Button::new("Remove"))
                    .clicked()
                {
                    state.lock = None;
                }
            });
            text(
                ui,
                if npm {
                    "OSV npm advisory metadata"
                } else {
                    "OSV crates.io advisory metadata"
                },
                13.0,
                p.text,
                true,
            );
            ui.horizontal_wrapped(|ui| {
                if let Some(db) = state.database.as_ref() {
                    text(
                        ui,
                        format!(
                            "{} · {}",
                            if db.directory { "Directory" } else { "File" },
                            caption(&db.path)
                        ),
                        12.5,
                        p.accent2,
                        true,
                    );
                } else {
                    text(ui, "Not selected", 12.5, p.muted, false);
                }
                if ui.button("Choose ZIP / JSON…").clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .set_title("Choose local OSV advisory ZIP or JSON")
                        .add_filter("OSV advisory metadata", &["zip", "json"])
                        .pick_file()
                {
                    match artifact::validate_path(&path) {
                        Ok(()) => {
                            state.database = Some(Database {
                                path,
                                directory: false,
                            })
                        }
                        Err(error) => state.notice = Some((error, true)),
                    }
                }
                if ui.button("Choose extracted folder…").clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .set_title("Choose extracted local OSV folder")
                        .pick_folder()
                {
                    match artifact::validate_path(&path) {
                        Ok(()) => {
                            state.database = Some(Database {
                                path,
                                directory: true,
                            })
                        }
                        Err(error) => state.notice = Some((error, true)),
                    }
                }
                if ui
                    .add_enabled(state.database.is_some(), egui::Button::new("Remove"))
                    .clicked()
                {
                    state.database = None;
                }
            });
            let ready = state.ready();
            if let Err(message) = ready {
                text(ui, message, 12.5, p.muted, false);
            }
            ui.horizontal_wrapped(|ui| {
                let button = egui::Button::new(
                    RichText::new(if npm {
                        "Audit locked npm dependencies"
                    } else {
                        "Audit locked Rust dependencies"
                    })
                    .strong()
                    .color(p.on_accent),
                )
                .fill(p.accent);
                if ui
                    .add_enabled(ready.is_ok() && !state.busy(), button)
                    .clicked()
                {
                    state.audit(ui.ctx());
                }
                if ui.button("Clear workspace").clicked() {
                    state.clear();
                }
            });
        });
        if state.busy() {
            ui.horizontal_wrapped(|ui| {
                ui.spinner();
                text(
                    ui,
                    "One bounded local worker in progress",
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

fn summary(ui: &mut Ui, report: &Report, p: Palette) {
    text(
        ui,
        format!(
            "Case {} · {}",
            report.case_id,
            report.ecosystem.display_name()
        ),
        18.0,
        p.text,
        true,
    );
    let metrics = [
        ("Parsed name/version pairs", report.unique_packages, p.text),
        ("Matched name/version pairs", report.matched_packages, AMBER),
        ("Advisory match rows", report.findings.len(), p.accent2),
    ];
    let columns = if ui.available_width() >= 540.0 { 3 } else { 1 };
    for row in metrics.chunks(columns) {
        ui.columns(row.len(), |cols| {
            for (ui, (label, value, color)) in cols.iter_mut().zip(row) {
                text(ui, *label, 12.5, *color, true);
                text(ui, value.to_string(), 23.0, p.text, true);
            }
        });
    }
    text(
        ui,
        "These are exact package/version and supplied advisory matches, not deduplicated vulnerabilities or verified runtime reachability.",
        12.5,
        p.muted,
        false,
    );
    ui.separator();
    text(ui, "Coverage and excluded data", 15.0, p.text, true);
    text(
        ui,
        format!(
            "{} lock records · {} unknown lock records",
            report.lock_records, report.unknown_lock_records
        ),
        13.0,
        if report.unknown_lock_records > 0 {
            AMBER
        } else {
            p.text
        },
        true,
    );
    text(
        ui,
        format!(
            "{} advisory files · {} records · {} bytes read",
            report.database.files, report.database.records, report.database.bytes
        ),
        13.0,
        p.text,
        false,
    );
    if let Some(informational) = report.informational_match_rows {
        text(
            ui,
            format!("{informational} match rows explicitly marked informational by RustSec"),
            13.0,
            p.muted,
            true,
        );
    }
    if let Some(selected) = report.selected_ecosystem_advisories {
        text(
            ui,
            format!("{selected} active unique advisories in selected ecosystem"),
            13.0,
            if selected == 0 { AMBER } else { p.text },
            true,
        );
        if selected == 0 {
            text(
                ui,
                "No selected-ecosystem advisory records. Coverage is unavailable, not a clean audit.",
                13.0,
                AMBER,
                true,
            );
        }
    }
    text(
        ui,
        format!(
            "{} relevant advisories · {} unsupported checks",
            report.relevant_advisories, report.unsupported_checks
        ),
        13.0,
        if report.unsupported_checks > 0 {
            AMBER
        } else {
            p.text
        },
        true,
    );
    text(
        ui,
        format!(
            "{} invalid · {} duplicate · {} withdrawn advisories",
            report.invalid_advisories, report.duplicate_advisories, report.withdrawn_advisories
        ),
        13.0,
        if report.invalid_advisories > 0
            || report.duplicate_advisories > 0
            || report.withdrawn_advisories > 0
        {
            AMBER
        } else {
            p.muted
        },
        false,
    );
    text(
        ui,
        "Unknown records and unsupported checks represent unresolved coverage. Relevant means advisory metadata names a parsed package; it does not mean an affected version matched. Withdrawn records and duplicate admitted advisory IDs are excluded from matches and coverage counts.",
        12.5,
        p.muted,
        false,
    );
    if report.findings.is_empty() {
        text(
            ui,
            "No matches in supplied data. This does not establish safety or database completeness.",
            13.0,
            AMBER,
            true,
        );
    }
    text(ui, report.coverage_note, 13.0, p.muted, false);
}
fn dev_label(dev_only: Option<bool>) -> &'static str {
    match dev_only {
        Some(true) => "All recorded occurrences marked dev-only",
        Some(false) => "Not all recorded occurrences marked dev-only",
        None => "Dependency kind unknown (not in lockfile)",
    }
}
fn finding_table(
    ui: &mut Ui,
    report: &Report,
    visible: &[usize],
    selected: &mut Option<usize>,
    p: Palette,
) -> usize {
    ScrollArea::vertical()
        .id_salt("ag-sca-finding-list")
        .max_height(380.0)
        .auto_shrink([false, true])
        .show_rows(ui, ROW_HEIGHT, visible.len(), |ui, rows| {
            let laid_out = rows.len();
            for row in rows {
                let index = visible[row];
                let item = &report.findings[index];
                ui.allocate_ui_with_layout(
                    vec2(ui.available_width(), ROW_HEIGHT),
                    Layout::top_down(Align::LEFT),
                    |ui| {
                        let select = egui::Button::selectable(
                            *selected == Some(index),
                            RichText::new(format!("{}@{}", item.package, item.version))
                                .size(13.0)
                                .strong()
                                .color(p.text),
                        )
                        .truncate()
                        .min_size(vec2(ui.available_width(), 0.0));
                        if ui.add(select).clicked() {
                            *selected = Some(index);
                        }
                        ui.add(
                            Label::new(
                                RichText::new(format!(
                                    "{} · severity {}",
                                    item.advisory_id,
                                    item.severity.as_deref().unwrap_or("unknown")
                                ))
                                .monospace()
                                .size(12.5)
                                .color(p.accent2),
                            )
                            .truncate()
                            .selectable(false),
                        );
                        ui.add(
                            Label::new(
                                RichText::new(format!(
                                    "{} occurrences · {}",
                                    item.occurrences,
                                    dev_label(item.dev_only)
                                ))
                                .size(12.5)
                                .color(p.muted),
                            )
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
fn metadata_list(ui: &mut Ui, label: &str, values: &[String], empty: &str, p: Palette) {
    text(ui, label, 12.5, p.muted, true);
    if values.is_empty() {
        text(ui, empty, 13.0, p.text, false);
    } else {
        ScrollArea::vertical()
            .id_salt(label)
            .max_height(180.0)
            .auto_shrink([false, true])
            .show_rows(ui, 23.0, values.len(), |ui, rows| {
                for index in rows {
                    ui.add_sized(
                        vec2(ui.available_width(), 23.0),
                        Label::new(
                            RichText::new(&values[index])
                                .monospace()
                                .size(12.5)
                                .color(p.text),
                        )
                        .truncate()
                        .selectable(false),
                    )
                    .on_hover_text(&values[index]);
                }
            });
    }
}
fn selected_finding(ui: &mut Ui, item: &Finding, p: Palette) {
    text(ui, "Selected advisory match", 12.0, p.accent2, true);
    text(
        ui,
        format!("{}@{}", item.package, item.version),
        18.0,
        p.text,
        true,
    );
    text(
        ui,
        format!(
            "{} lock occurrences · {}",
            item.occurrences,
            dev_label(item.dev_only)
        ),
        13.0,
        p.muted,
        false,
    );
    if let Some(category) = item.informational {
        text(
            ui,
            format!("Informational advisory: {category} (supplied metadata)"),
            12.5,
            AMBER,
            true,
        );
    }
    text(ui, "Advisory ID", 12.5, p.muted, true);
    text(ui, &item.advisory_id, 14.0, p.text, true);
    text(
        ui,
        format!(
            "Advisory-declared severity: {}",
            item.severity.as_deref().unwrap_or("unknown (not supplied)")
        ),
        13.0,
        p.muted,
        true,
    );
    text(
        ui,
        "Severity is the supplied advisory label, not a computed CVSS score or runtime risk rating.",
        12.5,
        p.muted,
        false,
    );
    metadata_list(
        ui,
        "Supplied aliases",
        &item.aliases,
        "No aliases supplied.",
        p,
    );
    metadata_list(
        ui,
        "Matching OSV fixed endpoints (fixed_in)",
        &item.fixed_in,
        "No fixed endpoint declared for the matching range(s).",
        p,
    );
    text(
        ui,
        "Fixed endpoints are advisory range metadata, not a guaranteed safe or compatible upgrade. Other advisories, reachability and actual installation are not established. Dev-only is a lockfile marker, not runtime proof.",
        12.5,
        p.muted,
        false,
    );
}
fn results(ui: &mut Ui, state: &mut ScaState, p: Palette) {
    let Some(report) = state.report.clone() else {
        return;
    };
    card(ui, p, |ui| {
        text(ui, "02 / Normalized dependency audit", 18.0, p.text, true);
        text(
            ui,
            "Last finished audit, not the current editable selections.",
            12.5,
            p.muted,
            false,
        );
        summary(ui, &report, p);
        if ui
            .add_enabled(!state.busy(), egui::Button::new("Save audit JSON…"))
            .clicked()
            && let Some(path) = rfd::FileDialog::new()
                .set_title("Create normalized dependency audit")
                .set_file_name(if report.ecosystem.is_npm() {
                    "auditglass-npm-sca.json"
                } else {
                    "auditglass-cargo-sca.json"
                })
                .add_filter("JSON report", &["json"])
                .save_file()
        {
            state.save(ui.ctx(), path);
        }
        text(
            ui,
            "Export contains normalized match rows and coverage metadata, including package/version and advisory IDs, not the original lockfile, advisory documents or their local paths.",
            12.5,
            p.muted,
            false,
        );
    });
    ui.add_space(10.0);
    card(ui, p, |ui| {
        text(ui, "03 / Inspect matching records", 18.0, p.text, true);
        ui.add_enabled_ui(!state.busy(), |ui| {
            ui.add(
                TextEdit::singleline(&mut state.filter.query)
                    .char_limit(128)
                    .hint_text("Package, version, advisory ID, alias or severity")
                    .desired_width(ui.available_width()),
            );
            if report.ecosystem.is_npm() {
                ui.checkbox(
                    &mut state.filter.exclude_dev,
                    "Exclude pairs marked dev-only",
                );
            } else {
                text(
                    ui,
                    "Dependency kind unavailable from Cargo.lock.",
                    12.5,
                    p.muted,
                    false,
                );
            }
            ui.horizontal_wrapped(|ui| {
                if ui.button("Apply filter").clicked() {
                    state.apply_filter(ui.ctx());
                }
                if ui.button("Reset filter").clicked() {
                    state.filter = Filter::default();
                    state.apply_filter(ui.ctx());
                }
            });
        });
        text(
            ui,
            format!(
                "{} / {} match rows shown · {}",
                state.visible.len(),
                report.findings.len(),
                if !report.ecosystem.is_npm() {
                    "dependency kind unknown"
                } else if state.applied.exclude_dev {
                    "dev-only hidden"
                } else {
                    "all dependency flags"
                }
            ),
            13.0,
            p.accent2,
            true,
        );
        if !state.applied.query.trim().is_empty() {
            text(
                ui,
                format!("Applied substring: {}", state.applied.query.trim()),
                12.5,
                p.muted,
                false,
            );
        }
        if state.visible.is_empty() {
            text(
                ui,
                "No match rows visible; an empty filter or audit result is not proof of safety.",
                13.0,
                p.muted,
                false,
            );
        } else {
            finding_table(ui, &report, &state.visible, &mut state.selected, p);
            if let Some(item) = state.selected.and_then(|index| report.findings.get(index)) {
                ui.separator();
                selected_finding(ui, item, p);
            }
        }
    });
}
pub fn show(ui: &mut Ui, state: &mut ScaState, p: Palette) {
    state.poll();
    text(
        ui,
        "DEPENDENCY INTELLIGENCE / OFFLINE SCA",
        12.0,
        p.accent2,
        true,
    );
    text(
        ui,
        if state.ecosystem.is_npm() {
            "npm Dependency Audit"
        } else {
            "Cargo Dependency Audit"
        },
        26.0,
        p.text,
        true,
    );
    text(
        ui,
        "Compare locked package versions against the explicitly selected OSV ecosystem. No network or dependency installation.",
        14.0,
        p.muted,
        false,
    );
    ui.add_space(8.0);
    controls(ui, state, p);
    if state.report.is_some() {
        ui.add_space(10.0);
        results(ui, state, p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditglass::sca::DatabaseStats;

    fn item(name: &str, id: &str, dev_only: bool, severity: Option<&str>) -> Finding {
        Finding {
            package: name.into(),
            version: "1.2.3".into(),
            occurrences: 2,
            dev_only: Some(dev_only),
            advisory_id: id.into(),
            aliases: vec!["CVE-2026-1234".into()],
            severity: severity.map(str::to_owned),
            informational: None,
            fixed_in: vec!["1.2.4".into()],
        }
    }
    fn fixture() -> Report {
        Report {
            schema: 1,
            ecosystem: sca::Ecosystem::Npm,
            selected_ecosystem_advisories: None,
            informational_match_rows: None,
            case_id: "case-lab".into(),
            lock_records: 5,
            unknown_lock_records: 1,
            unique_packages: 2,
            database: DatabaseStats {
                files: 3,
                records: 6,
                bytes: 1024,
            },
            invalid_advisories: 1,
            duplicate_advisories: 1,
            withdrawn_advisories: 1,
            relevant_advisories: 2,
            unsupported_checks: 3,
            matched_packages: 2,
            findings: vec![
                item(
                    "@example/module",
                    "GHSA-AAAA-BBBB-CCCC",
                    false,
                    Some("high"),
                ),
                item("development-only", "GHSA-DDDD-EEEE-FFFF", true, None),
            ],
            coverage_note: "Supplied metadata only; no matches do not establish safety.",
        }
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
    fn labels(output: &egui::FullOutput) -> String {
        use egui::epaint::Shape;
        fn visit(shape: &Shape, out: &mut Vec<String>) {
            match shape {
                Shape::Text(text) => out.push(text.galley.text().to_owned()),
                Shape::Vec(children) => {
                    for child in children {
                        visit(child, out)
                    }
                }
                _ => {}
            }
        }
        let mut out = Vec::new();
        for shape in &output.shapes {
            visit(&shape.shape, &mut out);
        }
        out.join(" ")
    }

    #[test]
    fn filter_uses_normalized_metadata_and_preserves_dev_and_unknown_distinctions() {
        let report = fixture();
        assert_eq!(filter_rows(&report, &Filter::default()), [0, 1]);
        assert_eq!(
            filter_rows(
                &report,
                &Filter {
                    query: "cve-2026-1234".into(),
                    exclude_dev: true
                }
            ),
            [0]
        );
        assert_eq!(
            filter_rows(
                &report,
                &Filter {
                    query: "MODule".into(),
                    exclude_dev: false
                }
            ),
            [0]
        );
        assert_eq!(
            filter_rows(
                &report,
                &Filter {
                    query: "unknown".into(),
                    exclude_dev: false
                }
            ),
            [1]
        );
        assert!(
            filter_rows(
                &report,
                &Filter {
                    query: "not present".into(),
                    exclude_dev: false
                }
            )
            .is_empty()
        );
        assert!(!contains("x", "longer"));
        assert!(contains("x", ""));
    }
    #[test]
    fn normalized_export_bounded_no_local_paths_and_explicit_unknowns() {
        let report = fixture();
        let bytes = normalized_json(&report, MAX_REPORT_BYTES).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["unknown_lock_records"], 1);
        assert_eq!(value["unsupported_checks"], 3);
        assert_eq!(value["findings"][1]["severity"], serde_json::Value::Null);
        assert_eq!(value["findings"][0]["fixed_in"][0], "1.2.4");
        assert!(!text.contains("\"path\"") && !text.contains("package-lock.json"));
        assert!(normalized_json(&report, bytes.len() - 1).is_err());
        assert_eq!(normalized_json(&report, bytes.len()).unwrap(), bytes);
    }
    #[test]
    fn maximum_match_table_lays_out_only_visible_rows() {
        let mut report = fixture();
        report.findings = (0..100_000)
            .map(|n| item(&format!("package-{n}"), "GHSA-AAAA-BBBB-CCCC", false, None))
            .collect();
        let visible: Vec<_> = (0..report.findings.len()).collect();
        let p = crate::theme::Theme::NetworkStudio.palette();
        for width in [340.0, 960.0] {
            let ctx = egui::Context::default();
            crate::theme::Theme::NetworkStudio.apply(&ctx);
            let mut selected = Some(0);
            let mut drawn = 0;
            let output = ctx.run_ui(input(width, 600.0), |ui| {
                drawn = drawn.max(finding_table(ui, &report, &visible, &mut selected, p));
            });
            output.drop_without_applying_deltas();
            assert!(drawn > 0 && drawn <= 12, "laid out {drawn} of 100000");
        }
    }
    #[test]
    fn ecosystem_switch_clears_incompatible_inputs_and_unknown_role_is_visible() {
        let mut state = ScaState {
            case_id: "case-lab".into(),
            lock: Some(PathBuf::from("package-lock.json")),
            database: Some(Database {
                path: PathBuf::from("all.zip"),
                directory: false,
            }),
            report: Some(Arc::new(fixture())),
            ..ScaState::default()
        };
        state.switch_ecosystem(sca::Ecosystem::Cargo);
        assert!(state.lock.is_none() && state.database.is_none() && state.report.is_none());
        assert_eq!(state.case_id, "case-lab");
        let mut report = fixture();
        report.ecosystem = sca::Ecosystem::Cargo;
        report.schema = 2;
        report.selected_ecosystem_advisories = Some(2);
        report.informational_match_rows = Some(0);
        for finding in &mut report.findings {
            finding.dev_only = None;
        }
        assert_eq!(
            filter_rows(
                &report,
                &Filter {
                    query: String::new(),
                    exclude_dev: true
                }
            ),
            vec![0, 1]
        );
        assert!(dev_label(None).contains("unknown"));
    }

    #[test]
    fn headless_onboarding_and_match_details_do_not_start_a_worker() {
        let p = crate::theme::Theme::NetworkStudio.palette();
        for width in [340.0, 960.0] {
            let ctx = egui::Context::default();
            crate::theme::Theme::NetworkStudio.apply(&ctx);
            let mut state = ScaState::default();
            let output = ctx.run_ui(input(width, 1300.0), |ui| show(ui, &mut state, p));
            let drawn = labels(&output);
            for required in [
                "npm Dependency Audit",
                "package-lock.json",
                "not a Python script",
                "Choose ZIP / JSON",
                "Choose extracted folder",
                "never downloads it automatically",
            ] {
                assert!(drawn.contains(required), "missing label: {required}");
            }
            output.drop_without_applying_deltas();
            assert!(!state.busy() && state.report.is_none());
            state.report = Some(Arc::new(fixture()));
            state.visible = vec![0, 1];
            state.selected = Some(0);
            let output = ctx.run_ui(input(width, 3000.0), |ui| results(ui, &mut state, p));
            let drawn = labels(&output);
            for required in [
                "Matched name/version pairs",
                "unknown lock records",
                "unsupported checks",
                "withdrawn advisories",
                "@example/module@1.2.3",
                "GHSA-AAAA-BBBB-CCCC",
                "CVE-2026-1234",
                "1.2.4",
                "Advisory-declared severity: high",
                "not a guaranteed safe or compatible upgrade",
            ] {
                assert!(drawn.contains(required), "missing label: {required}");
            }
            output.drop_without_applying_deltas();
            assert!(!state.busy());
        }
    }
}
