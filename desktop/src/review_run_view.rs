//! Explicit incremental offline review. Only selected raw source/configuration
//! inputs, optional normalized map, and optional previous run are read. No
//! implicit cache, recursion, network, execution or raw-content display.
use crate::theme::{self, Palette};
use auditglass::{
    artifact,
    bundle::{Bundle, Kind, MAX_BUNDLE_BYTES, MAX_SLOTS},
    config::Format,
    review_run::{self, Input, MAX_RUN_BYTES, Paths, Report, State},
    scope,
    source_review::Language,
};
use eframe::egui::{self, Color32, Label, RichText, TextEdit, Ui};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, mpsc},
};

const AMBER: Color32 = Color32::from_rgb(240, 189, 102);
const RED: Color32 = Color32::from_rgb(248, 145, 145);

#[derive(Clone, Copy, PartialEq, Eq)]
enum FormatChoice {
    Source(Language),
    Config(Format),
}
impl Default for FormatChoice {
    fn default() -> Self {
        Self::Source(Language::Python)
    }
}
impl FormatChoice {
    fn kind(self) -> Kind {
        match self {
            Self::Source(_) => Kind::Source,
            Self::Config(_) => Kind::Config,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Source(language) => language.name(),
            Self::Config(format) => format.name(),
        }
    }
    fn caption(self) -> String {
        format!("{} / {}", self.kind().name(), self.name())
    }
}
struct Draft {
    uid: u64,
    id: String,
    route: String,
    format: FormatChoice,
    file: PathBuf,
}
struct Outcome {
    report: Report,
    bundle: Result<Bundle, &'static str>,
}
enum Work {
    Run(Box<Outcome>),
    Saved,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Job {
    Run,
    Save,
}
struct Pending {
    receiver: mpsc::Receiver<Result<Work, &'static str>>,
    job: Job,
}

#[derive(Default)]
pub struct ReviewRunState {
    case_id: String,
    map: Option<PathBuf>,
    prior: Option<PathBuf>,
    add_format: FormatChoice,
    inputs: Vec<Draft>,
    next_uid: u64,
    result: Option<Arc<Outcome>>,
    pending: Option<Pending>,
    notice: Option<(&'static str, bool)>,
}

struct LimitedWriter {
    bytes: Vec<u8>,
    limit: usize,
}
impl Write for LimitedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("review export exceeds byte limit"));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn normalized_json(value: &impl Serialize, limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut buffer = LimitedWriter {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut buffer, value)
        .and_then(|_| buffer.write_all(b"\n").map_err(serde_json::Error::io))
        .map_err(|_| "Cannot serialize normalized review within its byte limit.")?;
    Ok(buffer.bytes)
}
fn write_new(path: &Path, value: &impl Serialize, limit: usize) -> Result<(), &'static str> {
    artifact::write_new(path, &normalized_json(value, limit)?)
}

impl ReviewRunState {
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    fn add(&mut self, format: FormatChoice, file: PathBuf) -> Result<(), &'static str> {
        if self.busy() || self.inputs.len() >= MAX_SLOTS {
            return Err("Select at most 32 inputs and wait for the local worker to complete.");
        }
        artifact::validate_path(&file)?;
        let uid = self.next_uid;
        self.next_uid = self
            .next_uid
            .checked_add(1)
            .ok_or("Session input ID limit reached.")?;
        self.inputs.push(Draft {
            uid,
            id: String::new(),
            route: String::new(),
            format,
            file,
        });
        Ok(())
    }
    fn ready(&self) -> Result<(), &'static str> {
        scope::validate_case_id(&self.case_id)?;
        if !(1..=MAX_SLOTS).contains(&self.inputs.len()) {
            return Err("Select one to 32 explicit source or configuration inputs.");
        }
        let mut ids = BTreeSet::new();
        for input in &self.inputs {
            scope::validate_case_id(&input.id).map_err(|_| "Every input needs a stable ASCII slot ID (1–64 letters, digits, hyphens or underscores; start with a letter or digit).")?;
            if !ids.insert(input.id.as_str()) {
                return Err("Input slot IDs must be unique.");
            }
            if !input.route.is_empty()
                && (self.map.is_none() || !scope::export_route_allowed(&input.route))
            {
                return Err(
                    "An associated route needs a selected offline map and a valid exact route label.",
                );
            }
        }
        Ok(())
    }
    fn paths(&self) -> Paths {
        Paths {
            map: self.map.clone(),
            prior: self.prior.clone(),
            inputs: self
                .inputs
                .iter()
                .map(|input| Input {
                    id: input.id.clone(),
                    kind: input.format.kind(),
                    format: input.format.name().into(),
                    route: (!input.route.is_empty()).then(|| input.route.clone()),
                    file: input.file.clone(),
                })
                .collect(),
        }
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
        let (send, receiver) = mpsc::channel();
        let wake = ctx.clone();
        if std::thread::Builder::new()
            .name("auditglass-incremental-review".into())
            .spawn(move || {
                let _ = send.send(work());
                wake.request_repaint();
            })
            .is_err()
        {
            self.notice = Some(("Could not start the local review worker.", true));
            return false;
        }
        self.pending = Some(Pending { receiver, job });
        true
    }
    fn start(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        if let Err(message) = self.ready() {
            self.notice = Some((message, true));
            return;
        }
        let case_id = self.case_id.clone();
        let paths = self.paths();
        self.result = None;
        if self.spawn(ctx, Job::Run, move || {
            let report = review_run::run(&case_id, &paths)?;
            let bundle = review_run::to_bundle(&report);
            Ok(Work::Run(Box::new(Outcome { report, bundle })))
        }) {
            self.notice = Some((
                "Reviewing the explicitly selected bounded files; checking prior fingerprints only if supplied…",
                false,
            ));
        }
    }
    fn save(&mut self, ctx: &egui::Context, path: PathBuf, as_bundle: bool) {
        let Some(result) = self.result.clone() else {
            return;
        };
        if as_bundle && result.bundle.is_err() {
            return;
        }
        if self.spawn(ctx, Job::Save, move || {
            if as_bundle {
                write_new(
                    &path,
                    result.bundle.as_ref().map_err(|err| *err)?,
                    MAX_BUNDLE_BYTES,
                )?;
            } else {
                write_new(&path, &result.report, MAX_RUN_BYTES)?;
            }
            Ok(Work::Saved)
        }) {
            self.notice = Some(("Creating a new normalized JSON file…", false));
        }
    }
    pub fn poll(&mut self) {
        let Some(pending) = &self.pending else { return };
        let job = pending.job;
        let value = match pending.receiver.try_recv() {
            Ok(value) => value,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => {
                Err("The local review worker ended unexpectedly.")
            }
        };
        self.pending = None;
        match (job, value) {
            (Job::Run, Ok(Work::Run(outcome))) => {
                let complete = outcome.report.failed == 0;
                self.result = Some(Arc::from(outcome));
                self.notice = Some((
                    if complete {
                        "Incremental review finished. Inspect the normalized outcomes."
                    } else {
                        "Incremental review ended with failed entries. Inspect the partial run; no bundle can omit those failures."
                    },
                    !complete,
                ));
            }
            (Job::Save, Ok(Work::Saved)) => {
                self.notice = Some((
                    "Normalized JSON saved to a new file without overwriting an existing file.",
                    false,
                ))
            }
            (_, result) => {
                self.notice = Some((
                    result
                        .err()
                        .unwrap_or("Unexpected local review worker result."),
                    true,
                ))
            }
        }
    }
    fn clear(&mut self) {
        if !self.busy() {
            self.case_id.clear();
            self.map = None;
            self.prior = None;
            self.inputs.clear();
            self.result = None;
            self.notice = Some(("Review selections and in-memory result cleared.", false));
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
    let mut value: String = chars.by_ref().take(96).map(|c| if c.is_control() || matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}') {'�'} else {c}).collect();
    if chars.next().is_some() {
        value.push('…');
    }
    value
}
fn choose_json(name: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title(name)
        .add_filter("JSON", &["json"])
        .pick_file()
}
fn choose_input(format: FormatChoice) -> Option<PathBuf> {
    // Dockerfiles have no required extension; neither source selection nor
    // input format is inferred from filenames.
    let dialog = rfd::FileDialog::new().set_title(format!("Choose raw {} input", format.caption()));
    dialog.pick_file()
}
fn save_json(name: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Create normalized JSON")
        .set_file_name(name)
        .add_filter("JSON", &["json"])
        .save_file()
}

fn file_field(
    ui: &mut Ui,
    name: &'static str,
    path: &mut Option<PathBuf>,
    p: Palette,
) -> Option<&'static str> {
    let mut error = None;
    text(ui, name, 13.0, p.text, true);
    ui.horizontal_wrapped(|ui| {
        if let Some(path) = path.as_ref() {
            text(ui, caption(path), 12.5, p.accent2, true);
        } else {
            text(ui, "Not selected", 12.5, p.muted, false);
        }
        if ui.button("Choose JSON…").clicked()
            && let Some(file) = choose_json(name)
        {
            match artifact::validate_path(&file) {
                Ok(()) => *path = Some(file),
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
fn format_picker(ui: &mut Ui, value: &mut FormatChoice, id: &'static str) {
    egui::ComboBox::from_id_salt(id)
        .selected_text(value.caption())
        .show_ui(ui, |ui| {
            for language in Language::ALL {
                let choice = FormatChoice::Source(language);
                ui.selectable_value(value, choice, choice.caption());
            }
            ui.separator();
            for format in Format::ALL {
                let choice = FormatChoice::Config(format);
                ui.selectable_value(value, choice, choice.caption());
            }
        });
}
fn controls(ui: &mut Ui, state: &mut ReviewRunState, p: Palette) {
    card(ui, p, |ui| {
        text(ui, "01 / Choose review inputs", 18.0, p.text, true);
        ui.add_enabled_ui(!state.busy(),|ui| {
            text(ui,"Case ID (must match any prior run)",13.0,p.text,true);
            ui.add(TextEdit::singleline(&mut state.case_id).char_limit(64).hint_text("application-lab").desired_width(ui.available_width()));
            if let Some(error)=file_field(ui,"Optional normalized offline map JSON",&mut state.map,p) {state.notice=Some((error,true));}
            if let Some(error)=file_field(ui,"Optional previous review-run JSON",&mut state.prior,p) {state.notice=Some((error,true));}
            text(ui,"Reuse requires the same case, stable slot ID, kind, format, route, engine, analyzer revision and exact bytes with a completed prior result. Prior reports are supplied evidence, not authenticated cache entries.",12.5,p.muted,false);
            ui.separator();
            text(ui,format!("Raw source/configuration inputs · {} / {MAX_SLOTS}",state.inputs.len()),15.0,p.text,true);
            ui.horizontal_wrapped(|ui| {
                format_picker(ui,&mut state.add_format,"add-format");
                if ui.add_enabled(state.inputs.len()<MAX_SLOTS,egui::Button::new("Choose input file…")).clicked()
                    && let Some(path)=choose_input(state.add_format)
                    && let Err(error)=state.add(state.add_format,path) {state.notice=Some((error,true));}
            });
            text(ui,"Use stable role IDs across runs. Route associations are operator labels referring to supplied map exports, not verified runtime relationships.",12.5,p.muted,false);
            let mut remove=None; let mut error=None;
            for (index,input) in state.inputs.iter_mut().enumerate() {
                ui.push_id(("review-input",input.uid),|ui| {
                    let label=if input.id.is_empty() {format!("{} / unnamed · {}",index+1,input.format.caption())} else {format!("{} · {}",input.id,input.format.caption())};
                    egui::CollapsingHeader::new(label).id_salt("fields").default_open(true).show(ui,|ui| {
                        format_picker(ui,&mut input.format,"input-format");
                        text(ui,"Stable slot ID",12.5,p.text,true);
                        ui.add(TextEdit::singleline(&mut input.id).char_limit(64).hint_text("server-source").desired_width(ui.available_width()));
                        text(ui,"Optional exact map route",12.5,p.text,true);
                        ui.add(TextEdit::singleline(&mut input.route).char_limit(scope::MAX_ROUTE_BYTES).hint_text("/app#/home · blank means unassociated").desired_width(ui.available_width()));
                        ui.horizontal_wrapped(|ui| {
                            text(ui,caption(&input.file),12.5,p.accent2,true);
                            if ui.button("Replace file…").clicked() && let Some(path)=choose_input(input.format) {match artifact::validate_path(&path){Ok(())=>input.file=path,Err(message)=>error=Some(message)}}
                            if ui.button("Remove input").clicked() {remove=Some(index);}
                        });
                    });
                });
            }
            if let Some(index)=remove {state.inputs.remove(index);}
            if let Some(error)=error {state.notice=Some((error,true));}
            let ready=state.ready(); if let Err(error)=ready {text(ui,error,12.5,p.muted,false);}
            ui.horizontal_wrapped(|ui| {
                let run=egui::Button::new(RichText::new("Run incremental review").strong().color(p.on_accent)).fill(p.accent);
                if ui.add_enabled(ready.is_ok() && !state.busy(),run).clicked() {state.start(ui.ctx());}
                if ui.button("Clear workspace").clicked() {state.clear();}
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

fn state_color(state: State, p: Palette) -> Color32 {
    match state {
        State::Analyzed => p.accent2,
        State::Reused => p.accent,
        State::Unreadable | State::Rejected => AMBER,
    }
}
fn state_note(state: State) -> &'static str {
    match state {
        State::Analyzed => "Analyzed this run.",
        State::Reused => "Reused supplied prior normalized result; the parser was not rerun.",
        State::Unreadable => "Could not read the file as admitted bounded UTF-8 input; no result.",
        State::Rejected => "Read the input, but review or normalization rejected it; no result.",
    }
}
fn report_summary(ui: &mut Ui, report: &Report, p: Palette) {
    text(
        ui,
        format!("Case {} · engine {}", report.case_id, report.engine),
        17.0,
        p.text,
        true,
    );
    text(
        ui,
        format!(
            "Analyzer revision: {}…",
            report
                .analyzer_revision
                .get(..12)
                .unwrap_or(&report.analyzer_revision)
        ),
        12.5,
        p.muted,
        false,
    );
    ui.horizontal_wrapped(|ui| {
        text(
            ui,
            format!("{} analyzed", report.analyzed),
            18.0,
            p.accent2,
            true,
        );
        text(
            ui,
            format!("{} reused", report.reused),
            18.0,
            p.accent,
            true,
        );
        text(
            ui,
            format!("{} failed", report.failed),
            18.0,
            if report.failed > 0 { AMBER } else { p.muted },
            true,
        );
    });
    if let Some(map) = &report.map {
        text(
            ui,
            format!(
                "Offline map: {} / {} parsed · {} missing exports",
                map.summary.parsed,
                map.summary.routes.len(),
                map.summary.missing_exports
            ),
            13.0,
            if map.summary.all_observed_routes_supplied {
                p.muted
            } else {
                AMBER
            },
            true,
        );
    } else {
        text(
            ui,
            "Offline map absent; no map coverage",
            12.5,
            p.muted,
            false,
        );
    }
    text(
        ui,
        "Counts describe review activity and source evidence, not vulnerabilities, remediation or runtime safety. Reuse does not authenticate a prior result.",
        12.5,
        p.muted,
        false,
    );
    for entry in &report.entries {
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            text(ui, &entry.id, 15.0, p.text, true);
            text(
                ui,
                format!("{} / {}", entry.kind.name(), entry.format),
                12.5,
                p.muted,
                false,
            );
            text(
                ui,
                entry.state.name(),
                13.0,
                state_color(entry.state, p),
                true,
            );
        });
        text(ui, state_note(entry.state), 12.5, p.muted, false);
        if let Some(route) = &entry.route {
            text(
                ui,
                format!("Operator-associated map route: {route}"),
                12.5,
                p.muted,
                false,
            );
        }
        if let Some(slot) = &entry.result {
            let summary = &slot.summary;
            let count = summary
                .counts
                .iter()
                .fold(0usize, |sum, row| sum.saturating_add(row.count));
            text(
                ui,
                format!(
                    "{} inspected · {} unknown · {} observations · {}",
                    summary.inspected,
                    summary.unknown,
                    count,
                    if summary.parse_complete {
                        "declared review completed"
                    } else {
                        "incomplete review coverage"
                    }
                ),
                13.0,
                if summary.unknown > 0 || !summary.parse_complete {
                    AMBER
                } else {
                    p.text
                },
                true,
            );
        } else {
            text(
                ui,
                "No observation coverage for this slot; not a clean result.",
                12.5,
                AMBER,
                true,
            );
        }
        if let Some(fp) = &entry.fingerprint {
            ui.push_id(("fingerprint", &entry.id), |ui| {
                ui.collapsing("Exact input fingerprint", |ui| {
                    text(
                        ui,
                        format!("{} bytes · SHA-256", fp.bytes),
                        12.5,
                        p.muted,
                        false,
                    );
                    ui.add(
                        Label::new(RichText::new(&fp.sha256).monospace().color(p.text))
                            .wrap()
                            .selectable(false),
                    );
                });
            });
        }
    }
}
fn results(ui: &mut Ui, state: &mut ReviewRunState, p: Palette) {
    let Some(result) = state.result.clone() else {
        return;
    };
    card(ui, p, |ui| {
        text(ui, "02 / Normalized review run", 18.0, p.text, true);
        text(
            ui,
            "Last finished run, not the current editable selections. Saved runs contain normalized outcomes, operator labels and exact input digests, not raw contents or file paths.",
            12.5,
            p.muted,
            false,
        );
        report_summary(ui, &result.report, p);
        if let Err(message) = result.bundle.as_ref() {
            text(
                ui,
                format!("Bundle unavailable: {message}"),
                13.0,
                AMBER,
                true,
            );
        } else {
            text(
                ui,
                "Normalized bundle available. Bundle validation is not proof of complete coverage or safety.",
                13.0,
                p.accent2,
                true,
            );
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(!state.busy(), egui::Button::new("Save run JSON…"))
                .clicked()
                && let Some(path) = save_json("auditglass-review-run.json")
            {
                state.save(ui.ctx(), path, false);
            }
            if ui
                .add_enabled(
                    !state.busy() && result.bundle.is_ok(),
                    egui::Button::new("Save bundle JSON…"),
                )
                .clicked()
                && let Some(path) = save_json("auditglass-bundle.json")
            {
                state.save(ui.ctx(), path, true);
            }
        });
        text(
            ui,
            "A partial run may be saved for inspection and later explicit reuse, but failed slots cannot disappear into a successful-looking bundle.",
            12.5,
            p.muted,
            false,
        );
    });
}

pub fn show(ui: &mut Ui, state: &mut ReviewRunState, p: Palette) {
    state.poll();
    text(
        ui,
        "REVIEW STUDIO / INCREMENTAL OFFLINE RUN",
        12.0,
        p.accent2,
        true,
    );
    text(ui, "Incremental Review", 26.0, p.text, true);
    text(
        ui,
        "Explicitly select raw local source and configuration files, optionally reuse eligible evidence from a saved prior run, and assemble a normalized bundle only after validation.",
        14.0,
        p.muted,
        false,
    );
    text(
        ui,
        "No network calls, hidden file scans, source execution or automatic persistence.",
        13.0,
        p.muted,
        false,
    );
    ui.add_space(8.0);
    controls(ui, state, p);
    if state.result.is_some() {
        ui.add_space(10.0);
        results(ui, state, p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditglass::{
        bundle::{Count, Slot, Summary},
        review_run::{ENGINE, Entry, Fingerprint},
    };

    fn entry(id: &str, state: State) -> Entry {
        let successful = matches!(state, State::Analyzed | State::Reused);
        Entry {
            id: id.into(),
            kind: Kind::Source,
            format: "python".into(),
            route: None,
            state,
            fingerprint: (state != State::Unreadable).then(|| Fingerprint {
                bytes: 12,
                sha256: "a".repeat(64),
            }),
            result: successful.then(|| Slot {
                id: id.into(),
                kind: Kind::Source,
                route: None,
                result_sha256: "b".repeat(64),
                summary: Summary {
                    format: "python".into(),
                    inspected: 1,
                    unknown: 1,
                    parse_complete: true,
                    counts: vec![Count {
                        id: "unresolved-query".into(),
                        severity: "info".into(),
                        count: 1,
                    }],
                },
            }),
        }
    }
    fn fixture() -> Report {
        Report {
            schema: 1,
            engine: ENGINE.into(),
            analyzer_revision: review_run::ANALYZER_REVISION.into(),
            case_id: "case-lab".into(),
            map: None,
            entries: vec![
                entry("analyzed", State::Analyzed),
                entry("rejected", State::Rejected),
                entry("reused", State::Reused),
                entry("unreadable", State::Unreadable),
            ],
            analyzed: 1,
            reused: 1,
            failed: 2,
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
    fn explicit_ids_formats_and_routes_are_admitted_before_worker_start() {
        let mut state = ReviewRunState {
            case_id: "case-lab".into(),
            ..Default::default()
        };
        assert!(state.ready().is_err());
        state
            .add(
                FormatChoice::Source(Language::TypeScript),
                PathBuf::from("source.ts"),
            )
            .unwrap();
        assert!(state.ready().is_err());
        state.inputs[0].id = "server-source".into();
        assert!(state.ready().is_ok());
        state
            .add(
                FormatChoice::Config(Format::Dockerfile),
                PathBuf::from("Dockerfile"),
            )
            .unwrap();
        state.inputs[1].id = "server-source".into();
        assert!(state.ready().is_err());
        state.inputs[1].id = "container-config".into();
        state.inputs[1].route = "/home".into();
        assert!(state.ready().is_err());
        state.map = Some(PathBuf::from("map.json"));
        assert!(state.ready().is_ok());
        let paths = state.paths();
        assert_eq!(paths.inputs[0].format, "typescript");
        assert_eq!(paths.inputs[1].kind, Kind::Config);
        assert_eq!(paths.inputs[1].route.as_deref(), Some("/home"));
        state.inputs[1].route = "/home?x".into();
        assert!(state.ready().is_err());
        state.inputs[1].route.clear();
        for n in 2..MAX_SLOTS {
            state
                .add(
                    FormatChoice::Source(Language::Python),
                    PathBuf::from(format!("file-{n}.py")),
                )
                .unwrap();
            state.inputs[n].id = format!("slot-{n}");
        }
        assert!(state.ready().is_ok());
        assert!(
            state
                .add(
                    FormatChoice::Config(Format::Dockerfile),
                    PathBuf::from("excess")
                )
                .is_err()
        );
        assert!(!state.busy());
    }

    #[test]
    fn partial_run_serializes_but_bundle_admission_and_save_guard_reject_it() {
        let report = fixture();
        let bytes = normalized_json(&report, MAX_RUN_BYTES).unwrap();
        assert_eq!(
            review_run::parse(std::str::from_utf8(&bytes).unwrap()).unwrap(),
            report
        );
        assert!(normalized_json(&report, bytes.len() - 1).is_err());
        assert!(review_run::to_bundle(&report).is_err());
        let bundle = review_run::to_bundle(&report);
        let mut state = ReviewRunState {
            result: Some(Arc::new(Outcome {
                report: report.clone(),
                bundle,
            })),
            ..Default::default()
        };
        let ctx = egui::Context::default();
        // Guard is checked before spawning a worker; no actual file is written.
        state.save(&ctx, PathBuf::from("must-not-be-created.json"), true);
        assert!(!state.busy());
        let mut complete = report;
        complete.entries.retain(|entry| entry.result.is_some());
        complete.failed = 0;
        let bundle = review_run::to_bundle(&complete).unwrap();
        assert_eq!(bundle.slots.len(), 2);
    }

    #[test]
    fn headless_results_separate_all_terminal_states_and_never_auto_run() {
        let p = crate::theme::Theme::NetworkStudio.palette();
        for width in [340.0, 960.0] {
            let ctx = egui::Context::default();
            crate::theme::Theme::NetworkStudio.apply(&ctx);
            let mut state = ReviewRunState::default();
            let output = ctx.run_ui(input(width, 1300.0), |ui| show(ui, &mut state, p));
            let drawn = labels(&output);
            for required in [
                "Incremental Review",
                "Optional previous review-run JSON",
                "Raw source/configuration inputs",
                "No network calls",
            ] {
                assert!(drawn.contains(required), "missing label: {required}");
            }
            output.drop_without_applying_deltas();
            assert!(!state.busy() && state.result.is_none());
            let report = fixture();
            let bundle = review_run::to_bundle(&report);
            state.result = Some(Arc::new(Outcome { report, bundle }));
            let output = ctx.run_ui(input(width, 2500.0), |ui| results(ui, &mut state, p));
            let drawn = labels(&output);
            for required in [
                "1 analyzed",
                "1 reused",
                "2 failed",
                "unreadable",
                "rejected",
                "Bundle unavailable",
                "No observation coverage for this slot",
                "prior result",
            ] {
                assert!(drawn.contains(required), "missing label: {required}");
            }
            output.drop_without_applying_deltas();
            assert!(!state.busy());
        }
    }
}
