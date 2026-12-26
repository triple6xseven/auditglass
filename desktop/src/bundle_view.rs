//! Explicit offline assembly and comparison of normalized application evidence.
//! File selection does not read a report. A separate bounded worker validates
//! selected files on Build/Compare; reports never trigger source parsing or
//! network activity. Saved bundles contain only the core normalized snapshot.

use crate::theme::{self, Palette};
use auditglass::{
    artifact,
    bundle::{
        self, Bundle, BundleDiff, BundlePaths, Change, Kind, MAX_BUNDLE_BYTES, MAX_SLOTS,
        MapSnapshot, Slot, SlotInput,
    },
    scope,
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
enum Area {
    Build,
    Compare,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkKind {
    Build,
    Compare,
    SaveBundle,
    SaveComparison,
}

impl WorkKind {
    fn area(self) -> Area {
        match self {
            Self::Build | Self::SaveBundle => Area::Build,
            Self::Compare | Self::SaveComparison => Area::Compare,
        }
    }
}

enum WorkResult {
    Built(Bundle),
    Compared(BundleDiff),
    Saved,
}

struct Pending {
    receive: mpsc::Receiver<Result<WorkResult, &'static str>>,
    kind: WorkKind,
}

struct Notice {
    message: &'static str,
    attention: bool,
}

struct DraftSlot {
    // Native widget IDs stay stable when a different row is removed.
    uid: u64,
    id: String,
    kind: Kind,
    route: String,
    file: PathBuf,
}

#[derive(Default)]
pub struct BundleState {
    case_id: String,
    map: Option<PathBuf>,
    slots: Vec<DraftSlot>,
    next_uid: u64,
    before: Option<PathBuf>,
    after: Option<PathBuf>,
    bundle: Option<Arc<Bundle>>,
    comparison: Option<Arc<BundleDiff>>,
    pending: Option<Pending>,
    build_notice: Option<Notice>,
    compare_notice: Option<Notice>,
}

struct BoundedJson {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for BoundedJson {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("normalized evidence exceeds byte limit"));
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
        .map_err(|_| "Cannot serialize normalized evidence within its byte limit.")?;
    Ok(buffer.bytes)
}

fn write_normalized(path: &Path, value: &impl Serialize) -> Result<(), &'static str> {
    artifact::write_new(path, &normalized_json(value, MAX_BUNDLE_BYTES)?)
}

impl BundleState {
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }

    fn notice(&mut self, area: Area, message: &'static str, attention: bool) {
        let notice = Some(Notice { message, attention });
        match area {
            Area::Build => self.build_notice = notice,
            Area::Compare => self.compare_notice = notice,
        }
    }

    fn add_slot(&mut self, kind: Kind, file: PathBuf) -> Result<(), &'static str> {
        if self.busy() {
            return Err("A local evidence worker is already running.");
        }
        if self.slots.len() >= MAX_SLOTS {
            return Err("Select at most 32 normalized report slots.");
        }
        artifact::validate_path(&file)?;
        let uid = self.next_uid;
        self.next_uid = self
            .next_uid
            .checked_add(1)
            .ok_or("Session slot ID limit reached; reopen the workspace.")?;
        // Never derive a stable logical slot ID from a file name or ordering.
        // The operator deliberately chooses it so comparisons have a basis.
        self.slots.push(DraftSlot {
            uid,
            id: String::new(),
            kind,
            route: String::new(),
            file,
        });
        Ok(())
    }

    fn build_ready(&self) -> Result<(), &'static str> {
        scope::validate_case_id(&self.case_id)?;
        if self.slots.len() > MAX_SLOTS || (self.slots.is_empty() && self.map.is_none()) {
            return Err("Select one to 32 normalized report slots or an offline map.");
        }
        let mut ids = BTreeSet::new();
        for slot in &self.slots {
            scope::validate_case_id(&slot.id).map_err(|_| "Every slot needs a stable ID of 1–64 ASCII letters, digits, hyphens or underscores, starting with a letter or digit.")?;
            if !ids.insert(slot.id.as_str()) {
                return Err("Slot IDs must be unique within the bundle.");
            }
            if !slot.route.is_empty() && self.map.is_none() {
                return Err(
                    "A route association requires a selected offline map; clear the association or select the map.",
                );
            }
            if !slot.route.is_empty() && !scope::export_route_allowed(&slot.route) {
                return Err(
                    "Use a bounded exact offline route, without query values, credentials or traversal.",
                );
            }
        }
        Ok(())
    }

    fn paths(&self) -> BundlePaths {
        BundlePaths {
            map: self.map.clone(),
            slots: self
                .slots
                .iter()
                .map(|slot| SlotInput {
                    id: slot.id.clone(),
                    kind: slot.kind,
                    route: (!slot.route.is_empty()).then(|| slot.route.clone()),
                    file: slot.file.clone(),
                })
                .collect(),
        }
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
            .name("auditglass-bundle-worker".into())
            .spawn(move || {
                let _ = send.send(work());
                wake.request_repaint();
            })
            .is_err()
        {
            self.notice(
                kind.area(),
                "Could not start the local evidence worker.",
                true,
            );
            return false;
        }
        self.pending = Some(Pending { receive, kind });
        true
    }

    fn build(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        if let Err(message) = self.build_ready() {
            self.notice(Area::Build, message, true);
            return;
        }
        let id = self.case_id.clone();
        let paths = self.paths();
        // Do not allow the old assembly to masquerade as a failed repeat.
        self.bundle = None;
        if self.spawn(ctx, WorkKind::Build, move || {
            bundle::build_paths(&id, &paths).map(WorkResult::Built)
        }) {
            self.notice(
                Area::Build,
                "Validating the explicitly selected normalized reports and route associations…",
                false,
            );
        }
    }

    fn compare_selected(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        let (Some(before), Some(after)) = (self.before.clone(), self.after.clone()) else {
            self.notice(
                Area::Compare,
                "Select both before and after bundle JSON files.",
                true,
            );
            return;
        };
        self.comparison = None;
        if self.spawn(ctx, WorkKind::Compare, move || {
            let before = bundle::read_bundle(&before)?;
            let after = bundle::read_bundle(&after)?;
            bundle::compare(&before, &after).map(WorkResult::Compared)
        }) {
            self.notice(
                Area::Compare,
                "Reading and comparing two bounded offline evidence bundles…",
                false,
            );
        }
    }

    fn save_bundle(&mut self, ctx: &egui::Context, path: PathBuf) {
        let Some(snapshot) = self.bundle.clone() else {
            return;
        };
        if self.spawn(ctx, WorkKind::SaveBundle, move || {
            write_normalized(&path, &*snapshot)?;
            Ok(WorkResult::Saved)
        }) {
            self.notice(
                Area::Build,
                "Creating a new normalized evidence bundle JSON…",
                false,
            );
        }
    }

    fn save_comparison(&mut self, ctx: &egui::Context, path: PathBuf) {
        let Some(comparison) = self.comparison.clone() else {
            return;
        };
        if self.spawn(ctx, WorkKind::SaveComparison, move || {
            write_normalized(&path, &*comparison)?;
            Ok(WorkResult::Saved)
        }) {
            self.notice(
                Area::Compare,
                "Creating a new normalized comparison JSON…",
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
                Err("The local evidence worker ended unexpectedly.")
            }
            Err(mpsc::TryRecvError::Empty) => return,
        };
        self.pending = None;
        match (kind, result) {
            (WorkKind::Build, Ok(WorkResult::Built(snapshot))) => {
                self.bundle = Some(Arc::new(snapshot));
                self.notice(
                    Area::Build,
                    "Evidence bundle assembled in memory. It has not been saved.",
                    false,
                );
            }
            (WorkKind::Compare, Ok(WorkResult::Compared(comparison))) => {
                self.comparison = Some(Arc::new(comparison));
                self.notice(
                    Area::Compare,
                    "Comparison completed. Inspect the map, slot associations and coverage states.",
                    false,
                );
            }
            (WorkKind::SaveBundle | WorkKind::SaveComparison, Ok(WorkResult::Saved)) => {
                self.notice(
                    kind.area(),
                    "Normalized JSON saved to a new file. Existing files were not overwritten.",
                    false,
                );
            }
            (_, result) => self.notice(
                kind.area(),
                result.err().unwrap_or("Unexpected local evidence result."),
                true,
            ),
        }
    }

    fn clear_build(&mut self) {
        if !self.busy() {
            self.case_id.clear();
            self.map = None;
            self.slots.clear();
            self.bundle = None;
            self.notice(
                Area::Build,
                "Bundle selections and in-memory result cleared.",
                false,
            );
        }
    }

    fn clear_compare(&mut self) {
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

fn kind_title(kind: Kind) -> &'static str {
    match kind {
        Kind::Source => "Source Review",
        Kind::Config => "Configuration Review",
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

fn code(ui: &mut Ui, value: impl Into<String>, color: Color32) {
    ui.add(
        Label::new(RichText::new(value).monospace().size(12.5).color(color))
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

fn status(ui: &mut Ui, state: &BundleState, area: Area, p: Palette) {
    if state
        .pending
        .as_ref()
        .is_some_and(|job| job.kind.area() == area)
    {
        ui.horizontal_wrapped(|ui| {
            ui.spinner();
            text(
                ui,
                "One local evidence worker in progress",
                13.0,
                p.text,
                true,
            );
        });
    }
    let notice = match area {
        Area::Build => &state.build_notice,
        Area::Compare => &state.compare_notice,
    };
    if let Some(notice) = notice {
        text(
            ui,
            notice.message,
            13.0,
            if notice.attention { RED } else { p.accent2 },
            true,
        );
    }
}

fn file_caption(path: &Path) -> String {
    // Basenames help distinguish local selections; never echo a full path.
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let mut chars = name.chars();
    let mut value: String = chars.by_ref().take(96).map(|ch| if ch.is_control() || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') { '�' } else { ch }).collect();
    if chars.next().is_some() {
        value.push('…');
    }
    value
}

fn pick_json(title: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title(title)
        .add_filter("Normalized JSON", &["json"])
        .pick_file()
}

fn save_json(title: &str, name: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title(title)
        .set_file_name(name)
        .add_filter("Normalized JSON", &["json"])
        .save_file()
}

fn optional_picker(
    ui: &mut Ui,
    name: &'static str,
    path: &mut Option<PathBuf>,
    p: Palette,
) -> Option<&'static str> {
    let mut error = None;
    text(ui, name, 13.5, p.text, true);
    ui.horizontal_wrapped(|ui| {
        match path {
            Some(path) => text(
                ui,
                format!("SELECTED · {}", file_caption(path)),
                12.5,
                p.accent2,
                true,
            ),
            None => text(ui, "Not selected", 12.5, p.muted, false),
        }
        if ui.button("Choose JSON…").clicked()
            && let Some(chosen) = pick_json(name)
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

fn slot_fields(
    ui: &mut Ui,
    slot: &mut DraftSlot,
    map_selected: bool,
    p: Palette,
) -> (bool, Option<&'static str>) {
    let mut remove = false;
    let mut error = None;
    // IDs and route names are constrained by core admission. No local paths
    // enter result data, and no association is inferred from filenames.
    ui.horizontal_wrapped(|ui| {
        text(ui, "Slot kind", 13.0, p.muted, false);
        for kind in Kind::ALL {
            ui.selectable_value(&mut slot.kind, kind, kind_title(kind));
        }
    });
    text(ui, "Stable slot ID", 13.0, p.text, true);
    ui.add(
        TextEdit::singleline(&mut slot.id)
            .char_limit(64)
            .hint_text("server-source")
            .desired_width(ui.available_width()),
    );
    text(
        ui,
        "Optional exact map route (operator association)",
        13.0,
        p.text,
        true,
    );
    ui.add(
        TextEdit::singleline(&mut slot.route)
            .char_limit(scope::MAX_ROUTE_BYTES)
            .hint_text("/app#/settings · leave blank if unassociated")
            .desired_width(ui.available_width()),
    );
    if !slot.route.is_empty() && !map_selected {
        text(
            ui,
            "This association requires an offline map export.",
            12.5,
            AMBER,
            true,
        );
    }
    ui.horizontal_wrapped(|ui| {
        text(ui, file_caption(&slot.file), 12.5, p.accent2, true);
        if ui.button("Replace JSON…").clicked()
            && let Some(chosen) = pick_json("Choose normalized review JSON")
        {
            match artifact::validate_path(&chosen) {
                Ok(()) => slot.file = chosen,
                Err(message) => error = Some(message),
            }
        }
        if ui.button("Remove slot").clicked() {
            remove = true;
        }
    });
    (remove, error)
}

fn build_controls(ui: &mut Ui, state: &mut BundleState, p: Palette) {
    card(ui, p, |ui| {
        text(
            ui,
            "01  /  Assemble application evidence",
            19.0,
            p.text,
            true,
        );
        text(
            ui,
            "Choose a saved offline map and/or up to 32 normalized Source Review and Configuration Review JSON reports. Raw HTML, raw source, ordinary package files and raw scanner reports are not admitted here.",
            13.0,
            p.muted,
            false,
        );
        ui.add_enabled_ui(!state.busy(), |ui| {
            text(ui, "Shared case ID", 13.5, p.text, true);
            ui.add(TextEdit::singleline(&mut state.case_id).char_limit(64).hint_text("application-lab-001").desired_width(ui.available_width()));
            if let Some(error) = optional_picker(ui, "Optional offline site-map JSON", &mut state.map, p) { state.notice(Area::Build, error, true); }
            ui.separator();
            text(ui, format!("Normalized report slots · {} / {MAX_SLOTS}", state.slots.len()), 16.0, p.text, true);
            text(ui, "Choose unique logical labels and keep the same ID for the same role across snapshots. An optional route associates a report with a supplied map export by your declaration only, not verified runtime usage or data flow.", 12.5, p.muted, false);
            ui.horizontal_wrapped(|ui| {
                for (kind, label) in [(Kind::Source, "Add source review JSON…"), (Kind::Config, "Add configuration review JSON…")] {
                    if ui.add_enabled(state.slots.len() < MAX_SLOTS, egui::Button::new(label)).clicked()
                        && let Some(file) = pick_json(kind_title(kind))
                        && let Err(message) = state.add_slot(kind, file)
                    { state.notice(Area::Build, message, true); }
                }
            });
            let mut remove = None;
            let mut error = None;
            let map_selected = state.map.is_some();
            for (index, slot) in state.slots.iter_mut().enumerate() {
                ui.push_id(("ag-bundle-slot", slot.uid), |ui| {
                    let label = if slot.id.is_empty() { format!("{:02}  /  {} · unnamed slot", index + 1, kind_title(slot.kind)) } else { format!("{:02}  /  {} · {}", index + 1, slot.id, kind_title(slot.kind)) };
                    egui::CollapsingHeader::new(label).id_salt("fields").default_open(true).show(ui, |ui| {
                        let (want_remove, issue) = slot_fields(ui, slot, map_selected, p);
                        if want_remove { remove = Some(index); }
                        if issue.is_some() { error = issue; }
                    });
                });
            }
            if let Some(index) = remove { state.slots.remove(index); }
            if let Some(error) = error { state.notice(Area::Build, error, true); }
            let ready = state.build_ready();
            if let Err(message) = ready { text(ui, message, 12.5, p.muted, false); }
            ui.horizontal_wrapped(|ui| {
                let button = egui::Button::new(RichText::new("Build evidence bundle").strong().color(p.on_accent)).fill(p.accent);
                if ui.add_enabled(ready.is_ok() && !state.busy(), button).clicked() { state.build(ui.ctx()); }
                if ui.button("Clear bundle workspace").clicked() { state.clear_build(); }
            });
        });
        status(ui, state, Area::Build, p);
    });
}

fn digest(ui: &mut Ui, value: &str, p: Palette) {
    ui.collapsing("Normalized result SHA-256", |ui| code(ui, value, p.text));
}

fn map_summary(ui: &mut Ui, map: &MapSnapshot, p: Palette) {
    let summary = &map.summary;
    text(ui, "Offline map", 14.0, p.accent2, true);
    text(ui, "Entry route", 12.0, p.muted, true);
    code(ui, &summary.entry, p.text);
    text(
        ui,
        format!(
            "{} / {} supplied pages parsed · {} supplied pages reached in graph · {} observed edges",
            summary.parsed,
            summary.routes.len(),
            summary.reachable_exports,
            summary.edges
        ),
        13.0,
        p.text,
        true,
    );
    text(
        ui,
        format!(
            "{} linked routes without supplied exports",
            summary.missing_exports
        ),
        13.0,
        if summary.missing_exports == 0 {
            p.muted
        } else {
            AMBER
        },
        false,
    );
    if summary.cancelled {
        text(
            ui,
            "Map collection cancelled; unprocessed exports are not observed.",
            13.0,
            AMBER,
            true,
        );
    }
    text(
        ui,
        if summary.all_observed_routes_supplied {
            "All admitted observed routes supplied. Runtime coverage is not established."
        } else {
            "Partial offline export coverage. Missing exports are not broken live links."
        },
        13.0,
        if summary.all_observed_routes_supplied {
            p.muted
        } else {
            AMBER
        },
        true,
    );
    ui.collapsing("Supplied route states", |ui| {
        for route in &summary.routes {
            ui.separator();
            code(ui, &route.route, p.text);
            text(
                ui,
                format!(
                    "{} · {} incoming · {} in supplied graph",
                    route.state,
                    route.incoming,
                    if route.reachable {
                        "reached"
                    } else {
                        "not reached"
                    }
                ),
                12.5,
                p.muted,
                false,
            );
            if route.links_truncated || route.base_unsupported {
                text(
                    ui,
                    "Link extraction partial or base unsupported.",
                    12.5,
                    AMBER,
                    true,
                );
            }
        }
    });
    digest(ui, &map.result_sha256, p);
}

fn slot_summary(ui: &mut Ui, slot: &Slot, p: Palette) {
    let summary = &slot.summary;
    text(
        ui,
        format!("{} · {}", kind_title(slot.kind), summary.format),
        14.0,
        p.accent2,
        true,
    );
    match &slot.route {
        Some(route) => {
            text(
                ui,
                "Operator-associated supplied map route — not a verified runtime relationship",
                12.5,
                p.muted,
                false,
            );
            code(ui, route, p.text);
        }
        None => text(ui, "No route association supplied", 12.5, p.muted, false),
    }
    let observations = summary
        .counts
        .iter()
        .fold(0usize, |total, row| total.saturating_add(row.count));
    ui.horizontal_wrapped(|ui| {
        text(
            ui,
            format!("{} inspected", summary.inspected),
            15.0,
            p.text,
            true,
        );
        text(
            ui,
            format!("{} unknown", summary.unknown),
            15.0,
            if summary.unknown > 0 { AMBER } else { p.muted },
            true,
        );
        text(
            ui,
            format!("{observations} observations"),
            15.0,
            p.accent2,
            true,
        );
    });
    if !summary.parse_complete {
        text(
            ui,
            "Declared review coverage is incomplete.",
            13.0,
            AMBER,
            true,
        );
    } else if slot.kind == Kind::Source {
        text(
            ui,
            "Declared syntax traversal completed; not data-flow or receiver analysis.",
            12.5,
            p.muted,
            false,
        );
    } else {
        text(
            ui,
            "Normalized configuration review supplied; not a runtime assessment.",
            12.5,
            p.muted,
            false,
        );
    }
    if summary.inspected == 0 {
        text(
            ui,
            "No inspected records reported. This is not a clean result.",
            12.5,
            AMBER,
            true,
        );
    }
    text(
        ui,
        if slot.kind == Kind::Source {
            "Unknown is an unresolved syntax candidate count. Candidate observations are not confirmed vulnerabilities."
        } else {
            "Unknown is format-specific unresolved or unsupported control evidence, not a vulnerability or remediation count."
        },
        12.5,
        p.muted,
        false,
    );
    if summary.counts.is_empty() {
        text(
            ui,
            "No rule observations supplied; absence does not establish safety.",
            12.5,
            p.muted,
            false,
        );
    } else {
        ui.collapsing("Rule / hint observation counts", |ui| {
            for count in &summary.counts {
                ui.horizontal_wrapped(|ui| {
                    code(ui, &count.id, p.text);
                    text(
                        ui,
                        format!("{} · {} observed", count.severity, count.count),
                        12.5,
                        p.muted,
                        false,
                    );
                });
            }
        });
    }
    digest(ui, &slot.result_sha256, p);
}

fn bundle_summary(ui: &mut Ui, snapshot: &Bundle, p: Palette) {
    text(ui, format!("Case {}", snapshot.case_id), 20.0, p.text, true);
    text(
        ui,
        format!(
            "Schema {} · {} normalized report slot(s)",
            snapshot.schema,
            snapshot.slots.len()
        ),
        13.0,
        p.muted,
        false,
    );
    if let Some(map) = &snapshot.map {
        map_summary(ui, map, p);
    } else {
        text(
            ui,
            "Offline map: absent (no map coverage)",
            13.0,
            p.muted,
            true,
        );
    }
    if snapshot.slots.is_empty() {
        text(
            ui,
            "No source or configuration review slots supplied.",
            13.0,
            p.muted,
            false,
        );
    }
    for slot in &snapshot.slots {
        ui.separator();
        ui.push_id(("bundle-result-slot", &slot.id), |ui| {
            text(ui, &slot.id, 16.0, p.text, true);
            slot_summary(ui, slot, p);
        });
    }
    text(
        ui,
        "Evidence counts remain per slot; they are not deduplicated vulnerabilities. Digests bind canonical report content but are not signatures or authenticity proof.",
        12.5,
        p.muted,
        false,
    );
}

fn build_result(ui: &mut Ui, state: &mut BundleState, p: Palette) {
    let Some(snapshot) = state.bundle.clone() else {
        return;
    };
    card(ui, p, |ui| {
        text(ui, "Normalized application bundle", 18.0, p.text, true);
        text(
            ui,
            "Last successful assembly, not the current editable selections. It contains normalized evidence summaries and operator labels, not raw reports or local file paths.",
            12.5,
            p.muted,
            false,
        );
        bundle_summary(ui, &snapshot, p);
        if ui
            .add_enabled(!state.busy(), egui::Button::new("Save new bundle JSON…"))
            .clicked()
            && let Some(path) = save_json(
                "Create normalized application bundle",
                "auditglass-bundle.json",
            )
        {
            state.save_bundle(ui.ctx(), path);
        }
        text(
            ui,
            "Review the chosen case, slot and route labels before sharing the saved file.",
            12.5,
            p.muted,
            false,
        );
    });
}

fn compare_controls(ui: &mut Ui, state: &mut BundleState, p: Palette) {
    card(ui, p, |ui| {
        text(
            ui,
            "02  /  Compare saved evidence bundles",
            19.0,
            p.text,
            true,
        );
        text(
            ui,
            "Select the earlier and later normalized bundle JSON files with the same case ID. No original source, configuration or HTML export is reopened.",
            13.0,
            p.muted,
            false,
        );
        ui.add_enabled_ui(!state.busy(), |ui| {
            if let Some(error) =
                optional_picker(ui, "Before — earlier bundle JSON", &mut state.before, p)
            {
                state.notice(Area::Compare, error, true);
            }
            if let Some(error) =
                optional_picker(ui, "After — later bundle JSON", &mut state.after, p)
            {
                state.notice(Area::Compare, error, true);
            }
            ui.horizontal_wrapped(|ui| {
                let ready = state.before.is_some() && state.after.is_some() && !state.busy();
                if ui
                    .add_enabled(ready, egui::Button::new("Compare evidence bundles"))
                    .clicked()
                {
                    state.compare_selected(ui.ctx());
                }
                if ui.button("Clear comparison workspace").clicked() {
                    state.clear_compare();
                }
            });
        });
        status(ui, state, Area::Compare, p);
    });
}

fn change_label(change: Change) -> &'static str {
    match change {
        Change::Unchanged => "Unchanged normalized evidence",
        Change::Changed => "Normalized evidence changed",
        Change::Added => "Newly supplied",
        Change::Removed => "Not supplied later",
        Change::NotComparable => "Not comparable",
    }
}

fn change_color(change: Change, p: Palette) -> Color32 {
    match change {
        Change::Unchanged => p.muted,
        Change::Added => p.accent2,
        Change::Changed | Change::Removed | Change::NotComparable => AMBER,
    }
}

fn diff_counts(ui: &mut Ui, diff: &BundleDiff, p: Palette) {
    let values = [
        ("Unchanged", diff.unchanged, p.muted),
        ("Changed", diff.changed, AMBER),
        ("Newly supplied", diff.added, p.accent2),
        ("Not supplied later", diff.removed, AMBER),
        ("Not comparable", diff.not_comparable, AMBER),
    ];
    let columns = if ui.available_width() >= 700.0 { 5 } else { 2 };
    for row in values.chunks(columns) {
        ui.columns(row.len(), |cols| {
            for (ui, (name, value, color)) in cols.iter_mut().zip(row) {
                text(ui, *name, 12.5, *color, true);
                text(ui, value.to_string(), 24.0, p.text, true);
            }
        });
    }
    text(
        ui,
        "These counts are slot outcomes only; map state is separate.",
        12.5,
        p.muted,
        false,
    );
}

fn map_side(ui: &mut Ui, name: &str, map: Option<&MapSnapshot>, p: Palette) {
    ui.push_id(name, |ui| {
        text(ui, name, 14.0, p.text, true);
        match map {
            Some(map) => map_summary(ui, map, p),
            None => text(
                ui,
                "No map supplied · coverage unavailable",
                13.0,
                p.muted,
                false,
            ),
        }
    });
}

fn slot_side(ui: &mut Ui, name: &str, slot: Option<&Slot>, p: Palette) {
    ui.push_id(name, |ui| {
        text(ui, name, 14.0, p.text, true);
        match slot {
            Some(slot) => slot_summary(ui, slot, p),
            None => text(
                ui,
                "No slot supplied · coverage unavailable",
                13.0,
                p.muted,
                false,
            ),
        }
    });
}

fn comparison_summary(ui: &mut Ui, diff: &BundleDiff, p: Palette) {
    text(ui, format!("Case {}", diff.case_id), 20.0, p.text, true);
    diff_counts(ui, diff, p);
    text(
        ui,
        "Added or removed means supplied evidence differs, not a new or remediated vulnerability. Changed counts may reflect changed coverage; equal data does not establish safety.",
        13.0,
        p.muted,
        false,
    );
    text(ui, diff.limitation, 12.5, p.muted, false);
    ui.separator();
    text(ui, "Map comparison", 17.0, p.text, true);
    if diff.map.before.is_none() && diff.map.after.is_none() {
        text(ui, "No map supplied on either side", 13.0, p.muted, true);
    } else {
        text(
            ui,
            change_label(diff.map.change),
            13.5,
            change_color(diff.map.change, p),
            true,
        );
        if diff.map.change == Change::NotComparable {
            text(
                ui,
                "Entry route differs; map coverage has no identical comparison basis.",
                12.5,
                AMBER,
                true,
            );
        }
        if ui.available_width() >= 700.0 {
            ui.columns(2, |cols| {
                map_side(&mut cols[0], "Before", diff.map.before.as_ref(), p);
                map_side(&mut cols[1], "After", diff.map.after.as_ref(), p);
            });
        } else {
            map_side(ui, "Before", diff.map.before.as_ref(), p);
            map_side(ui, "After", diff.map.after.as_ref(), p);
        }
    }
    ui.separator();
    text(ui, "Slot comparison", 17.0, p.text, true);
    if diff.slots.is_empty() {
        text(
            ui,
            "No normalized review slots supplied on either side.",
            13.0,
            p.muted,
            false,
        );
    }
    for row in &diff.slots {
        ui.separator();
        ui.push_id(("diff-slot", &row.id), |ui| {
            text(ui, &row.id, 15.0, p.text, true);
            text(ui, change_label(row.change), 13.5, change_color(row.change, p), true);
            if row.change == Change::NotComparable { text(ui, "Slot kind, report format or operator route association differs; comparison basis is not the same.", 12.5, AMBER, true); }
            if ui.available_width() >= 700.0 {
                ui.columns(2, |cols| { slot_side(&mut cols[0], "Before", row.before.as_ref(), p); slot_side(&mut cols[1], "After", row.after.as_ref(), p); });
            } else {
                slot_side(ui, "Before", row.before.as_ref(), p);
                slot_side(ui, "After", row.after.as_ref(), p);
            }
        });
    }
}

fn compare_result(ui: &mut Ui, state: &mut BundleState, p: Palette) {
    let Some(diff) = state.comparison.clone() else {
        return;
    };
    card(ui, p, |ui| {
        text(ui, "Normalized evidence comparison", 18.0, p.text, true);
        text(
            ui,
            "Last successful comparison, not the current editable selections.",
            12.5,
            p.muted,
            false,
        );
        comparison_summary(ui, &diff, p);
        if ui
            .add_enabled(
                !state.busy(),
                egui::Button::new("Save new comparison JSON…"),
            )
            .clicked()
            && let Some(path) = save_json(
                "Create normalized bundle comparison",
                "auditglass-bundle-diff.json",
            )
        {
            state.save_comparison(ui.ctx(), path);
        }
    });
}

pub fn show(ui: &mut Ui, state: &mut BundleState, p: Palette) {
    state.poll();
    text(
        ui,
        "APPLICATION EVIDENCE  /  OFFLINE BUNDLES",
        12.0,
        p.accent2,
        true,
    );
    text(ui, "Evidence Bundle", 26.0, p.text, true);
    text(
        ui,
        "Correlate explicitly selected offline map and review summaries by stable operator-assigned slots, then compare normalized evidence over time.",
        14.0,
        p.muted,
        false,
    );
    text(
        ui,
        "No network calls, source execution, inferred runtime relationship or vulnerability validation.",
        13.0,
        p.muted,
        false,
    );
    ui.add_space(8.0);
    build_controls(ui, state, p);
    if state.bundle.is_some() {
        ui.add_space(10.0);
        build_result(ui, state, p);
    }
    ui.add_space(10.0);
    compare_controls(ui, state, p);
    if state.comparison.is_some() {
        ui.add_space(10.0);
        compare_result(ui, state, p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditglass::bundle::{Count, MapSummary, RouteSummary, Summary};

    fn map(entry: &str) -> MapSnapshot {
        MapSnapshot {
            result_sha256: "a".repeat(64),
            summary: MapSummary {
                entry: entry.into(),
                routes: vec![RouteSummary {
                    route: entry.into(),
                    state: "parsed".into(),
                    incoming: 0,
                    reachable: true,
                    links_truncated: false,
                    base_unsupported: false,
                }],
                missing_exports: 1,
                edges: 1,
                parsed: 1,
                reachable_exports: 1,
                cancelled: false,
                all_observed_routes_supplied: false,
            },
        }
    }

    fn slot(id: &str, route: Option<&str>) -> Slot {
        Slot {
            id: id.into(),
            kind: Kind::Source,
            route: route.map(str::to_owned),
            result_sha256: "b".repeat(64),
            summary: Summary {
                format: "python".into(),
                inspected: 1,
                unknown: 1,
                parse_complete: false,
                counts: vec![Count {
                    id: "unresolved-query".into(),
                    severity: "info".into(),
                    count: 1,
                }],
            },
        }
    }

    fn fixture() -> (Bundle, Bundle) {
        let before = Bundle {
            schema: 1,
            case_id: "case-lab".into(),
            map: Some(map("/entry")),
            slots: vec![slot("removed", None), slot("shared", Some("/entry"))],
        };
        let after = Bundle {
            schema: 1,
            case_id: "case-lab".into(),
            map: Some(map("/other")),
            slots: vec![slot("added", None), slot("shared", Some("/other"))],
        };
        (before, after)
    }

    fn labels(output: &egui::FullOutput) -> String {
        use egui::epaint::Shape;
        fn visit(shape: &Shape, out: &mut Vec<String>) {
            match shape {
                Shape::Text(text) => out.push(text.galley.text().to_owned()),
                Shape::Vec(children) => {
                    for child in children {
                        visit(child, out);
                    }
                }
                _ => {}
            }
        }
        let mut out = Vec::new();
        for item in &output.shapes {
            visit(&item.shape, &mut out);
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
    fn draft_limits_and_labels_require_explicit_comparison_identity() {
        let mut state = BundleState {
            case_id: "case-lab".into(),
            ..BundleState::default()
        };
        assert!(state.build_ready().is_err());
        state.map = Some(PathBuf::from("map.json"));
        assert!(state.build_ready().is_ok()); // map-only evidence is valid
        state
            .add_slot(Kind::Source, PathBuf::from("source.json"))
            .unwrap();
        assert!(state.build_ready().is_err()); // no fabricated ID
        state.slots[0].id = "server-source".into();
        state.slots[0].route = "/entry".into();
        assert!(state.build_ready().is_ok());
        state.map = None;
        assert!(state.build_ready().is_err());
        state.slots[0].route.clear();
        assert!(state.build_ready().is_ok());
        state
            .add_slot(Kind::Config, PathBuf::from("config.json"))
            .unwrap();
        state.slots[1].id = "server-source".into();
        assert!(state.build_ready().is_err());
        state.slots[1].id = "server-config".into();
        assert!(state.build_ready().is_ok());
        state.map = Some(PathBuf::from("map.json"));
        state.slots[1].route = "/entry?invalid".into();
        assert!(state.build_ready().is_err());
        state.slots[1].route.clear();
        let paths = state.paths();
        assert_eq!(paths.slots[1].route, None);
        assert_eq!(paths.slots[0].id, "server-source");
        let old_uid = state.slots[1].uid;
        state.slots.remove(0);
        assert_eq!(state.slots[0].uid, old_uid);
        for n in 1..MAX_SLOTS {
            state
                .add_slot(Kind::Source, PathBuf::from(format!("slot-{n}.json")))
                .unwrap();
            state.slots[n].id = format!("slot-{n}");
        }
        assert_eq!(state.slots.len(), MAX_SLOTS);
        assert!(state.build_ready().is_ok());
        assert!(
            state
                .add_slot(Kind::Config, PathBuf::from("excess.json"))
                .is_err()
        );
    }

    #[test]
    fn worker_result_and_failure_separate_build_and_compare() {
        let (before, after) = fixture();
        let mut state = BundleState::default();
        let (send, receive) = mpsc::channel();
        state.pending = Some(Pending {
            receive,
            kind: WorkKind::Build,
        });
        state.poll();
        assert!(state.busy() && state.bundle.is_none());
        send.send(Ok(WorkResult::Built(before.clone()))).unwrap();
        state.poll();
        assert!(!state.busy() && state.bundle.is_some());
        let (send, receive) = mpsc::channel();
        state.pending = Some(Pending {
            receive,
            kind: WorkKind::Compare,
        });
        send.send(Ok(WorkResult::Compared(
            bundle::compare(&before, &after).unwrap(),
        )))
        .unwrap();
        state.poll();
        let diff = state.comparison.as_ref().unwrap();
        assert_eq!((diff.added, diff.removed, diff.not_comparable), (1, 1, 1));
        state.clear_compare();
        assert!(state.comparison.is_none() && state.bundle.is_some());
        let (send, receive) = mpsc::channel();
        state.pending = Some(Pending {
            receive,
            kind: WorkKind::Compare,
        });
        send.send(Err("Synthetic refusal.")).unwrap();
        state.poll();
        assert!(!state.busy() && state.comparison.is_none() && state.bundle.is_some());
        assert!(state.compare_notice.as_ref().unwrap().attention);
    }

    #[test]
    fn normalized_export_roundtrips_with_no_raw_paths_and_preserves_coverage() {
        let (before, after) = fixture();
        let bytes = normalized_json(&before, MAX_BUNDLE_BYTES).unwrap();
        assert_eq!(bytes.last(), Some(&b'\n'));
        let text = std::str::from_utf8(&bytes).unwrap();
        assert_eq!(bundle::parse(text).unwrap(), before);
        for forbidden in [
            "\"file\"",
            "\"path\"",
            "\"source\" :",
            "source.json",
            "map.json",
        ] {
            assert!(!text.contains(forbidden));
        }
        assert!(normalized_json(&before, bytes.len() - 1).is_err());
        assert_eq!(normalized_json(&before, bytes.len()).unwrap(), bytes);
        let diff = bundle::compare(&before, &after).unwrap();
        let output = normalized_json(&diff, MAX_BUNDLE_BYTES).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(value["not_comparable"], 1);
        assert_eq!(value["map"]["change"], "not_comparable");
        assert_eq!(
            value["map"]["before"]["summary"]["all_observed_routes_supplied"],
            false
        );
    }

    #[test]
    fn headless_render_is_idle_and_keeps_absence_and_association_visible() {
        let p = crate::theme::Theme::NetworkStudio.palette();
        for width in [340.0, 960.0] {
            let ctx = egui::Context::default();
            crate::theme::Theme::NetworkStudio.apply(&ctx);
            let mut state = BundleState::default();
            let output = ctx.run_ui(input(width, 1200.0), |ui| show(ui, &mut state, p));
            let painted = labels(&output);
            for required in [
                "Evidence Bundle",
                "Optional offline site-map JSON",
                "Compare saved evidence bundles",
                "not verified runtime usage",
            ] {
                assert!(painted.contains(required), "missing label: {required}");
            }
            output.drop_without_applying_deltas();
            assert!(!state.busy() && state.bundle.is_none() && state.comparison.is_none());
            let (before, after) = fixture();
            let diff = bundle::compare(&before, &after).unwrap();
            let output = ctx.run_ui(input(width, 6000.0), |ui| comparison_summary(ui, &diff, p));
            let painted = labels(&output);
            for required in [
                "Not comparable",
                "Entry route differs",
                "Not supplied later",
                "Newly supplied",
                "No slot supplied · coverage unavailable",
                "Partial offline export coverage",
                "1 unknown",
                "Declared review coverage is incomplete",
                "Operator-associated supplied map route",
                "not a new or remediated vulnerability",
            ] {
                assert!(painted.contains(required), "missing label: {required}");
            }
            output.drop_without_applying_deltas();
            assert!(!state.busy());
        }
    }

    #[test]
    fn local_file_caption_omits_parent_and_neutralizes_control_characters() {
        let path = PathBuf::from("private-folder").join("safe\u{202e}name.json");
        assert_eq!(file_caption(&path), "safe�name.json");
        let long = PathBuf::from(format!("{}.json", "x".repeat(140)));
        assert_eq!(file_caption(&long).chars().count(), 97);
    }
}
