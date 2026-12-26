//! Session-only Asset Intelligence workspace. It reviews an explicitly
//! selected local inventory; it never discovers, queries, or contacts assets.

use crate::theme::{self, Palette};
use auditglass::{
    artifact,
    assets::{self, AssetInventory, AssetRecord, AssetSummary, Filter},
};
use eframe::egui::{self, Align, Label, Layout, RichText, ScrollArea, TextEdit, Ui, vec2};
use std::{
    path::PathBuf,
    sync::{Arc, mpsc},
};

const DEMO: &str = r#"{
  "schema": 1,
  "case_id": "DEMO",
  "observations": [
    {"asset":"lab-web","port":443,"transport":"tcp","product":"ExampleWeb","version":"1.0","observed_at":1760000000},
    {"asset":"lab-web","port":443,"transport":"tcp","product":"ExampleWeb","version":"1.1","observed_at":1760000120},
    {"asset":"lab-dns","port":53,"transport":"udp","product":"ExampleDNS","version":"2.0","observed_at":1760000000},
    {"asset":"lab-console","port":8080,"transport":"tcp","product":"ExampleConsole","version":"3.0","observed_at":1760000060}
  ]
}"#;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Transport {
    #[default]
    Any,
    Tcp,
    Udp,
}

impl Transport {
    fn label(self) -> &'static str {
        match self {
            Self::Any => "All",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    fn filter(self) -> Option<String> {
        match self {
            Self::Any => None,
            Self::Tcp | Self::Udp => Some(self.label().to_owned()),
        }
    }
}

#[derive(Default, Clone, PartialEq, Eq)]
struct FilterDraft {
    asset: String,
    port: String,
    transport: Transport,
    product: String,
    after: String,
}

impl FilterDraft {
    fn build(&self) -> Result<Filter, &'static str> {
        fn optional(value: &str) -> Option<String> {
            let value = value.trim();
            (!value.is_empty()).then(|| value.to_owned())
        }
        fn number<T: std::str::FromStr>(value: &str) -> Result<Option<T>, &'static str> {
            let value = value.trim();
            if value.is_empty() {
                return Ok(None);
            }
            if !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err("Numerical filters require decimal digits.");
            }
            value
                .parse()
                .map(Some)
                .map_err(|_| "Numerical filter is outside its supported range.")
        }
        let port = number::<u16>(&self.port)?;
        if port == Some(0) {
            return Err("Port must be from 1 through 65535.");
        }
        Ok(Filter {
            port,
            transport: self.transport.filter(),
            product: optional(&self.product),
            asset: optional(&self.asset),
            observed_after: number::<u64>(&self.after)?,
        })
    }
}

/// Store row ordinals rather than cloning potentially 20,000 records. The
/// core search contract returns borrowed records in inventory order.
fn filtered_rows(inventory: &AssetInventory, filter: &Filter) -> Result<Vec<usize>, &'static str> {
    let found = assets::search(inventory, filter)?;
    let mut ordinals = Vec::with_capacity(found.len());
    let mut found = found.into_iter().peekable();
    for (index, record) in inventory.records.iter().enumerate() {
        if found
            .peek()
            .is_some_and(|&candidate| std::ptr::eq(candidate, record))
        {
            ordinals.push(index);
            found.next();
        }
    }
    if found.next().is_some() {
        return Err("Inventory search returned an unsupported record order.");
    }
    Ok(ordinals)
}

struct Loaded {
    inventory: Arc<AssetInventory>,
    summary: AssetSummary,
    visible: Vec<usize>,
}

impl Loaded {
    fn parse(text: &str) -> Result<Self, &'static str> {
        let inventory = assets::parse(text)?;
        let summary = assets::summarize(&inventory);
        let visible = filtered_rows(&inventory, &Filter::default())?;
        Ok(Self {
            inventory: Arc::new(inventory),
            summary,
            visible,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChangeCounts {
    added: usize,
    not_observed: usize,
    changed: usize,
    unchanged: usize,
}

impl ChangeCounts {
    fn compare(before: &AssetInventory, after: &AssetInventory) -> Result<Self, &'static str> {
        let result = assets::compare(before, after)?;
        Ok(Self {
            added: result.added.len(),
            not_observed: result.not_observed.len(),
            changed: result.changed.len(),
            unchanged: result.unchanged,
        })
    }
}

enum Job {
    Load(PathBuf),
    Demo,
    Compare(Arc<AssetInventory>, Arc<AssetInventory>),
}

enum WorkResult {
    Loaded(Loaded, bool),
    Compared(ChangeCounts),
}

fn run(job: Job) -> Result<WorkResult, &'static str> {
    match job {
        Job::Load(path) => {
            let text = artifact::read_text(&path, assets::MAX_INVENTORY_BYTES)?;
            Ok(WorkResult::Loaded(Loaded::parse(&text)?, false))
        }
        Job::Demo => Ok(WorkResult::Loaded(Loaded::parse(DEMO)?, true)),
        Job::Compare(before, after) => Ok(WorkResult::Compared(ChangeCounts::compare(
            &before, &after,
        )?)),
    }
}

#[derive(Default)]
pub struct AssetsState {
    chosen: Option<PathBuf>,
    loaded: Option<Loaded>,
    draft: FilterDraft,
    applied: FilterDraft,
    baseline: Option<Arc<AssetInventory>>,
    comparison: Option<ChangeCounts>,
    pending: Option<mpsc::Receiver<Result<WorkResult, &'static str>>>,
    notice: Option<(&'static str, bool)>,
    reset_scroll: bool,
}

impl AssetsState {
    fn notice(&mut self, message: &'static str, error: bool) {
        self.notice = Some((message, error));
    }

    fn clear(&mut self) {
        if self.pending.is_some() {
            return;
        }
        *self = Self::default();
        self.notice("Asset inventory, filters and baseline cleared.", false);
    }

    fn start(&mut self, job: Job, ctx: &egui::Context) {
        if self.pending.is_some() {
            return;
        }
        let message = if matches!(job, Job::Compare(..)) {
            "Comparing the two local snapshots…"
        } else {
            "Reading a bounded local inventory; any previous result stays visible until replaced…"
        };
        let (send, receive) = mpsc::channel();
        let wake = ctx.clone();
        let worker = std::thread::Builder::new()
            .name("auditglass-assets".into())
            .spawn(move || {
                let result = run(job);
                let _ = send.send(result);
                wake.request_repaint();
            });
        if worker.is_err() {
            self.notice("Could not start the local asset worker.", true);
            return;
        }
        self.pending = Some(receive);
        self.notice(message, false);
    }

    fn install(&mut self, loaded: Loaded, demo: bool) {
        self.loaded = Some(loaded);
        self.draft = FilterDraft::default();
        self.applied = FilterDraft::default();
        self.comparison = None;
        self.reset_scroll = true;
        self.notice(
            if demo {
                "Synthetic local inventory loaded; no asset was contacted."
            } else {
                "Local inventory loaded. These records are supplied observations, not live results."
            },
            false,
        );
    }

    fn poll(&mut self) {
        let Some(pending) = &self.pending else {
            return;
        };
        match pending.try_recv() {
            Ok(Ok(WorkResult::Loaded(loaded, demo))) => {
                self.pending = None;
                self.install(loaded, demo);
            }
            Ok(Ok(WorkResult::Compared(counts))) => {
                self.pending = None;
                self.comparison = Some(counts);
                self.notice("Local snapshot comparison completed.", false);
            }
            Ok(Err(message)) => {
                self.pending = None;
                self.notice(message, true);
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.pending = None;
                self.notice("Local asset worker ended unexpectedly.", true);
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }

    fn apply(&mut self) {
        let Some(loaded) = &mut self.loaded else {
            return;
        };
        match self
            .draft
            .build()
            .and_then(|filter| filtered_rows(&loaded.inventory, &filter))
        {
            Ok(indices) => {
                loaded.visible = indices;
                self.applied = self.draft.clone();
                self.reset_scroll = true;
                self.notice("Local filters applied.", false);
            }
            Err(message) => self.notice(message, true),
        }
    }
}

fn filter_text(ui: &mut Ui, label: &str, value: &mut String, hint: &str, limit: usize, width: f32) {
    let id = ui.label(label).id;
    ui.add(
        TextEdit::singleline(value)
            .hint_text(hint)
            .char_limit(limit)
            .desired_width(width),
    )
    .labelled_by(id);
}

fn metric(ui: &mut Ui, label: &str, n: usize, p: Palette) {
    ui.vertical(|ui| {
        ui.label(
            RichText::new(n.to_string())
                .size(22.0)
                .strong()
                .color(p.accent2),
        );
        ui.label(RichText::new(label).small().color(p.muted));
    });
}

fn table_row(ui: &mut Ui, cells: [&str; 6], p: Palette, title: bool) {
    const ROW_HEIGHT: f32 = 26.0;
    const WEIGHTS: [f32; 6] = [0.23, 0.10, 0.12, 0.21, 0.13, 0.21];
    let space = ui.spacing().item_spacing.x;
    let width = (ui.available_width() - 5.0 * space).max(0.0);
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), ROW_HEIGHT),
        Layout::left_to_right(Align::Center),
        |ui| {
            for (cell, weight) in cells.into_iter().zip(WEIGHTS) {
                let text = RichText::new(cell)
                    .monospace()
                    .size(if title { 12.0 } else { 13.0 })
                    .color(if title { p.muted } else { p.text });
                ui.add_sized(
                    [width * weight, ROW_HEIGHT],
                    Label::new(text).truncate().selectable(false),
                );
            }
        },
    );
}

fn record_row(ui: &mut Ui, record: &AssetRecord, p: Palette) {
    let port = record.port.to_string();
    let timestamp = record.observed_at.to_string();
    table_row(
        ui,
        [
            &record.asset,
            &port,
            &record.transport,
            &record.product,
            &record.version,
            &timestamp,
        ],
        p,
        false,
    );
}

// Only visible record rows are laid out, irrespective of total inventory
// size. The returned count also makes this performance property testable.
fn viewport(ui: &mut Ui, loaded: &Loaded, p: Palette, reset: bool) -> usize {
    let height = ui.available_height().clamp(120.0, 480.0);
    let mut scroll = ScrollArea::vertical()
        .id_salt("asset-intelligence-rows")
        .auto_shrink([false, true])
        .max_height(height);
    if reset {
        scroll = scroll.vertical_scroll_offset(0.0);
    }
    scroll
        .show_rows(ui, 26.0, loaded.visible.len(), |ui, range| {
            let count = range.len();
            for index in range {
                record_row(ui, &loaded.inventory.records[loaded.visible[index]], p);
            }
            count
        })
        .inner
}

/// Asset Intelligence page. All state, including the optional baseline and
/// filter cache, is private to the current desktop session.
pub fn show(ui: &mut Ui, state: &mut AssetsState, p: Palette) {
    state.poll();
    ui.label(
        RichText::new("LOCAL ASSET INTELLIGENCE  /  OBSERVATIONS")
            .small()
            .strong()
            .color(p.accent2),
    );
    ui.heading("Inventory explorer");
    ui.label(
        RichText::new("Review supplied service observations. No scanning, Internet search or live connection checks.")
            .color(p.muted),
    );
    ui.add_space(6.0);

    theme::card(p).show(ui, |ui| {
        ui.label(
            RichText::new("LOCAL INVENTORY  /  JSON v1")
                .strong()
                .color(p.accent),
        );
        ui.horizontal_wrapped(|ui| {
            let ready = state.pending.is_none();
            if ui
                .add_enabled(ready, egui::Button::new("Choose JSON…"))
                .clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .add_filter("Asset inventory JSON", &["json"])
                    .pick_file()
            {
                state.chosen = Some(path);
                state.notice("Local file selected. Press Load to read it.", false);
            }
            if ui
                .add_enabled(
                    ready && state.chosen.is_some(),
                    egui::Button::new("Load selected file"),
                )
                .clicked()
                && let Some(path) = state.chosen.clone()
            {
                state.start(Job::Load(path), ui.ctx());
            }
            if ui
                .add_enabled(ready, egui::Button::new("Synthetic demo"))
                .clicked()
            {
                state.start(Job::Demo, ui.ctx());
            }
            if ui
                .add_enabled(
                    ready
                        && (state.loaded.is_some()
                            || state.baseline.is_some()
                            || state.chosen.is_some()),
                    egui::Button::new("Clear session"),
                )
                .clicked()
            {
                state.clear();
            }
            if !ready {
                ui.spinner();
            }
        });
        ui.label(
            RichText::new(if state.chosen.is_some() {
                "A local file is selected. UTF-8 JSON, maximum 2 MiB."
            } else {
                "Choose a trusted local file or try the synthetic demo. UTF-8 JSON, maximum 2 MiB."
            })
            .small()
            .color(p.muted),
        );
    });

    if let Some(loaded) = &state.loaded {
        ui.add_space(6.0);
        theme::card(p).show(ui, |ui| {
            ui.label(
                RichText::new(format!("CASE  {}", loaded.summary.case_id))
                    .monospace()
                    .color(p.accent),
            );
            ui.horizontal_wrapped(|ui| {
                metric(ui, "Assets", loaded.summary.assets, p);
                metric(ui, "Service keys", loaded.summary.services, p);
                metric(ui, "Distinct ports", loaded.summary.ports, p);
                metric(ui, "Transports", loaded.summary.transports, p);
                metric(ui, "Observation rows", loaded.inventory.records.len(), p);
            });
        });
        ui.add_space(6.0);

        theme::card(p).show(ui, |ui| {
            ui.label(
                RichText::new("REFINE OBSERVATIONS")
                    .strong()
                    .color(p.accent),
            );
            ui.add_enabled_ui(state.pending.is_none(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    filter_text(
                        ui,
                        "Asset",
                        &mut state.draft.asset,
                        "Exact label",
                        64,
                        124.0,
                    );
                    filter_text(ui, "Port", &mut state.draft.port, "443", 5, 58.0);
                    ui.label("Transport");
                    egui::ComboBox::from_id_salt("asset-transport-filter")
                        .selected_text(state.draft.transport.label())
                        .show_ui(ui, |ui| {
                            for choice in [Transport::Any, Transport::Tcp, Transport::Udp] {
                                ui.selectable_value(
                                    &mut state.draft.transport,
                                    choice,
                                    choice.label(),
                                );
                            }
                        });
                });
                ui.horizontal_wrapped(|ui| {
                    filter_text(
                        ui,
                        "Product",
                        &mut state.draft.product,
                        "Contains",
                        96,
                        124.0,
                    );
                    filter_text(
                        ui,
                        "Observed after",
                        &mut state.draft.after,
                        "Unix seconds",
                        12,
                        105.0,
                    );
                    if ui.button("Apply filters").clicked() {
                        state.apply();
                    }
                    if ui.button("Reset").clicked() {
                        state.draft = FilterDraft::default();
                        state.apply();
                    }
                });
            });
            if state.draft != state.applied {
                ui.label(
                    RichText::new("Filter edits are not yet applied.")
                        .small()
                        .color(p.accent2),
                );
            }
        });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    state.pending.is_none(),
                    egui::Button::new("Use current as baseline"),
                )
                .clicked()
            {
                state.baseline = state
                    .loaded
                    .as_ref()
                    .map(|loaded| Arc::clone(&loaded.inventory));
                state.comparison = None;
                state.notice(
                    "Baseline retained in this session. Load another inventory to compare.",
                    false,
                );
            }
            if ui
                .add_enabled(
                    state.pending.is_none() && state.baseline.is_some(),
                    egui::Button::new("Compare with baseline"),
                )
                .clicked()
                && let (Some(before), Some(after)) = (&state.baseline, &state.loaded)
            {
                let job = Job::Compare(Arc::clone(before), Arc::clone(&after.inventory));
                state.comparison = None;
                state.start(job, ui.ctx());
            }
            if ui
                .add_enabled(
                    state.pending.is_none() && state.baseline.is_some(),
                    egui::Button::new("Clear baseline"),
                )
                .clicked()
            {
                state.baseline = None;
                state.comparison = None;
                state.notice("Baseline cleared.", false);
            }
        });
        if let Some(baseline) = &state.baseline {
            ui.label(
                RichText::new(format!(
                    "Session baseline: {} / {} observation rows",
                    baseline.case_id,
                    baseline.records.len()
                ))
                .small()
                .color(p.muted),
            );
        }
        if let Some(result) = state.comparison {
            ui.horizontal_wrapped(|ui| {
                metric(ui, "Added", result.added, p);
                metric(ui, "Not observed", result.not_observed, p);
                metric(ui, "Metadata changed", result.changed, p);
                metric(ui, "Unchanged", result.unchanged, p);
            });
            ui.label(
                RichText::new("Comparison uses supplied snapshots, not filters. Not observed later does not confirm a service closed.")
                    .small()
                    .color(p.muted),
            );
        }
        ui.add_space(6.0);
    }

    if let Some((notice, error)) = state.notice {
        let color = if error {
            ui.visuals().error_fg_color
        } else {
            p.accent2
        };
        ui.label(RichText::new(notice).small().color(color));
    }

    if let Some(loaded) = &state.loaded {
        ui.add_space(6.0);
        ui.label(
            RichText::new(format!(
                "OBSERVATIONS / {} OF {} ROWS",
                loaded.visible.len(),
                loaded.inventory.records.len()
            ))
            .strong()
            .color(p.accent2),
        );
        if loaded.visible.is_empty() {
            ui.label(RichText::new("No rows match these local filters.").color(p.muted));
        } else {
            table_row(
                ui,
                [
                    "ASSET",
                    "PORT",
                    "PROTO",
                    "PRODUCT",
                    "VERSION",
                    "OBSERVED (s)",
                ],
                p,
                true,
            );
            ui.separator();
            viewport(ui, loaded, p, state.reset_scroll);
            state.reset_scroll = false;
        }
    } else {
        ui.add_space(14.0);
        ui.label(RichText::new("No inventory loaded.").color(p.muted));
        ui.label(
            RichText::new("The demo uses fictional lab labels and products. Real files must contain only the defined local inventory fields.")
                .small()
                .color(p.muted),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Theme;
    use eframe::egui::{Context, Pos2, RawInput, Rect};

    #[test]
    fn local_search_cache_references_core_results_without_copying_records() {
        let loaded = Loaded::parse(DEMO).unwrap();
        let filter = FilterDraft {
            port: "443".into(),
            transport: Transport::Tcp,
            product: "exampleweb".into(),
            asset: "lab-web".into(),
            after: "1760000000".into(),
        }
        .build()
        .unwrap();
        let indices = filtered_rows(&loaded.inventory, &filter).unwrap();
        let expected = assets::search(&loaded.inventory, &filter).unwrap();
        assert_eq!(indices.len(), expected.len());
        assert!(!indices.is_empty());
        for (&i, record) in indices.iter().zip(expected) {
            assert!(std::ptr::eq(&loaded.inventory.records[i], record));
        }
        for invalid in ["0", "65536", "+443", "bad"] {
            assert!(
                FilterDraft {
                    port: invalid.into(),
                    ..Default::default()
                }
                .build()
                .is_err()
            );
        }
    }

    #[test]
    fn comparison_is_session_only_and_directional() {
        let baseline = assets::parse(DEMO).unwrap();
        let newer = assets::parse(
            r#"{"schema":1,"case_id":"DEMO","observations":[{"asset":"lab-web","port":443,"transport":"tcp","product":"ExampleWeb","version":"1.2","observed_at":1760000240}]}"#,
        )
        .unwrap();
        let forward = ChangeCounts::compare(&baseline, &newer).unwrap();
        let reverse = ChangeCounts::compare(&newer, &baseline).unwrap();
        assert_eq!(forward.added, reverse.not_observed);
        assert_eq!(forward.not_observed, reverse.added);
        assert_eq!(forward.changed, reverse.changed);
        assert_eq!(forward.unchanged, reverse.unchanged);
        let mut state = AssetsState::default();
        state.install(Loaded::parse(DEMO).unwrap(), true);
        state.baseline = Some(Arc::new(baseline));
        state.comparison = Some(forward);
        state.clear();
        assert!(state.loaded.is_none() && state.baseline.is_none() && state.comparison.is_none());
    }

    #[test]
    fn viewport_iterates_only_visible_rows_of_twenty_thousand() {
        let inventory = AssetInventory {
            case_id: "DEMO".into(),
            records: (0..20_000)
                .map(|i| AssetRecord {
                    asset: format!("fixture-{i}"),
                    port: 443,
                    transport: "tcp".into(),
                    product: "Example".into(),
                    version: "1.0".into(),
                    observed_at: 1760000000,
                })
                .collect(),
        };
        let loaded = Loaded {
            summary: assets::summarize(&inventory),
            inventory: Arc::new(inventory),
            visible: (0..20_000).collect(),
        };
        let ctx = Context::default();
        let theme = Theme::NetworkStudio;
        theme.apply(&ctx);
        let mut rendered = 0;
        let output = ctx.run_ui(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(760.0, 360.0))),
                ..Default::default()
            },
            |ui| rendered = rendered.max(viewport(ui, &loaded, theme.palette(), false)),
        );
        output.drop_without_applying_deltas();
        assert!(rendered > 0 && rendered <= 20, "laid out {rendered} rows");
    }

    #[test]
    fn one_worker_at_a_time_and_loaded_panel_renders_without_external_io() {
        use std::time::{Duration, Instant};
        let ctx = Context::default();
        let theme = Theme::NetworkStudio;
        theme.apply(&ctx);
        let mut state = AssetsState::default();
        state.start(Job::Demo, &ctx);
        assert!(state.pending.is_some());
        // A second job must not replace the first receiver. This is a purely
        // in-memory comparison of a synthetic snapshot, never a file read.
        let fixture = Arc::new(assets::parse(DEMO).unwrap());
        state.start(Job::Compare(Arc::clone(&fixture), fixture), &ctx);
        let deadline = Instant::now() + Duration::from_secs(3);
        while state.pending.is_some() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
            state.poll();
        }
        assert!(state.pending.is_none());
        assert!(state.loaded.is_some());
        assert!(state.comparison.is_none());
        for width in [340.0, 760.0] {
            let output = ctx.run_ui(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(width, 760.0))),
                    ..Default::default()
                },
                |ui| {
                    ScrollArea::vertical().show(ui, |ui| show(ui, &mut state, theme.palette()));
                },
            );
            assert!(!output.shapes.is_empty());
            output.drop_without_applying_deltas();
        }
    }
}
