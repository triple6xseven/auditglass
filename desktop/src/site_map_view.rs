//! Offline graph workspace. Explicit HTML file selections; no browser/session
//! access or network code. The worker only reads the chosen local files.
use crate::{
    site_map::{self, Export, Options, Report},
    theme::Palette,
};
use eframe::egui::{self, RichText, Ui};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};

pub struct MapState {
    options: Options,
    next_route: String,
    pending: Option<mpsc::Receiver<Result<Report, &'static str>>>,
    cancel: Arc<AtomicBool>,
    report: Option<Report>,
    notice: &'static str,
}

impl Default for MapState {
    fn default() -> Self {
        Self {
            options: Options {
                origin: "https://example.invalid".into(),
                entry: "/".into(),
                exports: Vec::new(),
            },
            next_route: "/".into(),
            pending: None,
            cancel: Arc::new(AtomicBool::new(false)),
            report: None,
            notice: "Select HTML files you have exported from the application.",
        }
    }
}

impl MapState {
    fn start(&mut self, ctx: &egui::Context) {
        if self.pending.is_some() {
            return;
        }
        if let Err(e) = self.options.validate() {
            self.notice = e;
            return;
        }
        let options = self.options.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let (send, recv) = mpsc::channel();
        let ctx = ctx.clone();
        if std::thread::Builder::new()
            .name("auditglass-offline-map".into())
            .spawn(move || {
                let _ = send.send(site_map::run(&options, &flag));
                ctx.request_repaint();
            })
            .is_err()
        {
            self.notice = "Could not start worker.";
            return;
        }
        self.cancel = cancel;
        self.pending = Some(recv);
        self.report = None;
        self.notice = "Reading explicitly selected HTML exports…";
    }
    pub fn poll(&mut self) {
        let Some(rx) = &self.pending else {
            return;
        };
        match rx.try_recv() {
            Ok(Ok(report)) => {
                self.pending = None;
                self.report = Some(report);
                self.notice = "Offline graph ready.";
            }
            Ok(Err(e)) => {
                self.pending = None;
                self.notice = e;
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.pending = None;
                self.notice = "Worker stopped unexpectedly.";
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }
}
impl Drop for MapState {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

pub fn show(ui: &mut Ui, state: &mut MapState, p: Palette) {
    ui.label(
        RichText::new("OFFLINE APPLICATION MAP")
            .strong()
            .color(p.accent2),
    );
    ui.label("Pair exported HTML pages with their routes. The origin only resolves relative/absolute links. No network request is made. Paths such as /app#/settings are distinct offline.");
    let busy = state.pending.is_some();
    ui.add_enabled_ui(!busy, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label("Origin");
            ui.add(egui::TextEdit::singleline(&mut state.options.origin).char_limit(2048));
            ui.label("Entry");
            ui.add(
                egui::TextEdit::singleline(&mut state.options.entry)
                    .desired_width(140.)
                    .char_limit(1024),
            );
        });
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.label("Page route");
            ui.add(
                egui::TextEdit::singleline(&mut state.next_route)
                    .desired_width(220.)
                    .char_limit(1024),
            );
            if ui
                .add_enabled(
                    state.options.exports.len() < site_map::MAX_EXPORTS,
                    egui::Button::new("Choose HTML"),
                )
                .clicked()
                && let Some(file) = rfd::FileDialog::new()
                    .add_filter("HTML", &["html", "htm"])
                    .pick_file()
            {
                state.options.exports.push(Export {
                    route: state.next_route.clone(),
                    file,
                });
            }
        });
        let mut remove = None;
        for (i, export) in state.options.exports.iter_mut().enumerate() {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut export.route)
                        .desired_width(180.)
                        .char_limit(1024),
                );
                ui.label(
                    export
                        .file
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy(),
                );
                if ui.small_button("Remove").clicked() {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = remove {
            state.options.exports.remove(i);
        }
        if ui.button("Build offline graph").clicked() {
            state.start(ui.ctx());
        }
    });
    if busy {
        ui.horizontal(|ui| {
            ui.spinner();
            if ui.button("Cancel").clicked() {
                state.cancel.store(true, Ordering::Release);
            }
        });
    }
    ui.label(RichText::new(state.notice).color(p.muted));
    if let Some(report) = &state.report {
        ui.separator();
        ui.heading(format!(
            "{} / {} parsed · {} reachable · {} links",
            report.parsed,
            report.pages.len(),
            report.reachable_exports,
            report.edges
        ));
        ui.label(format!(
            "{} linked routes have no supplied export.",
            report.missing_exports.len()
        ));
        if report.cancelled {
            ui.label("Cancelled; unprocessed exports are marked.");
        }
        ui.label(if report.all_observed_routes_supplied {
            "All admitted observed routes supplied. Runtime coverage is not established."
        } else {
            "Partial export coverage. Missing exports are not proof of broken live links."
        });
        if ui.button("Save JSON graph").clicked()
            && let Some(path) = rfd::FileDialog::new()
                .set_file_name("offline-site-map.json")
                .save_file()
        {
            state.notice = match serde_json::to_vec(report)
                .map_err(|_| "Cannot encode report.")
                .and_then(|bytes| auditglass::artifact::write_new(&path, &bytes))
            {
                Ok(()) => "New graph saved.",
                Err(e) => e,
            };
        }
        for page in &report.pages {
            ui.collapsing(
                format!(
                    "{} · {:?} · {} inbound · {}",
                    page.route,
                    page.state,
                    page.incoming,
                    if page.reachable {
                        "reached"
                    } else {
                        "not reached"
                    }
                ),
                |ui| {
                    if page.navigation.links_truncated || page.navigation.base_unsupported {
                        ui.label("Link extraction partial.");
                    }
                    ui.label(format!(
                        "{} admitted links · {} skipped",
                        page.navigation.links.len(),
                        page.navigation.skipped_links
                    ));
                    for link in &page.navigation.links {
                        ui.monospace(link);
                    }
                },
            );
        }
        if !report.missing_exports.is_empty() {
            ui.collapsing("Linked routes without exports", |ui| {
                for missing in &report.missing_exports {
                    ui.label(format!(
                        "{} · {} sources · {}",
                        missing.route,
                        missing.linked_from,
                        if missing.linked_from_reachable {
                            "reachable source"
                        } else {
                            "disconnected source"
                        }
                    ));
                }
            });
        }
    }
}
