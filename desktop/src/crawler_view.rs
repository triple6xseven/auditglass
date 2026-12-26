//! Native inventory workspace; network/HTML processing runs off the UI thread.
use crate::{
    crawler::{self, Options, Report},
    theme::Palette,
};
use eframe::egui::{self, RichText, Ui};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};

pub struct CrawlState {
    options: Options,
    pending: Option<mpsc::Receiver<Result<Report, &'static str>>>,
    cancel: Arc<AtomicBool>,
    report: Option<Report>,
    notice: &'static str,
}

impl Default for CrawlState {
    fn default() -> Self {
        Self {
            options: Options {
                port: 8080,
                path: "/".into(),
                max_pages: crawler::MAX_PAGES,
                max_depth: crawler::MAX_DEPTH,
                owned: false,
            },
            pending: None,
            cancel: Arc::new(AtomicBool::new(false)),
            report: None,
            notice: "Select your local development server.",
        }
    }
}

impl CrawlState {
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
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        if std::thread::Builder::new()
            .name("auditglass-site-inventory".into())
            .spawn(move || {
                let _ = tx.send(crawler::run(&options, &flag));
                ctx.request_repaint();
            })
            .is_err()
        {
            self.notice = "Could not start worker.";
            return;
        }
        self.cancel = cancel;
        self.pending = Some(rx);
        self.report = None;
        self.notice = "Reading linked pages from your own local server…";
    }
    pub fn poll(&mut self) {
        let Some(rx) = &self.pending else {
            return;
        };
        match rx.try_recv() {
            Ok(Ok(report)) => {
                self.pending = None;
                self.report = Some(report);
                self.notice = "Inventory finished. Review coverage below.";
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
impl Drop for CrawlState {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

pub fn show(ui: &mut Ui, state: &mut CrawlState, p: Palette) {
    ui.label(
        RichText::new("LOCAL NAVIGATION MAP")
            .strong()
            .color(p.accent2),
    );
    ui.label("The inventory follows ordinary HTML links on the specified local development server. GET requests can trigger application behavior; use a test instance you own.");
    let busy = state.pending.is_some();
    ui.add_enabled_ui(!busy, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label("http://127.0.0.1:");
            ui.add(egui::DragValue::new(&mut state.options.port).range(1..=65535));
            ui.add(
                egui::TextEdit::singleline(&mut state.options.path)
                    .desired_width(200.)
                    .char_limit(1024),
            );
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Pages");
            ui.add(
                egui::DragValue::new(&mut state.options.max_pages).range(1..=crawler::MAX_PAGES),
            );
            ui.label("Depth");
            ui.add(
                egui::DragValue::new(&mut state.options.max_depth).range(0..=crawler::MAX_DEPTH),
            );
        });
        ui.checkbox(
            &mut state.options.owned,
            "I own this local development instance and authorize read-only navigation.",
        );
        if ui.button("Start inventory").clicked() {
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
            "{} visited · {} pending",
            report.pages.len(),
            report.pending_paths.len()
        ));
        ui.label(if report.traversal_exhausted {
            "Admitted navigation exhausted. This is not a complete application coverage guarantee."
        } else {
            "Partial inventory: inspect pending routes and response states."
        });
        if report.cancelled {
            ui.label("Cancelled.");
        }
        if report.deadline_reached {
            ui.label("Time budget reached.");
        }
        if ui.button("Save JSON report").clicked()
            && let Some(path) = rfd::FileDialog::new()
                .set_file_name("site-inventory.json")
                .save_file()
        {
            state.notice = match serde_json::to_vec(report)
                .map_err(|_| "Cannot encode report.")
                .and_then(|bytes| auditglass::artifact::write_new(&path, &bytes))
            {
                Ok(()) => "New report saved.",
                Err(e) => e,
            };
        }
        for page in &report.pages {
            ui.collapsing(
                format!(
                    "{} · {} · {:?} · depth {}",
                    page.path,
                    page.status.map_or("-".into(), |s| s.to_string()),
                    page.state,
                    page.depth
                ),
                |ui| {
                    ui.label(format!(
                        "{} distinct admitted links; {} excluded links",
                        page.links.len(),
                        page.skipped_links
                    ));
                    if page.links_truncated || page.base_unsupported {
                        ui.label("Link extraction partial.");
                    }
                    for link in &page.links {
                        ui.monospace(link);
                    }
                },
            );
        }
        if !report.pending_paths.is_empty() {
            ui.collapsing("Discovered, not fetched", |ui| {
                for path in &report.pending_paths {
                    ui.monospace(path);
                }
            });
        }
    }
}
