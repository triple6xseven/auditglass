use crate::{
    assets_view::{self, AssetsState},
    bundle_view::{self, BundleState},
    case_view::{self, CaseState},
    config_view::{self, ConfigState},
    crawler_view::{self, CrawlState},
    egui::{self, RichText},
    forms::{self, Forms, Page},
    import_view::{self, ImportState},
    lab_view::{self, LabState},
    live_view::{self, LiveState},
    model::{self, Job, OutputFormat, ResultData},
    network_view::{self, NetworkState},
    plan_view::{self, PlanState},
    review_run_view::{self, ReviewRunState},
    review_view::{self, ReviewState},
    site_map_view::{self, MapState},
    source_view::{self, SourceState},
    theme::{self, Theme},
    verification_view::{self, VerificationState},
    views,
};
use std::sync::{Arc, mpsc};

type Pending = mpsc::Receiver<Result<ResultData, &'static str>>;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    Core(Page),
    Lab,
    Assets,
    Live,
    Catalog,
    Network,
    Review,
    Plan,
    Imports,
    Cases,
    Config,
    Verification,
    Source,
    Crawl,
    Map,
    Bundle,
    ReviewRun,
}
impl Screen {
    fn title(self) -> &'static str {
        match self {
            Self::Core(page) => page.name(),
            Self::Lab => "HTTP Workbench",
            Self::Assets => "Asset Intelligence",
            Self::Live => "Live Web Check",
            Self::Catalog => "Rule Catalog",
            Self::Network => "Network Monitor",
            Self::Review => "SQL / CVE Review",
            Self::Plan => "Audit Plan",
            Self::Imports => "External Reports",
            Self::Cases => "Case Evidence",
            Self::Config => "Configuration Review",
            Self::Verification => "Lab Verification",
            Self::Source => "Source Review",
            Self::Crawl => "Site Inventory",
            Self::Map => "Offline Site Map",
            Self::Bundle => "Application Evidence",
            Self::ReviewRun => "Repeat Review",
        }
    }
    fn description(self) -> &'static str {
        match self {
            Self::Core(page) => page.description(),
            Self::Lab => {
                "Edit and compare local HTTP text. No request is sent from this workspace."
            }
            Self::Assets => "Search and compare your imported service observations.",
            Self::Live => "Send one read-only request to an explicitly authorized endpoint.",
            Self::Catalog => "Registered review rules and their input contracts.",
            Self::Network => "Observe your own host connection metadata; no packet capture.",
            Self::Review => "Local source analysis and public reference metadata correlation.",
            Self::Plan => "Run a deterministic profile against explicitly selected local evidence.",
            Self::Imports => {
                "Import and compare supplied report summaries without contacting targets."
            }
            Self::Cases => {
                "Create portable evidence snapshots and compare changes across the same case."
            }
            Self::Config => "Review selected local configuration and dependency metadata.",
            Self::Verification => {
                "Verify explicit local diagnostic expectations, not application safety."
            }
            Self::Source => "Review selected local source syntax. Candidate observations only.",
            Self::Crawl => "Map published HTML navigation on an owned local development instance.",
            Self::Map => "Connect provided HTML exports into a local route graph.",
            Self::Bundle => {
                "Associate normalized site, source and configuration reports with a case."
            }
            Self::ReviewRun => "Reuse unchanged explicitly selected local review inputs.",
        }
    }
}

pub struct Workbench {
    theme: Theme,
    screen: Screen,
    lab: LabState,
    assets: AssetsState,
    live: LiveState,
    rule_filter: String,
    network: NetworkState,
    review: ReviewState,
    plan: PlanState,
    imports: ImportState,
    cases: CaseState,
    config: ConfigState,
    verification: VerificationState,
    source: SourceState,
    crawl: CrawlState,
    site_map: MapState,
    bundle: BundleState,
    review_run: ReviewRunState,
    forms: Forms,
    result: Option<Arc<ResultData>>,
    pending: Option<Pending>,
    format: OutputFormat,
    notice: &'static str,
    error: bool,
    smoke_frames: Option<u8>,
}
impl Workbench {
    pub fn new(ctx: &egui::Context, demo: bool, smoke: bool) -> Self {
        let theme = Theme::default();
        theme.apply(ctx);
        let mut app = Self {
            theme,
            screen: Screen::Core(Page::Audit),
            lab: LabState::default(),
            assets: AssetsState::default(),
            live: LiveState::default(),
            rule_filter: String::new(),
            network: NetworkState::default(),
            review: ReviewState::default(),
            plan: PlanState::default(),
            imports: ImportState::default(),
            cases: CaseState::default(),
            config: ConfigState::default(),
            verification: VerificationState::default(),
            source: SourceState::default(),
            crawl: CrawlState::default(),
            site_map: MapState::default(),
            bundle: BundleState::default(),
            review_run: ReviewRunState::default(),
            forms: Forms::default(),
            result: None,
            pending: None,
            format: OutputFormat::Json,
            notice: "Ready. Choose evidence files from a trusted local folder.",
            error: false,
            smoke_frames: smoke.then_some(0),
        };
        if demo || smoke {
            // The included demonstration is synthetic and needs no disk access.
            if let Ok(result) = model::run(Job::Demo) {
                app.result = Some(Arc::new(result));
                app.notice = "Synthetic demo loaded. No external files were read.";
            } else {
                app.error = true;
                app.notice = "Could not load the synthetic demonstration.";
            }
        }
        app
    }
    /// Native smoke must actually construct valid local demo evidence, not
    /// merely create a window and close after a few frames.
    pub fn smoke_ready(&self) -> bool {
        !self.error && matches!(self.result.as_deref(), Some(ResultData::Audit(_)))
    }

    fn start(&mut self, job: Job, ctx: &egui::Context) {
        if self.pending.is_some() {
            return;
        }
        let export = matches!(job, Job::Export { .. });
        let (send, receive) = mpsc::channel();
        let wake = ctx.clone();
        let worker = std::thread::Builder::new()
            .name("auditglass-local-job".into())
            .spawn(move || {
                // Only typed local analysis jobs exist; a dropped receiver is fine
                // when the application is closed. Completion wakes the event loop.
                let result = model::run(job);
                let _ = send.send(result);
                wake.request_repaint();
            });
        if worker.is_err() {
            self.error = true;
            self.notice = "Could not start the local worker.";
            return;
        }
        if !export {
            self.result = None;
            self.format = OutputFormat::Json;
        }
        self.pending = Some(receive);
        self.error = false;
        self.notice = if export {
            "Writing a new report file..."
        } else {
            "Analyzing local evidence..."
        };
    }
    fn poll(&mut self) {
        let Some(pending) = &self.pending else { return };
        match pending.try_recv() {
            Ok(Ok(ResultData::Exported)) => {
                self.pending = None;
                self.notice = "New report saved. Existing files were not overwritten.";
                self.error = false;
            }
            Ok(Ok(data)) => {
                self.pending = None;
                self.result = Some(Arc::new(data));
                self.notice = "Local operation completed.";
                self.error = false;
            }
            Ok(Err(message)) => {
                self.pending = None;
                self.notice = message;
                self.error = true;
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.pending = None;
                self.notice = "Local worker ended unexpectedly.";
                self.error = true;
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }

    fn result_label(result: &ResultData) -> &'static str {
        match result {
            ResultData::Audit(_) => "Audit observations",
            ResultData::Comparison(_) => "Report comparison",
            ResultData::Receipt(_) => "Integrity receipt",
            ResultData::Verified(_) => "Integrity verification",
            ResultData::Exported => "Export",
        }
    }

    fn export_toolbar(&mut self, ui: &mut egui::Ui) {
        let Some(result) = self.result.clone() else {
            return;
        };
        if matches!(&*result, ResultData::Exported) {
            return;
        }
        let audit = matches!(&*result, ResultData::Audit(_));
        if !audit {
            self.format = OutputFormat::Json;
        }
        ui.horizontal_wrapped(|ui| {
            ui.label("Export:");
            if audit {
                for (choice, label) in [
                    (OutputFormat::Json, "JSON"),
                    (OutputFormat::Markdown, "MD"),
                    (OutputFormat::Html, "HTML"),
                    (OutputFormat::Csv, "CSV"),
                ] {
                    ui.selectable_value(&mut self.format, choice, label);
                }
            } else {
                ui.monospace("JSON");
            }
            if ui
                .add_enabled(self.pending.is_none(), egui::Button::new("Save new file…"))
                .clicked()
            {
                let (extension, label) = match self.format {
                    OutputFormat::Json => ("json", "JSON report"),
                    OutputFormat::Markdown => ("md", "Markdown report"),
                    OutputFormat::Html => ("html", "HTML report"),
                    OutputFormat::Csv => ("csv", "CSV report"),
                };
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name(format!("auditglass.{extension}"))
                    .add_filter(label, &[extension])
                    .save_file()
                {
                    self.start(
                        Job::Export {
                            result,
                            path,
                            format: self.format,
                        },
                        ui.ctx(),
                    );
                }
            }
        });
        ui.separator();
    }
}

impl Workbench {
    pub fn render(&mut self, ui: &mut egui::Ui) {
        let p = self.theme.palette();
        egui::Frame::new().fill(p.background).inner_margin(egui::Margin::same(20)).show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            ui.horizontal(|ui| {
                ui.label(RichText::new("AUDIT").size(30.0).strong().color(p.text));
                ui.label(RichText::new("GLASS").size(30.0).strong().color(p.accent));
                ui.add_space(12.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("LOCAL EVIDENCE WORKBENCH").small().strong().color(p.muted));
                    ui.label(RichText::new("0.15.0  /  RUST NATIVE").monospace().small().color(p.accent2));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(if self.screen==Screen::Live {"MANUAL REQUEST"} else {"LOCAL FIRST"}).color(p.accent2).strong());
                });
            });
            ui.add_space(10.0);
            ui.separator();
            ui.add_space(10.0);
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(egui::vec2(180.0,ui.available_height()-44.0),egui::Layout::top_down(egui::Align::Min),|ui| {
                    ui.set_width(180.0);
                    let rail_height=ui.available_height().max(80.0);
                    egui::ScrollArea::vertical().id_salt("ag-navigation").max_height(rail_height).show(ui,|ui| {
                    ui.label(RichText::new("WORKSPACE").small().strong().color(p.muted));
                    ui.add_space(8.0);
                    for screen in [Screen::Plan,Screen::Verification,Screen::Crawl,Screen::Map,Screen::Bundle,Screen::ReviewRun,Screen::Source,Screen::Config,Screen::Cases,Screen::Imports,Screen::Core(Page::Audit),Screen::Live,Screen::Lab,Screen::Assets,Screen::Core(Page::Compare),Screen::Core(Page::Integrity),Screen::Network,Screen::Review,Screen::Catalog] {
                        ui.add_space(1.0);
                        if ui.selectable_label(self.screen==screen,screen.title()).clicked() {
                            if self.screen==Screen::Network && screen!=Screen::Network { self.network.pause(); }
                            self.screen=screen;
                        }
                    }
                    ui.add_space(20.0);
                    ui.separator();
                    ui.label(RichText::new("APPEARANCE").small().strong().color(p.muted));
                    for theme in Theme::ALL {
                        if ui.selectable_label(self.theme==theme,theme.name()).clicked() {
                            self.theme=theme;
                            theme.apply(ui.ctx());
                        }
                    }
                    ui.add_space(20.0);
                    if ui.add_enabled(self.pending.is_none(),egui::Button::new("Load synthetic demo")).clicked() {
                        self.network.pause();
                        self.screen=Screen::Core(Page::Audit);
                        self.start(Job::Demo,ui.ctx());
                    }
                    if ui.add_enabled(self.pending.is_none() && self.result.is_some(),egui::Button::new("Clear result")).clicked() {
                        self.result=None; self.notice="Result cleared from this session."; self.error=false;
                    }
                    ui.add_space(12.0);
                    ui.label(RichText::new("Local by default.\nExplicit local lab / authorized checks.\nSession-only workspace.").small().color(p.muted));
                    });
                });
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.set_width(ui.available_width());
                    ui.heading(RichText::new(self.screen.title()).size(24.0));
                    ui.label(RichText::new(self.screen.description()).color(p.muted));
                    ui.add_space(8.0);
                    let height=(ui.available_height()-155.0).max(100.0);
                    if let Screen::Core(page)=self.screen {
                    ui.columns(2,|columns| {
                        theme::card(p).show(&mut columns[0],|ui| {
                            ui.label(RichText::new("INPUT / LOCAL FILES").strong().color(p.accent2));
                            ui.separator();
                            egui::ScrollArea::vertical().id_salt("ag-form").max_height(height).show(ui,|ui| {
                                if let Some(job)=forms::show(ui,&mut self.forms,page,self.pending.is_some()) {
                                    self.start(job,ui.ctx());
                                }
                            });
                        });
                        theme::card(p).show(&mut columns[1],|ui| {
                            ui.label(RichText::new(self.result.as_deref().map_or("RESULT / WAITING",Self::result_label)).strong().color(p.accent2));
                            ui.separator();
                            self.export_toolbar(ui);
                            egui::ScrollArea::vertical().id_salt("ag-result").max_height(height-30.0).show(ui,|ui| {
                                if let Some(result)=&self.result {
                                    views::show(ui,result,p);
                                } else {
                                    ui.add_space(40.0);
                                    ui.heading("No result yet");
                                    ui.label(RichText::new("Choose local artifacts and run an analysis, or load the synthetic demonstration.").color(p.muted));
                                }
                            });
                        });
                    });
                    ui.add_space(12.0);
                    ui.horizontal_wrapped(|ui| {
                        if self.pending.is_some() { ui.spinner(); }
                        let color=if self.error{egui::Color32::from_rgb(248,145,145)} else {p.accent2};
                        ui.label(RichText::new(self.notice).color(color));
                    });
                    } else {
                        theme::card(p).show(ui,|ui| {
                            egui::ScrollArea::vertical().id_salt("ag-specialized").max_height(height).show(ui,|ui| {
                                match self.screen {
                                    Screen::Lab=>lab_view::show(ui,&mut self.lab,p),
                                    Screen::Assets=>assets_view::show(ui,&mut self.assets,p),
                                    Screen::Live=>live_view::show(ui,&mut self.live,p),
                                    Screen::Network=>network_view::show(ui,&mut self.network,p),
                                    Screen::Review=>review_view::show(ui,&mut self.review,p),
                                    Screen::Plan=>plan_view::show(ui,&mut self.plan,p),
                                    Screen::Imports=>import_view::show(ui,&mut self.imports,p),
                                    Screen::Cases=>case_view::show(ui,&mut self.cases,p),
                                    Screen::Config=>config_view::show(ui,&mut self.config,p),
                                    Screen::Verification=>verification_view::show(ui,&mut self.verification,p),
                                    Screen::Source=>source_view::show(ui,&mut self.source,p),
                                    Screen::Crawl=>crawler_view::show(ui,&mut self.crawl,p),
                                    Screen::Map=>site_map_view::show(ui,&mut self.site_map,p),
                                    Screen::Bundle=>bundle_view::show(ui,&mut self.bundle,p),
                                    Screen::ReviewRun=>review_run_view::show(ui,&mut self.review_run,p),
                                    Screen::Catalog=>{
                                        ui.label(RichText::new("BUILT-IN RULES / LOCAL OBSERVATIONS").strong().color(p.accent2));
                                        ui.add(egui::TextEdit::singleline(&mut self.rule_filter).hint_text("Filter by rule, source or observation").char_limit(128));
                                        let filter=self.rule_filter.to_ascii_lowercase();
                                        let matching=auditglass::catalog::RULES.iter().filter(|r|filter.is_empty()||r.id.contains(&filter)||r.source.contains(&filter)||r.observation.to_ascii_lowercase().contains(&filter));
                                        ui.label(RichText::new(format!("{} / {} rules",matching.clone().count(),auditglass::catalog::RULES.len())).color(p.muted));
                                        for rule in matching {
                                            ui.group(|ui|{ui.monospace(rule.id);ui.label(rule.observation);ui.label(RichText::new(rule.source).small().color(p.muted));});
                                        }
                                    },
                                    Screen::Core(_)=>{}
                                }
                            });
                        });
                    }
                });
            });
        });
    }
}

impl eframe::App for Workbench {
    fn logic(&mut self, _ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll();
        self.live.poll();
        self.plan.poll();
        self.imports.poll();
        self.cases.poll();
        self.config.poll();
        self.verification.poll();
        self.source.poll();
        self.crawl.poll();
        self.site_map.poll();
        self.bundle.poll();
        self.review_run.poll();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render(ui);
        if let Some(frames) = &mut self.smoke_frames {
            // Keep the native window alive long enough to paint real widgets;
            // this mode is invoked only by explicit --smoke in acceptance CI.
            *frames += 1;
            if *frames >= 3 {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            } else {
                ui.ctx().request_repaint();
            }
        }
    }
}
