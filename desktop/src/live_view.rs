use crate::{
    egui::{self, RichText},
    live::{self, LiveRequest, LiveResult, ProbeMethod},
    theme::Palette,
};
use std::sync::mpsc;

#[derive(Default)]
pub struct LiveState {
    url: String,
    method: ProbeMethod,
    authorized: bool,
    pending: Option<mpsc::Receiver<Result<LiveResult, &'static str>>>,
    result: Option<LiveResult>,
    failure: Option<&'static str>,
}

impl LiveState {
    pub fn poll(&mut self) {
        let Some(rx) = &self.pending else { return };
        match rx.try_recv() {
            Ok(Ok(result)) => {
                self.result = Some(result);
                self.pending = None;
                self.failure = None;
            }
            Ok(Err(e)) => {
                self.failure = Some(e);
                self.pending = None;
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.failure = Some("The manual web check ended unexpectedly.");
                self.pending = None;
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }
}

pub fn show(ui: &mut egui::Ui, state: &mut LiveState, p: Palette) {
    state.poll();
    ui.label(
        RichText::new("MANUAL AUTHORIZED WEB CHECK")
            .strong()
            .color(p.accent2),
    );
    ui.label("One request to the exact address you enter; no redirect following, cookies, credentials, replay, or response body inspection.");
    ui.add_space(10.0);
    let busy = state.pending.is_some();
    let mut launch = false;
    ui.add_enabled_ui(!busy, |ui| {
        ui.label("Target URL — HTTPS, or numeric loopback HTTP for your own lab");
        let text = egui::TextEdit::singleline(&mut state.url)
            .hint_text("https://your-authorized-app.example/")
            .desired_width(ui.available_width())
            .char_limit(2048);
        let changed = ui.add(text).changed();
        let method_before = state.method;
        ui.horizontal(|ui| {
            ui.label("Method");
            ui.selectable_value(&mut state.method, ProbeMethod::Head, "HEAD");
            ui.selectable_value(&mut state.method, ProbeMethod::Get, "GET (headers only)");
        });
        if changed || method_before != state.method {
            state.authorized = false;
            state.result = None;
            state.failure = None;
        }
        ui.checkbox(
            &mut state.authorized,
            "I own this exact endpoint or have permission to test it.",
        );
        launch = ui
            .add_enabled(
                state.authorized && !state.url.trim().is_empty(),
                egui::Button::new("Send one authorized request"),
            )
            .clicked();
        if ui.button("Clear").clicked() {
            *state = LiveState::default();
        }
    });
    if launch {
        let request = LiveRequest {
            url: state.url.clone(),
            method: state.method,
            authorized: state.authorized,
        };
        let (tx, rx) = mpsc::channel();
        let ctx = ui.ctx().clone();
        state.authorized = false;
        state.result = None;
        state.failure = None;
        if std::thread::Builder::new()
            .name("auditglass-manual-web-check".into())
            .spawn(move || {
                let _ = tx.send(live::check(request));
                ctx.request_repaint();
            })
            .is_ok()
        {
            state.pending = Some(rx);
        } else {
            state.failure = Some("Could not start the manual check.");
        }
    }
    if busy || state.pending.is_some() {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label("Waiting for response headers…");
        });
    }
    if let Some(error) = state.failure {
        ui.colored_label(egui::Color32::from_rgb(248, 145, 145), error);
    }
    if let Some(result) = &state.result {
        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("HTTP {}", result.status))
                    .size(24.0)
                    .strong()
                    .color(p.text),
            );
            ui.label(
                RichText::new(format!("{} ms", result.elapsed_ms))
                    .monospace()
                    .color(p.accent),
            );
            ui.label(
                RichText::new(if result.https {
                    "TLS validated by client"
                } else {
                    "Loopback HTTP"
                })
                .color(p.accent2),
            );
        });
        ui.label(RichText::new("Elapsed time includes connection/TLS and response headers; observations do not prove exploitability. HEAD and GET may differ.").small().color(p.muted));
        ui.separator();
        if result.findings.is_empty() {
            ui.label(
                "No checks triggered for this response. This is not a security certification.",
            );
        }
        for f in &result.findings {
            ui.group(|ui| {
                ui.label(RichText::new(format!("{} · {}", f.severity, f.title)).strong());
                ui.monospace(f.id);
                ui.label(&f.detail);
            });
        }
    }
}
