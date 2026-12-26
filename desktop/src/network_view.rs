//! Own-host, session-only socket-table observations. There is no packet
//! interception, traffic generation, DNS lookup, or persistent history here.

use crate::{
    connections::{self, ConnectionRow, ConnectionSnapshot, DomainEvidence},
    theme::Palette,
};
use auditglass::artifact;
use eframe::egui::{
    self, Align, Color32, Frame, Label, Layout, RichText, ScrollArea, Stroke, TextEdit, Ui, vec2,
};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

const SAMPLE_INTERVAL: Duration = Duration::from_secs(2);
const MAX_FILTER_CHARS: usize = 96;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Transport {
    #[default]
    Any,
    Tcp,
    Udp,
}

impl Transport {
    fn includes(self, row: &ConnectionRow) -> bool {
        match self {
            Self::Any => true,
            Self::Tcp => row.protocol == "tcp",
            Self::Udp => row.protocol == "udp",
        }
    }
}

enum Candidate {
    Unique(String),
    Ambiguous(usize),
}

type Candidates = BTreeMap<String, Candidate>;

fn candidate_index(evidence: Vec<DomainEvidence>) -> Candidates {
    evidence
        .into_iter()
        .filter_map(|record| {
            let candidate = match (record.state, record.candidates.len()) {
                ("unique-candidate", 1) => Candidate::Unique(record.candidates.into_iter().next()?),
                ("ambiguous", n) if n > 1 => Candidate::Ambiguous(n),
                _ => return None,
            };
            Some((record.remote_ip, candidate))
        })
        .collect()
}

fn candidate_for<'a>(row: &ConnectionRow, index: &'a Candidates) -> Option<&'a Candidate> {
    // UDP tables and listening sockets do not establish remote endpoints.
    // Never correlate the local address or an unknown peer.
    index.get(known_peer(row)?.0)
}

fn known_peer(row: &ConnectionRow) -> Option<(&str, u16)> {
    if row.protocol != "tcp"
        || row
            .state
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("listen"))
    {
        return None;
    }
    let port = row.remote_port.filter(|port| *port > 0)?;
    Some((row.remote_ip.as_deref()?, port))
}

enum WorkResult {
    Sample {
        snapshot: Arc<ConnectionSnapshot>,
        evidence: Result<Vec<DomainEvidence>, &'static str>,
    },
    Imported {
        input: Arc<str>,
        evidence: Vec<DomainEvidence>,
    },
}

struct Pending {
    receive: mpsc::Receiver<Result<WorkResult, &'static str>>,
    accept: bool,
    is_sample: bool,
}

#[derive(Default)]
pub struct NetworkState {
    running: bool,
    last_sample_activity: Option<Instant>,
    pending: Option<Pending>,
    sample: Option<Arc<ConnectionSnapshot>>,
    // Only the explicitly imported DNS observation file is kept in memory,
    // so a new sample may be matched against the same source. No raw display,
    // re-reading, external requests or background file watching.
    dns: Option<Arc<str>>,
    candidates: Candidates,
    filter: String,
    transport: Transport,
    visible: Vec<usize>,
    tcp_count: usize,
    udp_count: usize,
    notice: Option<(&'static str, bool)>,
}

impl NetworkState {
    /// Stop future scheduled samples immediately. A bounded local OS-table
    /// read already in flight cannot be recalled; its eventual output is
    /// discarded. Keep its receiver until completion to prevent overlap.
    pub fn pause(&mut self) {
        self.running = false;
        if let Some(pending) = &mut self.pending {
            pending.accept = false;
        }
    }

    fn cooldown(&self, now: Instant) -> Duration {
        self.last_sample_activity.map_or(Duration::ZERO, |last| {
            SAMPLE_INTERVAL.saturating_sub(now.saturating_duration_since(last))
        })
    }

    fn can_sample(&self, now: Instant) -> bool {
        self.pending.is_none() && self.cooldown(now).is_zero()
    }

    fn spawn(
        &mut self,
        ctx: &egui::Context,
        is_sample: bool,
        work: impl FnOnce() -> Result<WorkResult, &'static str> + Send + 'static,
    ) -> bool {
        if self.pending.is_some() {
            return false;
        }
        let (send, receive) = mpsc::channel();
        let wake = ctx.clone();
        if std::thread::Builder::new()
            .name("auditglass-local-monitor".into())
            .spawn(move || {
                let _ = send.send(work());
                wake.request_repaint();
            })
            .is_err()
        {
            self.notice = Some(("Could not start the local monitor worker.", true));
            self.running = false;
            return false;
        }
        self.pending = Some(Pending {
            receive,
            accept: true,
            is_sample,
        });
        true
    }

    fn start_sample(&mut self, ctx: &egui::Context, now: Instant) {
        if !self.can_sample(now) {
            return;
        }
        let dns = self.dns.clone();
        if self.spawn(ctx, true, move || {
            let snapshot = Arc::new(connections::snapshot()?);
            let evidence = dns.as_deref().map_or_else(
                || Ok(Vec::new()),
                |input| connections::correlate_dns(input, &snapshot),
            );
            Ok(WorkResult::Sample { snapshot, evidence })
        }) {
            self.last_sample_activity = Some(now);
            self.notice = Some(("Reading the local operating-system socket table…", false));
        }
    }

    fn import_dns(&mut self, ctx: &egui::Context, path: PathBuf) {
        if self.pending.is_some() {
            return;
        }
        let snapshot = self.sample.clone();
        if self.spawn(ctx, false, move || {
            let input: Arc<str> = artifact::read_text(&path, connections::MAX_DNS_BYTES)?.into();
            // Validate even when no sample exists. The empty snapshot has no
            // peers to correlate, so no DNS candidate is synthesized.
            let empty = ConnectionSnapshot {
                observed_at_unix_ms: 0,
                rows: Vec::new(),
            };
            let evidence =
                connections::correlate_dns(&input, snapshot.as_deref().unwrap_or(&empty))?;
            Ok(WorkResult::Imported { input, evidence })
        }) {
            self.notice = Some((
                "Reading explicitly selected local DNS observation JSON…",
                false,
            ));
        }
    }

    fn poll(&mut self) {
        let Some(pending) = &self.pending else {
            return;
        };
        let accept = pending.accept;
        let is_sample = pending.is_sample;
        let result = match pending.receive.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Disconnected) => {
                Err("Local monitor worker ended unexpectedly.")
            }
            Err(mpsc::TryRecvError::Empty) => return,
        };
        self.pending = None;
        // Wait at least two seconds after the previous worker finishes
        // (including superseded samples), not merely after dispatch. The
        // OS thread can start late under load; completion-based cooldown
        // still ensures actual socket-table reads cannot bunch together.
        if is_sample {
            self.last_sample_activity = Some(Instant::now());
        }
        if !accept {
            // Pause/navigation/clear superseded this in-flight result.
            return;
        }
        match result {
            Ok(WorkResult::Sample { snapshot, evidence }) => {
                self.tcp_count = snapshot
                    .rows
                    .iter()
                    .filter(|row| row.protocol == "tcp")
                    .count();
                self.udp_count = snapshot
                    .rows
                    .iter()
                    .filter(|row| row.protocol == "udp")
                    .count();
                self.sample = Some(snapshot);
                match evidence {
                    Ok(records) => {
                        self.candidates = candidate_index(records);
                        self.notice =
                            Some(("Latest local sample replaced the previous view.", false));
                    }
                    Err(_) => {
                        self.candidates.clear();
                        self.running = false;
                        // Keep the valid sample but never retain an older DNS
                        // association when correlation fails for the new one.
                        self.notice = Some((
                            "Local sample collected; DNS correlation could not be completed.",
                            true,
                        ));
                    }
                }
                self.rebuild_filter();
            }
            Ok(WorkResult::Imported { input, evidence }) => {
                self.dns = Some(input);
                self.candidates = candidate_index(evidence);
                self.notice = Some((
                    "Local DNS observation file imported. Candidates are not visited sites.",
                    false,
                ));
                self.rebuild_filter();
            }
            Err(message) => {
                // Avoid repeating a failing read automatically. The operator
                // can explicitly retry after inspecting the current status.
                self.running = false;
                self.notice = Some((message, true));
            }
        }
    }

    fn rebuild_filter(&mut self) {
        self.visible = self.sample.as_deref().map_or_else(Vec::new, |sample| {
            filter_rows(sample, &self.candidates, self.transport, self.filter.trim())
        });
    }

    fn forget_dns(&mut self) {
        self.dns = None;
        self.candidates.clear();
        self.rebuild_filter();
        self.notice = Some(("Imported DNS evidence cleared from this session.", false));
    }

    fn clear(&mut self) {
        self.pause();
        self.sample = None;
        self.dns = None;
        self.candidates.clear();
        self.visible.clear();
        self.filter.clear();
        self.transport = Transport::Any;
        self.tcp_count = 0;
        self.udp_count = 0;
        self.notice = Some(("Local sample and imported evidence cleared.", false));
    }
}

fn includes_ascii(haystack: &str, needle: &str) -> bool {
    needle.is_empty()
        || haystack
            .as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

fn filter_rows(
    sample: &ConnectionSnapshot,
    candidates: &Candidates,
    transport: Transport,
    query: &str,
) -> Vec<usize> {
    sample
        .rows
        .iter()
        .enumerate()
        .filter_map(|(i, row)| {
            if !transport.includes(row) {
                return None;
            }
            if query.is_empty() {
                return Some(i);
            }
            let remote_matches = known_peer(row).is_some_and(|(ip, port)| {
                includes_ascii(ip, query) || includes_ascii(&port.to_string(), query)
            });
            let dns_matches = match candidate_for(row, candidates) {
                Some(Candidate::Unique(domain)) => includes_ascii(domain, query),
                Some(Candidate::Ambiguous(_)) => includes_ascii("ambiguous", query),
                None => includes_ascii("unknown", query),
            };
            (includes_ascii(&row.local_ip, query)
                || includes_ascii(&row.local_port.to_string(), query)
                || remote_matches
                || includes_ascii(row.protocol, query)
                || row
                    .state
                    .as_deref()
                    .is_some_and(|state| includes_ascii(state, query))
                || dns_matches)
                .then_some(i)
        })
        .collect()
}

fn endpoint(ip: &str, port: u16) -> String {
    if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

fn peer(row: &ConnectionRow) -> String {
    if row.protocol != "tcp" {
        return "Unknown (UDP)".to_owned();
    }
    match known_peer(row) {
        Some((ip, port)) => endpoint(ip, port),
        _ => "Unknown / none".to_owned(),
    }
}

fn candidate_label(row: &ConnectionRow, candidates: &Candidates) -> String {
    match candidate_for(row, candidates) {
        Some(Candidate::Unique(domain)) => domain.clone(),
        Some(Candidate::Ambiguous(count)) => format!("Ambiguous ({count})"),
        None => "Unknown".to_owned(),
    }
}

fn timestamp(ms: u64) -> String {
    let seconds = (ms / 1000) % 86_400;
    format!(
        "{:02}:{:02}:{:02}.{:03} UTC  /  Unix ms {}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60,
        ms % 1000,
        ms
    )
}

fn label(ui: &mut Ui, value: impl Into<String>, size: f32, color: Color32, strong: bool) {
    let text = RichText::new(value).size(size).color(color);
    ui.add(
        Label::new(if strong { text.strong() } else { text })
            .wrap()
            .selectable(false),
    );
}

fn panel(ui: &mut Ui, p: Palette, render: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.line))
        .corner_radius(10)
        .inner_margin(13)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width().max(0.0));
            render(ui);
        });
}

/// Render and advance the opt-in monitor only while its page is displayed.
pub fn show(ui: &mut Ui, state: &mut NetworkState, palette: Palette) {
    let p = palette;
    let now = Instant::now();
    state.poll();
    label(ui, "NETWORK STUDIO  /  OWN HOST", 12.0, p.accent2, true);
    label(ui, "Network monitor", 26.0, p.text, true);
    label(
        ui,
        "Operating-system socket metadata only. No packets, payloads, interception, or external name lookups.",
        14.0,
        p.muted,
        false,
    );
    ui.add_space(8.0);
    panel(ui, p, |ui| {
        ui.horizontal_wrapped(|ui| {
            label(
                ui,
                if state.running {
                    "SAMPLING · 2 SECOND MINIMUM"
                } else {
                    "PAUSED"
                },
                13.0,
                if state.running { p.accent2 } else { p.muted },
                true,
            );
            if ui
                .add_enabled(state.can_sample(now), egui::Button::new("Refresh"))
                .clicked()
            {
                state.start_sample(ui.ctx(), now);
            }
            if state.running {
                if ui.button("Pause").clicked() {
                    state.pause();
                    state.notice = Some((
                        "Automatic sampling paused; in-flight result will be discarded.",
                        false,
                    ));
                }
            } else if ui.button("Start sampling").clicked() {
                state.running = true;
                state.notice = Some(("Opt-in sampling enabled while this page is open.", false));
            }
            if ui.button("Clear local view").clicked() {
                state.clear();
            }
        });
        if state.pending.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                label(ui, "One local worker in progress", 13.0, p.muted, false);
            });
        }
        if let Some((notice, error)) = state.notice {
            label(
                ui,
                notice,
                13.0,
                if error {
                    Color32::from_rgb(248, 145, 145)
                } else {
                    p.accent2
                },
                false,
            );
        }
    });

    ui.add_space(10.0);
    panel(ui, p, |ui| {
        label(ui, "Optional local DNS evidence", 17.0, p.text, true);
        label(
            ui,
            "Choose a trusted JSON file with schema 1 and records containing ip, domain and observed_at_unix_ms. Only observations at or within the previous five minutes are correlated.",
            13.0,
            p.muted,
            false,
        );
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    state.pending.is_none(),
                    egui::Button::new("Import local DNS JSON"),
                )
                .clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .add_filter("Local DNS observations", &["json"])
                    .pick_file()
            {
                state.import_dns(ui.ctx(), path);
            }
            if ui
                .add_enabled(
                    state.pending.is_none() && state.dns.is_some(),
                    egui::Button::new("Clear DNS evidence"),
                )
                .clicked()
            {
                state.forget_dns();
            }
        });
        label(
            ui,
            state.dns.as_ref().map_or_else(
                || "No local DNS log imported.".to_owned(),
                |input| {
                    format!(
                        "Imported local observation JSON: {} bytes, held in memory.",
                        input.len()
                    )
                },
            ),
            12.0,
            p.muted,
            false,
        );
        label(
            ui,
            "A unique candidate is an IP/DNS association only. It is not a visited site or process attribution; ambiguous and unknown peers remain unresolved.",
            13.0,
            p.text,
            false,
        );
    });

    ui.add_space(10.0);
    if let Some(sample) = &state.sample {
        panel(ui, p, |ui| {
            label(ui, "Latest observed sample", 17.0, p.text, true);
            label(
                ui,
                timestamp(sample.observed_at_unix_ms),
                12.0,
                p.muted,
                false,
            );
            ui.horizontal_wrapped(|ui| {
                label(
                    ui,
                    format!("{} sockets", sample.rows.len()),
                    20.0,
                    p.text,
                    true,
                );
                label(
                    ui,
                    format!("TCP {}", state.tcp_count),
                    15.0,
                    p.accent2,
                    true,
                );
                label(ui, format!("UDP {}", state.udp_count), 15.0, p.accent, true);
            });
            label(
                ui,
                "This timestamp describes the sample, not the start of any connection. The previous sample is replaced, not archived.",
                12.0,
                p.muted,
                false,
            );
        });
    }

    panel(ui, p, |ui| {
        label(ui, "Socket table", 17.0, p.text, true);
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            changed |= ui
                .add(
                    TextEdit::singleline(&mut state.filter)
                        .hint_text("Filter endpoint, port, state or candidate")
                        .char_limit(MAX_FILTER_CHARS)
                        .desired_width(260.0),
                )
                .changed();
            for (choice, name) in [
                (Transport::Any, "All"),
                (Transport::Tcp, "TCP"),
                (Transport::Udp, "UDP"),
            ] {
                changed |= ui
                    .selectable_value(&mut state.transport, choice, name)
                    .changed();
            }
        });
        if changed {
            state.rebuild_filter();
        }
        if let Some(sample) = &state.sample {
            label(
                ui,
                format!(
                    "Showing {} of {} observed sockets",
                    state.visible.len(),
                    sample.rows.len()
                ),
                13.0,
                p.accent2,
                true,
            );
            if state.visible.is_empty() {
                label(
                    ui,
                    "No socket records match the current filter.",
                    13.0,
                    p.muted,
                    false,
                );
            } else {
                table(ui, sample, &state.visible, &state.candidates, p);
            }
        } else {
            label(
                ui,
                "No sample collected. Choose Refresh for one local observation, or Start sampling for opt-in updates.",
                14.0,
                p.muted,
                false,
            );
        }
    });
    // Let explicit menu actions (including import) win over a scheduled
    // sample in the same frame. The repaint timer is only a wakeup, not a
    // background sampler. Every actual start passes the same guard.
    let now = Instant::now();
    if state.running && state.can_sample(now) {
        state.start_sample(ui.ctx(), now);
        ui.ctx().request_repaint();
    }
    if state.pending.is_none() {
        let remaining = state.cooldown(now);
        if !remaining.is_zero() {
            // Wake paused view too, once, to re-enable Refresh.
            ui.ctx().request_repaint_after(remaining);
        }
    }
}

fn cell(ui: &mut Ui, width: f32, height: f32, text: &str, color: Color32, strong: bool) {
    ui.allocate_ui_with_layout(
        vec2(width, height),
        Layout::left_to_right(Align::Center),
        |ui| {
            let rich = RichText::new(text).monospace().size(12.5).color(color);
            ui.add(
                Label::new(if strong { rich.strong() } else { rich })
                    .truncate()
                    .selectable(false),
            );
        },
    );
}

fn table(
    ui: &mut Ui,
    sample: &ConnectionSnapshot,
    visible: &[usize],
    candidates: &Candidates,
    p: Palette,
) -> usize {
    let wide = ui.available_width() >= 620.0;
    // Reserve room for a possible vertical scrollbar and inter-cell spacing.
    let usable = (ui.available_width() - 20.0 - 4.0 * ui.spacing().item_spacing.x).max(0.0);
    let widths = [
        usable * 0.09,
        usable * 0.25,
        usable * 0.25,
        usable * 0.15,
        usable * 0.26,
    ];
    if wide {
        ui.horizontal(|ui| {
            for (width, name) in widths.into_iter().zip([
                "PROTO",
                "LOCAL ENDPOINT",
                "REMOTE ENDPOINT",
                "STATE",
                "DNS CANDIDATE",
            ]) {
                cell(ui, width, 22.0, name, p.muted, true);
            }
        });
    } else {
        label(
            ui,
            "TRANSPORT  /  LOCAL → REMOTE  /  STATE  /  DNS CANDIDATE",
            11.5,
            p.muted,
            true,
        );
    }
    let row_height = if wide { 26.0 } else { 49.0 };
    ScrollArea::vertical()
        .id_salt("network-connection-rows")
        .max_height(380.0)
        .auto_shrink([false, true])
        .show_rows(ui, row_height, visible.len(), |ui, range| {
            let laid_out = range.len();
            for i in range {
                let row = &sample.rows[visible[i]];
                let local = endpoint(&row.local_ip, row.local_port);
                let remote = peer(row);
                let state = row.state.as_deref().unwrap_or("Unknown");
                let dns = candidate_label(row, candidates);
                let proto = if row.protocol == "tcp" { "TCP" } else { "UDP" };
                if wide {
                    ui.horizontal(|ui| {
                        for (idx, value) in
                            [proto, local.as_str(), remote.as_str(), state, dns.as_str()]
                                .into_iter()
                                .enumerate()
                        {
                            cell(
                                ui,
                                widths[idx],
                                row_height,
                                value,
                                if idx == 0 { p.accent2 } else { p.text },
                                idx == 0,
                            );
                        }
                    });
                } else {
                    ui.allocate_ui_with_layout(
                        vec2(ui.available_width(), row_height),
                        Layout::top_down(Align::LEFT),
                        |ui| {
                            ui.add(
                                Label::new(
                                    RichText::new(format!("{proto}   {local}  →  {remote}"))
                                        .monospace()
                                        .size(12.5)
                                        .color(p.text),
                                )
                                .truncate()
                                .selectable(false),
                            );
                            ui.add(
                                Label::new(
                                    RichText::new(format!(
                                        "State: {state}  /  DNS candidate: {dns}"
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
            }
            laid_out
        })
        .inner
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(proto: &'static str, remote: Option<&str>, remote_port: Option<u16>) -> ConnectionRow {
        ConnectionRow {
            local_ip: "127.0.0.1".into(),
            local_port: 8080,
            remote_ip: remote.map(str::to_owned),
            remote_port,
            protocol: proto,
            state: (proto == "tcp").then(|| "ESTABLISHED".into()),
        }
    }

    fn synthetic(rows: Vec<ConnectionRow>) -> Arc<ConnectionSnapshot> {
        Arc::new(ConnectionSnapshot {
            observed_at_unix_ms: 123_456_789,
            rows,
        })
    }

    #[test]
    fn only_unique_tcp_remote_dns_is_a_candidate() {
        let index = candidate_index(vec![
            DomainEvidence {
                remote_ip: "192.0.2.1".into(),
                candidates: vec!["lab.test".into()],
                state: "unique-candidate",
            },
            DomainEvidence {
                remote_ip: "192.0.2.2".into(),
                candidates: vec!["a.test".into(), "b.test".into()],
                state: "ambiguous",
            },
        ]);
        let sample = synthetic(vec![
            row("tcp", Some("192.0.2.1"), Some(443)),
            row("tcp", Some("192.0.2.2"), Some(443)),
            row("udp", Some("192.0.2.1"), Some(53)),
            row("tcp", None, None),
        ]);
        assert_eq!(candidate_label(&sample.rows[0], &index), "lab.test");
        assert_eq!(candidate_label(&sample.rows[1], &index), "Ambiguous (2)");
        assert_eq!(candidate_label(&sample.rows[2], &index), "Unknown");
        assert_eq!(candidate_label(&sample.rows[3], &index), "Unknown");
        assert_eq!(peer(&sample.rows[2]), "Unknown (UDP)");
        assert_eq!(
            filter_rows(&sample, &index, Transport::Any, "LAB.TEST"),
            [0]
        );
        assert!(filter_rows(&sample, &index, Transport::Any, "a.test").is_empty());
        assert!(filter_rows(&sample, &index, Transport::Udp, "192.0.2.1").is_empty());
        assert_eq!(filter_rows(&sample, &index, Transport::Tcp, "443"), [0, 1]);
        assert_eq!(filter_rows(&sample, &index, Transport::Udp, ""), [2]);
    }

    #[test]
    fn pause_discards_in_flight_sample_and_preserves_no_overlap() {
        let mut state = NetworkState {
            running: true,
            ..Default::default()
        };
        let now = Instant::now();
        state.last_sample_activity = Some(now);
        let (send, receive) = mpsc::channel();
        state.pending = Some(Pending {
            receive,
            accept: true,
            is_sample: true,
        });
        state.pause();
        assert!(!state.running);
        assert!(!state.can_sample(now + SAMPLE_INTERVAL));
        send.send(Ok(WorkResult::Sample {
            snapshot: synthetic(vec![row("tcp", None, None)]),
            evidence: Ok(Vec::new()),
        }))
        .unwrap();
        state.poll();
        assert!(state.sample.is_none());
        assert!(state.pending.is_none());
        let finished = state.last_sample_activity.unwrap();
        assert!(finished >= now);
        assert!(!state.can_sample(finished + Duration::from_millis(1999)));
        assert!(state.can_sample(finished + SAMPLE_INTERVAL));
    }

    #[test]
    fn repeated_samples_replace_the_view_and_clear_drops_evidence() {
        let mut state = NetworkState::default();
        for count in [3usize, 1] {
            let (send, receive) = mpsc::channel();
            state.pending = Some(Pending {
                receive,
                accept: true,
                is_sample: true,
            });
            send.send(Ok(WorkResult::Sample {
                snapshot: synthetic((0..count).map(|_| row("tcp", None, None)).collect()),
                evidence: Ok(Vec::new()),
            }))
            .unwrap();
            state.poll();
            assert_eq!(state.sample.as_ref().unwrap().rows.len(), count);
            assert_eq!(state.tcp_count, count);
            assert_eq!(state.visible.len(), count);
        }
        state.dns = Some("synthetic".into());
        state.clear();
        assert!(state.sample.is_none() && state.dns.is_none());
        assert!(state.visible.is_empty() && state.candidates.is_empty());
        assert!(!state.running);
    }

    #[test]
    fn dense_and_compact_tables_virtualize_twenty_thousand_synthetic_rows() {
        let sample = synthetic(
            (0..20_000)
                .map(|_| row("tcp", Some("192.0.2.1"), Some(443)))
                .collect(),
        );
        let visible: Vec<_> = (0..sample.rows.len()).collect();
        let candidates = Candidates::new();
        let p = crate::theme::Theme::NetworkStudio.palette();
        for width in [340.0, 900.0] {
            let ctx = egui::Context::default();
            let mut laid_out = 0;
            let output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(width, 600.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    laid_out = laid_out.max(table(ui, &sample, &visible, &candidates, p));
                },
            );
            output.drop_without_applying_deltas();
            assert!(laid_out > 0 && laid_out <= 20, "laid out {laid_out} rows");
        }
        assert_eq!(endpoint("2001:db8::1", 443), "[2001:db8::1]:443");
    }
}
