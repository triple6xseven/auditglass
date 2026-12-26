//! Offline text workbench. Its input, baseline and derived text stay in
//! this session. There is deliberately no transport or target execution.

use crate::theme::Palette;
use auditglass::lab::{self, DiffKind, DiffRow, LabReport};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use eframe::egui::{
    self, Align, Color32, Event, Frame, Id, Label, Layout, OutputCommand, RichText, ScrollArea,
    Stroke, TextBuffer, TextEdit, Ui, text::CharIndex, vec2,
};
use std::{
    any::TypeId,
    ops::Range,
    time::{Duration, Instant},
};

const MAX_HTTP_BYTES: usize = 32 * 1024;
const MAX_SAMPLE_BYTES: usize = 4 * 1024;
const MAX_DIFF_ROWS: usize = 1024;
const MAX_PREVIEW_CHARS: usize = 256;
const SAMPLE_REQUEST: &str =
    "GET /demo HTTP/1.1\r\nHost: example.invalid\r\nAccept: text/plain\r\n\r\n";
const SAMPLE_RESPONSE: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";

// Unlike TextEdit's single-line character limit, this bound applies to
// multiline UTF-8 insertions, including paste and IME. Over-limit inserts
// are refused rather than silently truncating the new text.
#[derive(Default)]
struct BoundedText<const MAX: usize> {
    value: String,
    limit_reached: bool,
}

impl<const MAX: usize> TextBuffer for BoundedText<MAX> {
    fn is_mutable(&self) -> bool {
        true
    }

    fn as_str(&self) -> &str {
        &self.value
    }

    fn insert_text(&mut self, value: &str, position: CharIndex) -> usize {
        if value.len() > MAX.saturating_sub(self.value.len()) {
            self.limit_reached = true;
            return 0;
        }
        <String as TextBuffer>::insert_text(&mut self.value, value, position)
    }

    fn delete_char_range(&mut self, range: Range<CharIndex>) {
        <String as TextBuffer>::delete_char_range(&mut self.value, range);
    }

    fn type_id(&self) -> TypeId {
        TypeId::of::<Self>()
    }
}

#[derive(Default)]
pub struct LabState {
    request: BoundedText<MAX_HTTP_BYTES>,
    response: BoundedText<MAX_HTTP_BYTES>,
    baseline: Option<String>,
    inspected: Option<(LabReport, Duration)>,
    compared: Option<(Vec<DiffRow>, Duration)>,
    sample: BoundedText<MAX_SAMPLE_BYTES>,
    encoded: Option<EncodingResult>,
    notice: Option<Notice>,
}

struct Notice {
    area: Area,
    text: &'static str,
    error: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Area {
    General,
    Inspection,
    Comparison,
    Encoding,
}

struct EncodingResult {
    name: &'static str,
    bytes: usize,
    display: String,
}

#[derive(Clone, Copy)]
enum Transform {
    PercentEncode,
    PercentDecode,
    Base64Encode,
    Base64Decode,
}

impl Transform {
    fn name(self) -> &'static str {
        match self {
            Self::PercentEncode => "Percent encode",
            Self::PercentDecode => "Percent decode",
            Self::Base64Encode => "Base64 encode",
            Self::Base64Decode => "Base64 decode",
        }
    }
}

impl LabState {
    fn notice(&mut self, area: Area, text: &'static str, error: bool) {
        self.notice = Some(Notice { area, text, error });
    }

    fn clear_notice(&mut self, areas: &[Area]) {
        if self
            .notice
            .as_ref()
            .is_some_and(|notice| areas.contains(&notice.area))
        {
            self.notice = None;
        }
    }

    fn clear(&mut self) {
        *self = Self::default();
        self.notice(
            Area::General,
            "Cleared editor text, baseline, results and sample.",
            false,
        );
    }

    fn fixture(&mut self) {
        *self = Self::default();
        self.request.value = SAMPLE_REQUEST.to_owned();
        self.response.value = SAMPLE_RESPONSE.to_owned();
        self.notice(
            Area::General,
            "Synthetic local fixture loaded. No request was sent.",
            false,
        );
    }

    fn request_changed(&mut self) {
        self.inspected = None;
        self.clear_notice(&[Area::Inspection]);
    }

    fn response_changed(&mut self) {
        self.inspected = None;
        self.compared = None;
        self.clear_notice(&[Area::Inspection, Area::Comparison]);
    }

    fn inspect(&mut self) {
        self.inspected = None;
        let started = Instant::now();
        match lab::inspect(self.request.as_str(), self.response.as_str()) {
            Ok(report) => {
                self.inspected = Some((report, started.elapsed()));
                self.notice(Area::Inspection, "Local inspection completed.", false);
            }
            Err(message) => self.notice(Area::Inspection, message, true),
        }
    }

    fn capture_baseline(&mut self) {
        if self.response.as_str().is_empty() {
            self.notice(
                Area::Comparison,
                "Enter response text before capturing a baseline.",
                true,
            );
            return;
        }
        self.baseline = Some(self.response.as_str().to_owned());
        self.compared = None;
        self.notice(
            Area::Comparison,
            "Baseline response captured in memory. Edit the response to compare.",
            false,
        );
    }

    fn compare(&mut self) {
        self.compared = None;
        let Some(baseline) = self.baseline.as_deref() else {
            self.notice(Area::Comparison, "Capture a baseline response first.", true);
            return;
        };
        let started = Instant::now();
        match lab::diff(baseline, self.response.as_str()) {
            Ok(rows) => {
                self.compared = Some((rows, started.elapsed()));
                self.notice(Area::Comparison, "Local text comparison completed.", false);
            }
            Err(message) => self.notice(Area::Comparison, message, true),
        }
    }

    fn transform(&mut self, transform: Transform) {
        self.encoded = None;
        match transform_text(transform, self.sample.as_str()) {
            Ok(value) => {
                let bytes = value.len();
                let mut display = String::new();
                for ch in value.chars() {
                    visible_char(&mut display, ch);
                }
                self.encoded = Some(EncodingResult {
                    name: transform.name(),
                    bytes,
                    display,
                });
                self.notice(
                    Area::Encoding,
                    "Local text transformation completed.",
                    false,
                );
            }
            Err(message) => self.notice(Area::Encoding, message, true),
        }
    }
}

fn hex_digit(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn transform_text(transform: Transform, sample: &str) -> Result<String, &'static str> {
    if sample.len() > MAX_SAMPLE_BYTES {
        return Err("Sample exceeds the 4096-byte limit.");
    }
    match transform {
        Transform::PercentEncode => {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            let mut out = String::with_capacity(sample.len().saturating_mul(3));
            for byte in sample.bytes() {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                    out.push(char::from(byte));
                } else {
                    out.push('%');
                    out.push(char::from(HEX[usize::from(byte >> 4)]));
                    out.push(char::from(HEX[usize::from(byte & 0x0f)]));
                }
            }
            Ok(out)
        }
        Transform::PercentDecode => {
            let mut out = Vec::with_capacity(sample.len());
            let mut bytes = sample.bytes();
            while let Some(byte) = bytes.next() {
                if byte == b'%' {
                    let high = bytes.next().and_then(hex_digit);
                    let low = bytes.next().and_then(hex_digit);
                    let (Some(high), Some(low)) = (high, low) else {
                        return Err(
                            "Invalid percent escape; specify exactly two hexadecimal digits.",
                        );
                    };
                    out.push((high << 4) | low);
                } else {
                    // This is URI-component decoding, not form decoding.
                    // A literal '+' is not converted into a space.
                    out.push(byte);
                }
            }
            String::from_utf8(out).map_err(|_| "Decoded sample is not valid UTF-8 text.")
        }
        Transform::Base64Encode => Ok(STANDARD.encode(sample.as_bytes())),
        Transform::Base64Decode => {
            let bytes = STANDARD
                .decode(sample.as_bytes())
                .map_err(|_| "Expected canonical, padded standard Base64 text.")?;
            // Explicit round-trip check ensures accepted representations stay
            // canonical regardless of a future decoder configuration change.
            if STANDARD.encode(&bytes) != sample {
                return Err("Expected canonical, padded standard Base64 text.");
            }
            String::from_utf8(bytes).map_err(|_| "Decoded sample is not valid UTF-8 text.")
        }
    }
}

fn label(ui: &mut Ui, value: impl Into<String>, size: f32, color: Color32, strong: bool) {
    let text = RichText::new(value).size(size).color(color);
    ui.add(
        Label::new(if strong { text.strong() } else { text })
            .wrap()
            .selectable(false),
    );
}

fn panel(ui: &mut Ui, p: Palette, contents: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.line))
        .inner_margin(13)
        .corner_radius(10)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width().max(0.0));
            contents(ui);
        });
}

fn heading(ui: &mut Ui, name: &str, p: Palette) {
    label(ui, name, 19.0, p.text, true);
}

fn show_notice(ui: &mut Ui, state: &LabState, area: Area, p: Palette) {
    if let Some(notice) = state.notice.as_ref().filter(|notice| notice.area == area) {
        label(
            ui,
            notice.text,
            13.0,
            if notice.error {
                Color32::from_rgb(248, 145, 145)
            } else {
                p.accent2
            },
            true,
        );
    }
}

fn clear_editor_history(ctx: &egui::Context, ids: &[Id]) {
    // Drop egui's cursor and undo snapshots as well as the application data.
    // This releases the session state, not a guarantee of OS memory erasure.
    ctx.data_mut(|data| {
        for id in ids {
            data.remove::<egui::text_edit::TextEditState>(*id);
        }
    });
    ctx.memory_mut(|memory| {
        for id in ids {
            memory.surrender_focus(*id);
        }
    });
}

fn editor<const MAX: usize>(
    ui: &mut Ui,
    title: &str,
    value: &mut BoundedText<MAX>,
    id: Id,
    height: f32,
    p: Palette,
) -> bool {
    label(ui, title, 13.0, p.accent2, true);
    label(
        ui,
        format!("{} / {} UTF-8 bytes", value.as_str().len(), MAX),
        12.0,
        p.muted,
        false,
    );
    value.limit_reached = false;
    let changed = ScrollArea::vertical()
        .id_salt(id.with("scroll"))
        .max_height(height)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add(
                TextEdit::multiline(value)
                    .id(id)
                    .code_editor()
                    .desired_width(ui.available_width())
                    .desired_rows(6),
            )
            .changed()
        })
        .inner;
    if value.limit_reached {
        label(
            ui,
            "Input limit reached; new text was refused.",
            13.0,
            Color32::from_rgb(248, 145, 145),
            false,
        );
    }
    changed
}

/// Render only local text inputs and explicitly triggered local computations.
pub fn show(ui: &mut Ui, state: &mut LabState, palette: Palette) {
    let p = palette;
    let edit_ids = [
        ui.make_persistent_id("ag-lab-request"),
        ui.make_persistent_id("ag-lab-response"),
        ui.make_persistent_id("ag-lab-sample"),
    ];
    let previous_command_count = ui.ctx().output(|o| o.commands.len());
    // In addition to not having copy buttons, keep keyboard cut/copy from
    // exporting raw editor text. Paste and normal editing remain available.
    if ui
        .ctx()
        .memory(|m| m.focused().is_some_and(|id| edit_ids.contains(&id)))
    {
        ui.ctx().input_mut(|input| {
            input
                .events
                .retain(|e| !matches!(e, Event::Copy | Event::Cut))
        });
    }

    label(ui, "DEVELOPER TOOLS  /  LOCAL ONLY", 12.0, p.accent2, true);
    label(ui, "Offline HTTP editor", 26.0, p.text, true);
    label(
        ui,
        "Inspect manually supplied HTTP request and response text. The editor never sends a request or resolves a host.",
        14.0,
        p.muted,
        false,
    );
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        if ui.button("Load synthetic fixture").clicked() {
            state.fixture();
            clear_editor_history(ui.ctx(), &edit_ids);
        }
        if ui.button("Clear all text").clicked() {
            state.clear();
            clear_editor_history(ui.ctx(), &edit_ids);
        }
    });
    show_notice(ui, state, Area::General, p);
    let mut request_changed = false;
    let mut response_changed = false;
    if ui.available_width() >= 710.0 {
        ui.columns(2, |cols| {
            panel(&mut cols[0], p, |ui| {
                request_changed = editor(
                    ui,
                    "REQUEST TEXT",
                    &mut state.request,
                    edit_ids[0],
                    208.0,
                    p,
                );
            });
            panel(&mut cols[1], p, |ui| {
                response_changed = editor(
                    ui,
                    "RESPONSE TEXT",
                    &mut state.response,
                    edit_ids[1],
                    208.0,
                    p,
                );
            });
        });
    } else {
        panel(ui, p, |ui| {
            request_changed = editor(
                ui,
                "REQUEST TEXT",
                &mut state.request,
                edit_ids[0],
                190.0,
                p,
            );
        });
        panel(ui, p, |ui| {
            response_changed = editor(
                ui,
                "RESPONSE TEXT",
                &mut state.response,
                edit_ids[1],
                190.0,
                p,
            );
        });
    }
    if request_changed {
        state.request_changed();
    }
    if response_changed {
        state.response_changed();
    }
    label(
        ui,
        "Session only. Do not paste credentials or live secrets. Clipboard output and raw export are disabled in this lab.",
        12.0,
        p.muted,
        false,
    );

    ui.add_space(10.0);
    analysis_panel(ui, state, p);
    ui.add_space(10.0);
    comparison_panel(ui, state, p);
    ui.add_space(10.0);
    encoding_panel(ui, state, p, edit_ids[2]);
    // On Linux, egui can emit a primary-selection clipboard command without
    // Ctrl+C. Discard newly emitted clipboard output from this view only.
    discard_clipboard_output(ui.ctx(), previous_command_count);
}

fn discard_clipboard_output(ctx: &egui::Context, previous_command_count: usize) {
    ctx.output_mut(|output| {
        let mut i = previous_command_count.min(output.commands.len());
        while i < output.commands.len() {
            if matches!(
                output.commands[i],
                OutputCommand::CopyText(_) | OutputCommand::TextSelectionSettled(_)
            ) {
                output.commands.remove(i);
            } else {
                i += 1;
            }
        }
    });
}

fn analysis_panel(ui: &mut Ui, state: &mut LabState, p: Palette) {
    panel(ui, p, |ui| {
        heading(ui, "Inspection", p);
        if ui.button("Inspect locally").clicked() {
            state.inspect();
        }
        show_notice(ui, state, Area::Inspection, p);
        let Some((report, elapsed)) = &state.inspected else {
            label(
                ui,
                "Choose Inspect locally to parse the current text. Editing clears an earlier result.",
                13.0,
                p.muted,
                false,
            );
            return;
        };
        ui.horizontal_wrapped(|ui| {
            label(
                ui,
                format!(
                    "Request: {} headers  /  {} body bytes",
                    report.request_headers, report.request_body_bytes
                ),
                14.0,
                p.text,
                true,
            );
            label(
                ui,
                format!(
                    "Response: HTTP {}  /  {} headers  /  {} body bytes",
                    report.response_status, report.response_headers, report.response_body_bytes
                ),
                14.0,
                p.text,
                true,
            );
        });
        label(
            ui,
            format!(
                "Local parsing and analysis: {:.3} ms (CPU-side elapsed time, not network latency)",
                elapsed.as_secs_f64() * 1000.0
            ),
            12.0,
            p.muted,
            false,
        );
        ui.separator();
        label(
            ui,
            format!(
                "{} observation(s)  /  {} warning(s)",
                report.observations.len(),
                report.warnings.len()
            ),
            14.0,
            p.accent2,
            true,
        );
        for warning in &report.warnings {
            label(ui, *warning, 13.0, Color32::from_rgb(240, 189, 102), false);
        }
        for observation in &report.observations {
            label(
                ui,
                format!("{}  /  {}", observation.severity, observation.id),
                12.0,
                p.muted,
                true,
            );
            label(ui, observation.title, 15.0, p.text, true);
            label(ui, observation.detail.as_str(), 13.0, p.text, false);
            ui.add_space(5.0);
        }
        if report.observations.is_empty() {
            label(
                ui,
                "No observations from the applied checks. This is not proof of security.",
                13.0,
                p.muted,
                false,
            );
        }
    });
}

fn comparison_panel(ui: &mut Ui, state: &mut LabState, p: Palette) {
    panel(ui, p, |ui| {
        heading(ui, "Response comparison", p);
        ui.horizontal_wrapped(|ui| {
            if ui.button("Capture baseline response").clicked() {
                state.capture_baseline();
            }
            if ui
                .add_enabled(
                    state.baseline.is_some(),
                    egui::Button::new("Compare selected response"),
                )
                .clicked()
            {
                state.compare();
            }
        });
        show_notice(ui, state, Area::Comparison, p);
        if let Some(base) = &state.baseline {
            label(
                ui,
                format!(
                    "Baseline stored in memory: {} bytes. Comparing against current response text.",
                    base.len()
                ),
                13.0,
                p.muted,
                false,
            );
        } else {
            label(
                ui,
                "Capture a baseline, edit the response above, then compare the texts.",
                13.0,
                p.muted,
                false,
            );
        }
        if let Some((rows, elapsed)) = &state.compared {
            let displayed = rows.len().min(MAX_DIFF_ROWS);
            label(
                ui,
                format!(
                    "{} diff rows  /  {:.3} ms local CPU-side elapsed",
                    rows.len(),
                    elapsed.as_secs_f64() * 1000.0
                ),
                13.0,
                p.accent2,
                true,
            );
            if displayed < rows.len() {
                label(
                    ui,
                    format!(
                        "First {displayed} rows shown. Use a smaller comparison to review all rows."
                    ),
                    12.0,
                    p.muted,
                    false,
                );
            }
            label(
                ui,
                "OLD       NEW       CHANGE  (control characters escaped; long rows previewed)",
                12.0,
                p.muted,
                true,
            );
            diff_viewport(ui, &rows[..displayed], p);
            label(
                ui,
                "Text differences are not evidence of exploitation or remediation.",
                12.0,
                p.muted,
                false,
            );
        }
    });
}

fn visible_char(out: &mut String, ch: char) {
    if ch.is_control()
        || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    {
        out.extend(ch.escape_default());
    } else {
        out.push(ch);
    }
}

fn diff_preview(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars();
    for ch in chars.by_ref().take(MAX_PREVIEW_CHARS) {
        visible_char(&mut out, ch);
    }
    if chars.next().is_some() {
        out.push('…');
    }
    out
}

fn line_number(value: Option<usize>) -> String {
    value.map_or_else(|| "-".into(), |n| n.to_string())
}

fn diff_viewport(ui: &mut Ui, rows: &[DiffRow], p: Palette) -> usize {
    ScrollArea::vertical()
        .id_salt("ag-lab-diff-rows")
        .max_height(280.0)
        .auto_shrink([false, true])
        .show_rows(ui, 24.0, rows.len(), |ui, visible| {
            let laid_out = visible.len();
            for i in visible {
                let row = &rows[i];
                let (marker, color) = match row.kind {
                    DiffKind::Equal => ("=", p.muted),
                    DiffKind::Removed => ("-", Color32::from_rgb(248, 145, 145)),
                    DiffKind::Added => ("+", p.accent2),
                };
                ui.allocate_ui_with_layout(
                    vec2(ui.available_width(), 24.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        for column in [line_number(row.old_line), line_number(row.new_line)] {
                            ui.add_sized(
                                [34.0, 20.0],
                                Label::new(
                                    RichText::new(column).monospace().size(12.0).color(p.muted),
                                )
                                .truncate()
                                .selectable(false),
                            );
                        }
                        ui.add(
                            Label::new(RichText::new(marker).monospace().strong().color(color))
                                .selectable(false),
                        );
                        ui.add(
                            Label::new(
                                RichText::new(diff_preview(&row.text))
                                    .monospace()
                                    .size(13.0)
                                    .color(p.text),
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

fn encoding_panel(ui: &mut Ui, state: &mut LabState, p: Palette, sample_id: Id) {
    panel(ui, p, |ui| {
        heading(ui, "Bytes & encoding", p);
        label(
            ui,
            "Transform a separate UTF-8 sample locally. Percent encoding uses URI components; '+' stays literal on decode. Base64 uses the padded standard alphabet.",
            13.0,
            p.muted,
            false,
        );
        if editor(ui, "TEXT SAMPLE", &mut state.sample, sample_id, 120.0, p) {
            state.encoded = None;
            state.clear_notice(&[Area::Encoding]);
        }
        ui.horizontal_wrapped(|ui| {
            for transform in [
                Transform::PercentEncode,
                Transform::PercentDecode,
                Transform::Base64Encode,
                Transform::Base64Decode,
            ] {
                if ui.button(transform.name()).clicked() {
                    state.transform(transform);
                }
            }
        });
        show_notice(ui, state, Area::Encoding, p);
        if let Some(result) = &state.encoded {
            label(
                ui,
                format!("{}  /  {} UTF-8 bytes", result.name, result.bytes),
                13.0,
                p.accent2,
                true,
            );
            ScrollArea::vertical()
                .id_salt("ag-lab-transform-output")
                .max_height(160.0)
                .show(ui, |ui| {
                    ui.add(
                        Label::new(
                            RichText::new(result.display.as_str())
                                .monospace()
                                .size(13.0)
                                .color(p.text),
                        )
                        .wrap()
                        .selectable(false),
                    );
                });
            label(
                ui,
                "Control characters are shown escaped. Result remains in this workspace; it is not inserted into a request.",
                12.0,
                p.muted,
                false,
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transforms_are_strict_and_bounded() {
        let sample = "Hello + α/~";
        let percent = transform_text(Transform::PercentEncode, sample).unwrap();
        assert_eq!(percent, "Hello%20%2B%20%CE%B1%2F~");
        assert_eq!(
            transform_text(Transform::PercentDecode, &percent).unwrap(),
            sample
        );
        assert_eq!(
            transform_text(Transform::PercentDecode, "a+b").unwrap(),
            "a+b"
        );
        for malformed in ["%", "%A", "%GG", "%FF"] {
            assert!(transform_text(Transform::PercentDecode, malformed).is_err());
        }
        let base64 = transform_text(Transform::Base64Encode, "f").unwrap();
        assert_eq!(base64, "Zg==");
        assert_eq!(
            transform_text(Transform::Base64Decode, &base64).unwrap(),
            "f"
        );
        for malformed in ["Zg", "Zg==\n", "Zh==", "/w=="] {
            assert!(transform_text(Transform::Base64Decode, malformed).is_err());
        }
        assert!(
            transform_text(Transform::Base64Encode, &"a".repeat(MAX_SAMPLE_BYTES + 1)).is_err()
        );
        assert_eq!(
            transform_text(Transform::PercentEncode, &" ".repeat(MAX_SAMPLE_BYTES))
                .unwrap()
                .len(),
            MAX_SAMPLE_BYTES * 3
        );
    }

    #[test]
    fn multiline_buffer_refuses_overlimit_unicode_insertions() {
        let mut input = BoundedText::<4>::default();
        assert_eq!(input.insert_text("aβ", CharIndex(0)), 2);
        assert_eq!(input.insert_text("γ", CharIndex(2)), 0);
        assert!(input.limit_reached);
        assert_eq!(input.as_str(), "aβ");
        assert_eq!(input.insert_text("\n", CharIndex(2)), 1);
        assert_eq!(input.as_str().len(), 4);
    }

    #[test]
    fn fixture_analysis_diff_invalidation_and_clear() {
        let mut state = LabState::default();
        state.fixture();
        state.inspect();
        assert!(
            state.inspected.is_some(),
            "fixture must be accepted by core"
        );
        state.capture_baseline();
        assert_eq!(state.baseline.as_deref(), Some(SAMPLE_RESPONSE));
        state.response.value = SAMPLE_RESPONSE.replace("hello", "world");
        state.response_changed();
        assert!(state.inspected.is_none());
        state.compare();
        assert!(
            state
                .compared
                .as_ref()
                .is_some_and(|(rows, _)| !rows.is_empty())
        );
        state.sample.value = "text".to_owned();
        state.transform(Transform::Base64Encode);
        assert!(state.encoded.is_some());
        state.clear();
        assert!(
            state.request.as_str().is_empty()
                && state.response.as_str().is_empty()
                && state.sample.as_str().is_empty()
        );
        assert!(
            state.baseline.is_none()
                && state.inspected.is_none()
                && state.compared.is_none()
                && state.encoded.is_none()
        );
    }

    #[test]
    fn diff_previews_escape_controls_and_bound_long_rows() {
        assert_eq!(diff_preview("a\t\r\n\u{202e}b"), "a\\t\\r\\n\\u{202e}b");
        assert_eq!(
            diff_preview(&"é".repeat(MAX_PREVIEW_CHARS + 1))
                .chars()
                .count(),
            MAX_PREVIEW_CHARS + 1
        );
    }

    #[test]
    fn diff_rows_are_virtualized_in_a_real_egui_frame() {
        let rows: Vec<_> = (0..MAX_DIFF_ROWS)
            .map(|index| DiffRow {
                kind: DiffKind::Equal,
                old_line: Some(index + 1),
                new_line: Some(index + 1),
                text: "synthetic row\n".into(),
            })
            .collect();
        let ctx = egui::Context::default();
        let p = crate::theme::Theme::NetworkStudio.palette();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                vec2(760.0, 480.0),
            )),
            ..Default::default()
        };
        let mut laid_out = 0usize;
        let output = ctx.run_ui(input, |ui| {
            laid_out = laid_out.max(diff_viewport(ui, &rows, p));
        });
        output.drop_without_applying_deltas();
        assert!(laid_out > 0 && laid_out <= 20, "laid out {laid_out} rows");
    }

    #[test]
    fn primary_selection_and_copy_commands_from_lab_are_removed() {
        let ctx = egui::Context::default();
        ctx.output_mut(|output| {
            output
                .commands
                .push(OutputCommand::CopyText("earlier command".into()));
            output
                .commands
                .push(OutputCommand::CopyText("local raw".into()));
            output
                .commands
                .push(OutputCommand::TextSelectionSettled("local raw".into()));
        });
        discard_clipboard_output(&ctx, 1);
        ctx.output(|output| {
            assert_eq!(output.commands.len(), 1);
            assert!(matches!(&output.commands[0], OutputCommand::CopyText(text) if text == "earlier command"));
        });
    }
}
