//! Local desktop color system, inspired by the established Network Studio /
//! Glass / Graphite Pulse / Alienwave palettes. No assets, shaders, timers or
//! custom widget plugin: native egui widgets keep their keyboard/accessibility
//! behavior and only receive new visual tokens.

use eframe::egui::{self, Color32, CornerRadius, FontId, Margin, Stroke, TextStyle, Vec2};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Theme {
    #[default]
    NetworkStudio,
    Glass,
    GraphitePulse,
    Alienwave,
}

pub const ALL: [Theme; 4] = [
    Theme::NetworkStudio,
    Theme::Glass,
    Theme::GraphitePulse,
    Theme::Alienwave,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub background: Color32,
    pub card: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub accent2: Color32,
    pub line: Color32,
    /// Text/icon color for a deliberately accent-filled primary action.
    pub on_accent: Color32,
}

// Explicit 24-bit sRGB tokens shared by the custom layout and native controls.
// The eight roles preserve the palette's distinctive hue without forcing
// low-contrast labels or bright surfaces into the work area.
const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

const fn palette(colors: [u32; 8]) -> Palette {
    Palette {
        background: rgb(colors[0]),
        card: rgb(colors[1]),
        text: rgb(colors[2]),
        muted: rgb(colors[3]),
        accent: rgb(colors[4]),
        accent2: rgb(colors[5]),
        line: rgb(colors[6]),
        on_accent: rgb(colors[7]),
    }
}

impl Theme {
    pub const ALL: [Self; 4] = ALL;

    pub const fn name(self) -> &'static str {
        match self {
            Self::NetworkStudio => "Network Studio",
            Self::Glass => "Glass",
            Self::GraphitePulse => "Graphite Pulse",
            Self::Alienwave => "Alienwave",
        }
    }

    pub const fn palette(self) -> Palette {
        match self {
            Self::NetworkStudio => palette([
                0x0C121C, 0x151F2D, 0xE6EDF6, 0x9BAEC5, 0x65B5F5, 0x7BD7C4, 0x243449, 0x081421,
            ]),
            Self::Glass => palette([
                0x111725, 0x1E283B, 0xF4F7FF, 0xBBCCE5, 0xA4BCFA, 0x91D9CD, 0x34415B, 0x131B32,
            ]),
            Self::GraphitePulse => palette([
                0x14141C, 0x20202A, 0xF1EFFA, 0xC4BDD2, 0xBDF478, 0xAC97EB, 0x3A364B, 0x171D11,
            ]),
            Self::Alienwave => palette([
                0x0B1119, 0x151F29, 0xE4F6FF, 0x91A8BB, 0x61D5E8, 0x99A7D2, 0x273947, 0x071820,
            ]),
        }
    }

    /// Apply on startup and on the actual theme change, not every frame.
    /// Keep a forced dark theme to prevent operating-system theme changes from
    /// selecting egui's unrelated light style while this palette is active.
    pub fn apply(self, ctx: &egui::Context) {
        ctx.set_theme(egui::Theme::Dark);
        ctx.set_style_of(egui::Theme::Dark, self.style());
    }

    fn style(self) -> egui::Style {
        let p = self.palette();
        let normal = mix(p.card, p.accent, 5);
        let hover = mix(p.card, p.accent, 10);
        let active = mix(p.card, p.accent, 16);
        let selected = mix(p.card, p.accent, 20);

        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = p.background;
        visuals.window_fill = p.card;
        visuals.faint_bg_color = mix(p.background, p.card, 55);
        visuals.extreme_bg_color = p.background;
        visuals.text_edit_bg_color = Some(p.background);
        // Keep per-state foreground colors intact; a global text override
        // would wash out selected rows and some widget states.
        visuals.override_text_color = None;
        visuals.weak_text_color = Some(p.muted);
        visuals.hyperlink_color = p.accent;
        visuals.warn_fg_color = rgb(0xFFCB78);
        visuals.error_fg_color = rgb(0xFF949E);
        visuals.selection.bg_fill = selected;
        // Egui 0.38 uses this stroke for both selected text AND a focused
        // TextEdit frame. A dark primary-button foreground would make that
        // frame invisible. Use an accent on a darker tinted selection instead.
        visuals.selection.stroke = Stroke::new(2.0, p.accent);
        visuals.text_cursor.stroke = Stroke::new(2.0, p.accent);
        // An always-visible caret avoids idle repaint solely for caret blink.
        visuals.text_cursor.blink = false;
        visuals.code.bg_color = p.background;
        visuals.code.stroke = Stroke::new(1.0, p.line);
        visuals.code.text_color = Some(p.text);
        visuals.code.corner_radius = CornerRadius::same(4);
        visuals.window_corner_radius = CornerRadius::same(10);
        visuals.menu_corner_radius = CornerRadius::same(8);
        visuals.window_stroke = Stroke::new(1.0, p.line);
        visuals.window_shadow = egui::Shadow::NONE;
        visuals.popup_shadow = egui::Shadow::NONE;
        visuals.grid.stripe_fill = Some(visuals.faint_bg_color);
        visuals.table.header_fill = p.card;
        visuals.table.stripe_fill = Some(visuals.faint_bg_color);
        visuals.table.hovered_row_fill = Some(hover);
        visuals.table.selected_row_fill = Some(selected);
        visuals.table.outer_stroke = Stroke::new(1.0, p.line);
        visuals.table.header_stroke = Stroke::new(1.0, p.line);
        visuals.table.corner_radius = CornerRadius::same(6);

        let set = |w: &mut egui::style::WidgetVisuals, fill, border: Stroke, foreground| {
            w.bg_fill = fill;
            w.weak_bg_fill = fill;
            w.bg_stroke = border;
            w.fg_stroke = Stroke::new(1.5, foreground);
            w.corner_radius = CornerRadius::same(6);
            // Do not change widget dimensions when hovering or using keyboard focus.
            w.expansion = 0.0;
        };
        set(
            &mut visuals.widgets.noninteractive,
            p.card,
            Stroke::new(1.0, p.line),
            p.text,
        );
        set(
            &mut visuals.widgets.inactive,
            normal,
            Stroke::new(1.0, p.line),
            p.text,
        );
        set(
            &mut visuals.widgets.hovered,
            hover,
            Stroke::new(1.0, p.accent2),
            p.text,
        );
        set(
            &mut visuals.widgets.active,
            active,
            Stroke::new(2.0, p.accent),
            p.text,
        );
        set(
            &mut visuals.widgets.open,
            hover,
            Stroke::new(1.0, p.accent2),
            p.text,
        );

        let mut style = egui::Style {
            visuals,
            animation_time: 0.0,
            ..Default::default()
        };
        style.spacing.item_spacing = Vec2::new(10.0, 8.0);
        style.spacing.button_padding = Vec2::new(12.0, 6.0);
        style.spacing.interact_size = Vec2::new(40.0, 32.0);
        style.spacing.window_margin = Margin::same(14);
        style.spacing.menu_margin = Margin::same(10);
        style.spacing.icon_width = 16.0;
        style.spacing.icon_width_inner = 10.0;
        style.spacing.icon_spacing = 6.0;
        // Fonts scale with the platform's DPI and egui's normal zoom.
        // Leave widths/layout to the application, not fixed-window themes.
        style.text_styles = [
            (TextStyle::Small, FontId::proportional(12.0)),
            (TextStyle::Body, FontId::proportional(15.0)),
            (TextStyle::Button, FontId::proportional(15.0)),
            (TextStyle::Heading, FontId::proportional(22.0)),
            (TextStyle::Monospace, FontId::monospace(14.0)),
        ]
        .into();
        style
    }
}

/// Mix opaque colors in byte-space so each derived widget state is stable
/// across platforms. The chosen blend weights are tested for readability.
fn mix(base: Color32, accent: Color32, percent: u8) -> Color32 {
    let n = u16::from(percent);
    let channel = |a: u8, b: u8| ((u16::from(a) * (100 - n) + u16::from(b) * n + 50) / 100) as u8;
    Color32::from_rgb(
        channel(base.r(), accent.r()),
        channel(base.g(), accent.g()),
        channel(base.b(), accent.b()),
    )
}

/// Standard raised workbench surface. This only provides paint and padding;
/// the caller chooses content width and scrolling/resizing behavior.
pub fn card(p: Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.line))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luminance(c: Color32) -> f64 {
        let channel = |v: u8| {
            let v = f64::from(v) / 255.0;
            if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(c.r()) + 0.7152 * channel(c.g()) + 0.0722 * channel(c.b())
    }

    fn contrast(a: Color32, b: Color32) -> f64 {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn four_exact_palettes_and_default() {
        assert_eq!(Theme::ALL, ALL);
        assert_eq!(Theme::default(), Theme::NetworkStudio);
        assert_eq!(Theme::NetworkStudio.palette().background, rgb(0x0C121C));
        assert_eq!(Theme::Glass.palette().accent, rgb(0xA4BCFA));
        assert_eq!(Theme::GraphitePulse.palette().accent, rgb(0xBDF478));
        assert_eq!(Theme::Alienwave.palette().accent, rgb(0x61D5E8));
        for (i, theme) in ALL.into_iter().enumerate() {
            assert!(ALL[..i].iter().all(|other| other.name() != theme.name()));
            assert!(
                ALL[..i]
                    .iter()
                    .all(|other| other.palette() != theme.palette())
            );
        }
    }

    #[test]
    fn readable_text_and_keyboard_focus_in_every_theme() {
        for theme in ALL {
            let p = theme.palette();
            let style = theme.style();
            let v = &style.visuals;
            for (fg, bg) in [
                (p.text, p.background),
                (p.text, p.card),
                (p.muted, p.background),
                (p.muted, p.card),
                (p.accent, p.card),
                (p.accent2, p.card),
                (p.on_accent, p.accent),
                (v.warn_fg_color, p.card),
                (v.error_fg_color, p.card),
                (v.selection.stroke.color, v.selection.bg_fill),
            ] {
                assert!(
                    contrast(fg, bg) >= 4.5,
                    "{}: {:.2}",
                    theme.name(),
                    contrast(fg, bg)
                );
            }
            for w in [
                v.widgets.inactive,
                v.widgets.hovered,
                v.widgets.active,
                v.widgets.open,
            ] {
                assert!(contrast(w.fg_stroke.color, w.bg_fill) >= 4.5);
                assert_eq!(w.expansion, 0.0);
            }
            assert!(v.widgets.active.bg_stroke.width >= 2.0);
            assert!(contrast(v.widgets.active.bg_stroke.color, v.widgets.active.bg_fill) >= 3.0);
            assert_ne!(
                v.widgets.active.bg_stroke.color,
                v.widgets.inactive.bg_stroke.color
            );
            assert!(contrast(v.selection.stroke.color, v.text_edit_bg_color()) >= 3.0);
        }
    }

    #[test]
    fn native_focus_paints_accent_outline_without_pointer_hover() {
        fn outlines(shape: &egui::Shape, color: Color32) -> usize {
            match shape {
                egui::Shape::Rect(rect)
                    if rect.stroke.color == color && rect.stroke.width >= 1.9 =>
                {
                    1
                }
                egui::Shape::Vec(children) => children.iter().map(|s| outlines(s, color)).sum(),
                _ => 0,
            }
        }

        for theme in ALL {
            let ctx = egui::Context::default();
            theme.apply(&ctx);
            let mut value = String::from("local");
            for activate_edit in [false, true] {
                // Both controls are real egui widgets. Request keyboard focus
                // through a Response and prove the next headless frame paints
                // a visible accent outline, not only that a style field is set.
                let initial = ctx.run_ui(Default::default(), |ui| {
                    let button = ui.button("Audit");
                    let edit = ui.text_edit_singleline(&mut value);
                    if activate_edit {
                        edit.request_focus();
                    } else {
                        button.request_focus();
                    }
                });
                initial.drop_without_applying_deltas();
                let rendered = ctx.run_ui(Default::default(), |ui| {
                    let button = ui.button("Audit");
                    let edit = ui.text_edit_singleline(&mut value);
                    assert_eq!(button.has_focus(), !activate_edit);
                    assert_eq!(edit.has_focus(), activate_edit);
                });
                assert!(
                    rendered
                        .shapes
                        .iter()
                        .any(|shape| { outlines(&shape.shape, theme.palette().accent) >= 1 }),
                    "{}: no accent focus outline",
                    theme.name()
                );
                rendered.drop_without_applying_deltas();
            }
        }
    }

    #[test]
    fn applies_to_context_without_animation_or_fixed_dimensions() {
        let ctx = egui::Context::default();
        for theme in ALL {
            let p = theme.palette();
            theme.apply(&ctx);
            let style = ctx.global_style();
            assert_eq!(ctx.theme(), egui::Theme::Dark);
            assert!(style.visuals.dark_mode);
            assert_eq!(style.visuals.panel_fill, p.background);
            assert_eq!(style.visuals.text_color(), p.text);
            assert_eq!(style.visuals.weak_text_color(), p.muted);
            assert_eq!(style.animation_time, 0.0);
            assert!(!style.visuals.text_cursor.blink);
            assert!(style.spacing.interact_size.y >= 28.0);
            let frame = card(p);
            assert_eq!(frame.fill, p.card);
            assert_eq!(frame.stroke.color, p.line);
        }
    }
}
