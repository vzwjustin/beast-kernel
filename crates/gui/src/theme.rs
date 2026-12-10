//! The look of the window: two palettes, the egui style built from them, and
//! the few widgets that are drawn the same way everywhere.

use beast_gui::{Human, Tone};
use eframe::egui;
use egui::{Color32, KeyboardShortcut, Margin, RichText};

/// The colours of one theme, as sRGB triples so a test can measure them.
pub struct Palette {
    /// The main area and the page behind cards.
    pub window: [u8; 3],
    /// The top bar and the sidebar.
    pub panel: [u8; 3],
    /// Buttons and cards.
    pub surface: [u8; 3],
    pub surface_hover: [u8; 3],
    /// Behind text boxes.
    pub input: [u8; 3],
    /// Behind code, command output and diffs.
    pub code_bg: [u8; 3],
    pub added_bg: [u8; 3],
    pub removed_bg: [u8; 3],
    pub border: [u8; 3],
    pub text: [u8; 3],
    /// Secondary text.
    pub weak: [u8; 3],
    /// The primary action, and nothing else.
    pub accent: [u8; 3],
    pub accent_hover: [u8; 3],
    pub on_accent: [u8; 3],
    /// The keyboard focus ring and the colour of selected text.
    pub ring: [u8; 3],
    pub selection: [u8; 3],
    pub good: [u8; 3],
    pub caution: [u8; 3],
    pub problem: [u8; 3],
}

/// A soft dark theme. This is the fallback when the desktop does not say which it prefers.
pub const DARK: Palette = Palette {
    window: [0x1E, 0x21, 0x27],
    panel: [0x18, 0x1B, 0x20],
    surface: [0x2A, 0x2E, 0x36],
    surface_hover: [0x34, 0x39, 0x44],
    input: [0x14, 0x17, 0x1B],
    code_bg: [0x14, 0x17, 0x1B],
    added_bg: [0x1B, 0x3A, 0x2A],
    removed_bg: [0x45, 0x22, 0x2A],
    border: [0x6B, 0x72, 0x80],
    text: [0xE8, 0xEA, 0xEE],
    weak: [0xA9, 0xB0, 0xBC],
    accent: [0x7A, 0xA2, 0xF7],
    accent_hover: [0x9B, 0xBA, 0xFA],
    on_accent: [0x0F, 0x12, 0x19],
    ring: [0xE8, 0xEA, 0xEE],
    selection: [0x2D, 0x45, 0x78],
    good: [0x86, 0xD9, 0x93],
    caution: [0xF0, 0xC6, 0x74],
    problem: [0xFF, 0x9E, 0x94],
};

pub const LIGHT: Palette = Palette {
    window: [0xF7, 0xF8, 0xFA],
    panel: [0xEC, 0xEE, 0xF2],
    surface: [0xE3, 0xE6, 0xEC],
    surface_hover: [0xD6, 0xDB, 0xE4],
    input: [0xFF, 0xFF, 0xFF],
    code_bg: [0xF1, 0xF3, 0xF6],
    added_bg: [0xD2, 0xEE, 0xDA],
    removed_bg: [0xF8, 0xD4, 0xD7],
    border: [0x78, 0x80, 0x92],
    text: [0x1C, 0x20, 0x28],
    weak: [0x4B, 0x54, 0x65],
    accent: [0x2B, 0x59, 0xC3],
    accent_hover: [0x1F, 0x46, 0xA3],
    on_accent: [0xFF, 0xFF, 0xFF],
    ring: [0x1C, 0x20, 0x28],
    selection: [0xBF, 0xD0, 0xF5],
    good: [0x1B, 0x6E, 0x2F],
    caution: [0x7A, 0x4E, 0x00],
    problem: [0xB3, 0x26, 0x1E],
};

pub fn col([r, g, b]: [u8; 3]) -> Color32 {
    Color32::from_rgb(r, g, b)
}

/// The palette of the theme `ctx` is drawing in now.
pub fn palette(ctx: &egui::Context) -> &'static Palette {
    if ctx.style().visuals.dark_mode {
        &DARK
    } else {
        &LIGHT
    }
}

pub fn tone_color(p: &Palette, tone: Tone) -> Color32 {
    col(match tone {
        Tone::Working => p.text,
        Tone::Good => p.good,
        Tone::Caution => p.caution,
        Tone::Problem => p.problem,
    })
}

/// Set both themes once. egui follows the desktop's light or dark preference
/// when winit reports it, and is dark when it does not (X11 reports nothing).
pub fn install_theme(ctx: &egui::Context) {
    ctx.style_mut_of(egui::Theme::Dark, |style| apply(style, &DARK));
    ctx.style_mut_of(egui::Theme::Light, |style| apply(style, &LIGHT));
}

fn apply(style: &mut egui::Style, p: &Palette) {
    use egui::{FontId, TextStyle};
    style.text_styles = [
        (TextStyle::Small, FontId::proportional(13.0)),
        (TextStyle::Body, FontId::proportional(15.0)),
        (TextStyle::Button, FontId::proportional(15.0)),
        (TextStyle::Heading, FontId::proportional(26.0)),
        (TextStyle::Monospace, FontId::monospace(14.0)),
    ]
    .into();
    style.spacing.item_spacing = egui::vec2(10.0, 9.0);
    style.spacing.button_padding = egui::vec2(14.0, 7.0);
    style.spacing.interact_size = egui::vec2(40.0, 34.0);
    style.spacing.window_margin = Margin::same(16);
    style.spacing.indent = 18.0;

    let radius = egui::CornerRadius::same(8);
    let visuals = &mut style.visuals;
    visuals.panel_fill = col(p.window);
    visuals.window_fill = col(p.window);
    visuals.window_stroke = egui::Stroke::new(1.0_f32, col(p.border));
    visuals.window_corner_radius = egui::CornerRadius::same(12);
    visuals.menu_corner_radius = radius;
    visuals.extreme_bg_color = col(p.input);
    visuals.faint_bg_color = col(p.surface);
    visuals.code_bg_color = col(p.code_bg);
    visuals.weak_text_color = Some(col(p.weak));
    visuals.hyperlink_color = col(p.text);
    visuals.warn_fg_color = col(p.caution);
    visuals.error_fg_color = col(p.problem);
    visuals.selection.bg_fill = col(p.selection);
    // The ring: also the outline of a focused text box and the colour of selected text.
    visuals.selection.stroke = egui::Stroke::new(2.0_f32, col(p.ring));

    let widgets = &mut visuals.widgets;
    widgets.noninteractive.bg_fill = col(p.panel);
    widgets.noninteractive.weak_bg_fill = col(p.panel);
    widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, col(p.border));
    widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0_f32, col(p.text));
    for (state, fill) in [
        (&mut widgets.inactive, p.surface),
        (&mut widgets.hovered, p.surface_hover),
        (&mut widgets.active, p.surface_hover),
        (&mut widgets.open, p.surface_hover),
    ] {
        state.bg_fill = col(fill);
        state.weak_bg_fill = col(fill);
        state.bg_stroke = egui::Stroke::new(1.0_f32, col(p.border));
        state.fg_stroke = egui::Stroke::new(1.0_f32, col(p.text));
    }
    // egui draws keyboard focus with the active look, so the active border is the ring.
    widgets.active.bg_stroke = egui::Stroke::new(2.0_f32, col(p.ring));
    for state in [
        &mut widgets.noninteractive,
        &mut widgets.inactive,
        &mut widgets.hovered,
        &mut widgets.active,
        &mut widgets.open,
    ] {
        state.corner_radius = radius;
    }
}

/// A tick box with a square box. egui draws it with the widgets' 8 px corner
/// radius, which on a box 14 px wide is a circle and reads as a radio button.
pub fn square_checkbox(ui: &mut egui::Ui, on: &mut bool, label: &str) -> egui::Response {
    ui.scope(|ui| {
        let widgets = &mut ui.visuals_mut().widgets;
        for state in [&mut widgets.inactive, &mut widgets.hovered, &mut widgets.active] {
            state.corner_radius = egui::CornerRadius::same(2);
        }
        ui.checkbox(on, label)
    })
    .inner
}

/// A button the eye goes to first. It is the only place the accent colour is used.
pub fn primary(
    ui: &mut egui::Ui,
    enabled: bool,
    label: &str,
    shortcut: Option<&KeyboardShortcut>,
) -> egui::Response {
    let p = palette(ui.ctx());
    let shortcut = shortcut.map(|shortcut| ui.ctx().format_shortcut(shortcut));
    if !enabled {
        // Off: a grey button with readable words. egui's own fade leaves white on pale blue.
        let mut button = egui::Button::new(RichText::new(label).strong().color(col(p.weak)))
            .fill(col(p.surface_hover))
            .stroke(egui::Stroke::new(1.0_f32, col(p.border)))
            .min_size(egui::vec2(0.0, 38.0));
        if let Some(shortcut) = shortcut {
            button = button.shortcut_text(RichText::new(shortcut).color(col(p.weak)));
        }
        return ui
            .scope(|ui| {
                ui.visuals_mut().disabled_alpha = 1.0;
                ui.add_enabled(false, button)
            })
            .inner;
    }
    ui.scope(|ui| {
        let visuals = ui.visuals_mut();
        visuals.weak_text_color = Some(col(p.on_accent));
        for (state, fill) in [
            (&mut visuals.widgets.inactive, p.accent),
            (&mut visuals.widgets.hovered, p.accent_hover),
            (&mut visuals.widgets.active, p.accent_hover),
        ] {
            state.weak_bg_fill = col(fill);
            state.fg_stroke.color = col(p.on_accent);
            if state.bg_stroke.width < 2.0 {
                state.bg_stroke = egui::Stroke::new(1.0_f32, col(fill));
            }
        }
        let mut button =
            egui::Button::new(RichText::new(label).strong()).min_size(egui::vec2(0.0, 38.0));
        if let Some(shortcut) = shortcut {
            button = button.shortcut_text(shortcut);
        }
        ui.add_enabled(enabled, button)
    })
    .inner
}

/// A plain button for everything else, with its shortcut shown when it has one.
pub fn secondary(
    ui: &mut egui::Ui,
    enabled: bool,
    label: &str,
    shortcut: Option<&KeyboardShortcut>,
) -> egui::Response {
    let mut button = egui::Button::new(label);
    if let Some(shortcut) = shortcut {
        button = button.shortcut_text(ui.ctx().format_shortcut(shortcut));
    }
    ui.add_enabled(enabled, button)
}

pub fn page(fill: [u8; 3], margin: Margin) -> egui::Frame {
    egui::Frame::new().fill(col(fill)).inner_margin(margin)
}

/// A filled circle that tells a status by colour. The words next to it tell it
/// too, so the colour alone is never the message.
pub fn dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.5, color);
}

/// A card with a sentence in its tone's colour and the next step under it.
pub fn status_card(ui: &mut egui::Ui, human: &Human) {
    let p = palette(ui.ctx());
    let tone = tone_color(p, human.tone);
    egui::Frame::new()
        .fill(col(p.surface))
        .stroke(egui::Stroke::new(1.5_f32, tone))
        .corner_radius(12)
        .inner_margin(Margin::symmetric(18, 14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                if human.tone == Tone::Working {
                    ui.spinner();
                }
                ui.label(RichText::new(&human.headline).size(19.0).strong().color(tone));
            });
            if let Some(hint) = &human.hint {
                ui.label(hint);
            }
        });
}

/// A small rounded label: the contract result on a reply.
pub fn chip(ui: &mut egui::Ui, human: &Human) {
    let p = palette(ui.ctx());
    let tone = tone_color(p, human.tone);
    egui::Frame::new()
        .fill(col(p.surface))
        .stroke(egui::Stroke::new(1.0_f32, tone))
        .corner_radius(14)
        .inner_margin(Margin::symmetric(12, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                dot(ui, tone);
                ui.label(RichText::new(&human.headline).small().color(tone));
            });
        });
}

/// Monospace text on a clear background, scrolling in both directions and
/// never wrapped. There is no syntax colouring.
pub fn code_block(ui: &mut egui::Ui, salt: impl std::hash::Hash, text: &str, max_height: f32) {
    let p = palette(ui.ctx());
    egui::Frame::new()
        .fill(col(p.code_bg))
        .stroke(egui::Stroke::new(1.0_f32, col(p.border)))
        .corner_radius(8)
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let long = text.lines().count() > 14;
            let area = if long {
                egui::ScrollArea::both().max_height(max_height)
            } else {
                egui::ScrollArea::horizontal()
            };
            area.id_salt(salt).auto_shrink([false, true]).show(ui, |ui| {
                ui.add(
                    egui::Label::new(RichText::new(text).monospace().size(13.0))
                        .wrap_mode(egui::TextWrapMode::Extend),
                );
                // Room for the sideways scroll bar under the last line.
                ui.add_space(4.0);
            });
        });
}
