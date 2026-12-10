//! The conversation column: the task as a bubble, the reply as readable
//! blocks, tool calls as cards, and the diff view of the Changes panel.

use beast_gui::{
    describe_session, Card, CardKind, CardStatus, Diff, DiffKind, Human, Item, Model, Tone,
};
use eframe::egui;
use egui::collapsing_header::CollapsingState;
use egui::{Align, Layout, Margin, RichText};

use crate::theme::{chip, code_block, col, dot, palette, status_card, tone_color};

/// The widest the conversation and the composer get.
pub const COLUMN: f32 = 760.0;

/// A centred column of at most `width`, with its content laid out from the top left.
pub fn column(ui: &mut egui::Ui, width: f32, add: impl FnOnce(&mut egui::Ui)) {
    let width = width.min(ui.available_width());
    let pad = ((ui.available_width() - width) / 2.0).max(0.0);
    ui.horizontal_top(|ui| {
        ui.add_space(pad);
        ui.allocate_ui_with_layout(
            egui::vec2(width, ui.available_height()),
            Layout::top_down(Align::Min),
            add,
        );
    });
}

/// The person's message: right-aligned in a rounded bubble.
pub fn user_bubble(ui: &mut egui::Ui, text: &str) {
    let p = palette(ui.ctx());
    let max = ui.available_width() * 0.82;
    ui.with_layout(Layout::right_to_left(Align::TOP), |ui| {
        egui::Frame::new()
            .fill(col(p.surface_hover))
            .corner_radius(18)
            .inner_margin(Margin::symmetric(16, 10))
            .show(ui, |ui| {
                ui.set_max_width(max);
                ui.label(RichText::new(text).size(16.0));
            });
    });
}

/// What BEAST did, from the stored events: the sentence first, the contract
/// chip, what it said, the steps, then the raw text under Show details.
pub fn reply(ui: &mut egui::Ui, model: &Model, items: &[Item], contract: Option<&Human>) {
    let Some(watch) = &model.watch else { return };
    let state = &watch.state;
    let session = state.session_id.as_str();
    status_card(ui, &describe_session(state));
    if let Some(contract) = contract {
        chip(ui, contract);
    }
    for item in items {
        if let Item::Assistant(text) = item {
            ui.label(RichText::new(text).size(16.0));
        }
    }
    let cards: Vec<&Card> = items
        .iter()
        .filter_map(|item| if let Item::Tool(card) = item { Some(card) } else { None })
        .collect();
    if !cards.is_empty() {
        let open = !state.ended || cards.iter().any(|card| card.status == CardStatus::Failed);
        egui::CollapsingHeader::new(RichText::new(format!("Steps ({})", cards.len())).strong())
            .id_salt(("steps", session))
            .default_open(open)
            .show(ui, |ui| {
                for (index, card) in cards.iter().enumerate() {
                    tool_card(ui, session, index, card, state.ended);
                }
            });
    }
    egui::CollapsingHeader::new("Show details").id_salt(("details", session)).show(ui, |ui| {
        let live = if state.ended { "ended" } else { "following" };
        ui.strong(format!("{}  ({live})", state.session_id));
        ui.label(format!(
            "status {}   verdict {}   model {}",
            state.status,
            state.verdict.as_deref().unwrap_or("pending"),
            state.model
        ));
        ui.label(format!("stop: {}", state.stop.as_deref().unwrap_or("(none)")));
        for line in beast_tui::meter_lines(state) {
            ui.label(line);
        }
        ui.add_space(4.0);
        ui.label(RichText::new(format!("Transcript  ({} events)", state.event_count)).strong());
        code_block(ui, ("transcript", session), &state.transcript.join("\n"), 260.0);
        ui.label(
            RichText::new(
                "Read-only: this view reads the stored events. Closing it does not touch the run.",
            )
            .small()
            .weak(),
        );
    });
}

/// One tool call: a status dot, what it was, how it went, and its output
/// folded under it. A failed call is marked in the problem colour and open.
pub fn tool_card(ui: &mut egui::Ui, session: &str, index: usize, card: &Card, ended: bool) {
    let p = palette(ui.ctx());
    let (tone, word) = match card.status {
        // A call with no result in a session that has ended never got one.
        CardStatus::Running if ended => (Tone::Caution, "no result"),
        CardStatus::Running => (Tone::Working, "running…"),
        CardStatus::Ok => (Tone::Good, "done"),
        CardStatus::Failed => (Tone::Problem, "failed"),
    };
    let color = tone_color(p, tone);
    let failed = card.status == CardStatus::Failed;
    let mut meta = word.to_string();
    if let Some(code) = card.exit_code.filter(|code| *code != 0) {
        meta.push_str(&format!(", exit {code}"));
    }
    if let Some(tests) = card.tests {
        meta.push_str(&format!(" · {} passed, {} failed", tests.passed, tests.failed));
    }
    if let Some(lines) = card.lines_written {
        meta.push_str(&format!(" · +{lines} lines"));
    }
    egui::Frame::new()
        .fill(col(p.surface))
        .stroke(egui::Stroke::new(
            if failed { 1.5_f32 } else { 1.0 },
            if failed { color } else { col(p.border) },
        ))
        .corner_radius(10)
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            // The id includes the status, so a call that fails later opens by itself.
            let id = ui.make_persistent_id(("card", session, index, word));
            let state = CollapsingState::load_with_default_open(ui.ctx(), id, failed);
            let header = state.show_header(ui, |ui| {
                dot(ui, color);
                ui.label(RichText::new(card.kind.label()).strong());
                ui.label(RichText::new(meta).small().color(color));
                let title = match card.kind {
                    CardKind::Shell | CardKind::Tests => format!("$ {}", card.title),
                    _ => card.title.clone(),
                };
                ui.add(egui::Label::new(RichText::new(title).monospace().size(13.0)).truncate());
            });
            header.body(|ui| {
                if card.output.is_empty() {
                    ui.label(RichText::new("No output.").weak());
                } else {
                    code_block(ui, ("card_output", session, index), &card.output, 240.0);
                }
            });
        });
}

/// A unified diff in monospace: green and red rows, old and new line numbers,
/// scrolling sideways instead of wrapping.
pub fn diff_view(ui: &mut egui::Ui, diff: &Diff) {
    const SHOWN: usize = 3000;
    let p = palette(ui.ctx());
    let font = egui::FontId::monospace(13.0);
    let painter = ui.painter().clone();
    let layout = |text: String, color| painter.layout_no_wrap(text, font.clone(), color);
    let digit = layout("0000".into(), col(p.weak));
    let gutter = digit.size().x + 10.0;
    let row_height = digit.size().y + 3.0;
    let rows: Vec<_> = diff
        .lines
        .iter()
        .take(SHOWN)
        .map(|line| {
            let (marker, fill, color) = match line.kind {
                DiffKind::Added => ("+ ", Some(p.added_bg), p.text),
                DiffKind::Removed => ("- ", Some(p.removed_bg), p.text),
                DiffKind::Context => ("  ", None, p.text),
                DiffKind::Hunk => ("", Some(p.surface), p.weak),
                DiffKind::Header => ("", None, p.weak),
            };
            let galley = layout(format!("{marker}{}", line.text), col(color));
            (line, fill, galley)
        })
        .collect();
    let widest = rows.iter().map(|(_, _, galley)| galley.size().x).fold(0.0, f32::max);
    egui::ScrollArea::both().id_salt("diff").auto_shrink([false, false]).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let width = (widest + gutter * 2.0 + 16.0).max(ui.available_width());
        for (line, fill, galley) in rows {
            let (rect, _) =
                ui.allocate_exact_size(egui::vec2(width, row_height), egui::Sense::hover());
            if !ui.is_rect_visible(rect) {
                continue;
            }
            if let Some(fill) = fill {
                ui.painter().rect_filled(rect, 0.0, col(fill));
            }
            let top = rect.top() + 1.5;
            for (number, left) in [(line.old, rect.left()), (line.new, rect.left() + gutter)] {
                if let Some(number) = number {
                    let galley = layout(number.to_string(), col(p.weak));
                    let x = left + gutter - 6.0 - galley.size().x;
                    ui.painter().galley(egui::pos2(x, top), galley, col(p.weak));
                }
            }
            ui.painter().galley(
                egui::pos2(rect.left() + gutter * 2.0 + 6.0, top),
                galley,
                col(p.text),
            );
        }
        if diff.lines.len() > SHOWN {
            ui.label(RichText::new(format!("Showing the first {SHOWN} lines.")).weak());
        }
    });
}
