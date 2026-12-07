//! A small Markdown renderer for replies.
//!
//! It covers what replies use most: headings, bold, italic, inline code,
//! fenced code, bullet and numbered lists, quotes, links, and rules. Anything
//! else is shown as written.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::chat::chunk;

const CODE: Color = Color::Indexed(180);
const DIM: Color = Color::Indexed(244);
const HEADING: Color = Color::Indexed(173);

/// Render `text` into rows no wider than `width`.
#[must_use]
pub(crate) fn render(text: &str, width: usize) -> Vec<Line<'static>> {
    let width = width.max(4);
    let mut lines = Vec::new();
    let mut in_code = false;
    for raw in text.lines() {
        let trimmed = raw.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_code = !in_code;
            continue;
        }
        if in_code {
            for row in chunk(raw, width - 2) {
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(row, Style::new().fg(CODE)),
                ]));
            }
        } else {
            lines.extend(block(raw, width));
        }
    }
    lines
}

fn block(raw: &str, width: usize) -> Vec<Line<'static>> {
    let trimmed = raw.trim_start();
    let indent = raw.len() - trimmed.len();
    if trimmed.is_empty() {
        return vec![Line::raw("")];
    }
    if is_rule(trimmed) {
        return vec![Line::styled("─".repeat(width.min(40)), Style::new().fg(DIM))];
    }
    if let Some((level, rest)) = heading(trimmed) {
        let color = if level <= 2 { HEADING } else { Color::Reset };
        let style = Style::new().fg(color).add_modifier(Modifier::BOLD);
        return wrap(&inline(rest, style), width, Vec::new(), Span::raw(""));
    }
    if let Some(rest) = trimmed.strip_prefix("> ").or_else(|| (trimmed == ">").then_some("")) {
        let bar = Span::styled("│ ", Style::new().fg(DIM));
        let style = Style::new().add_modifier(Modifier::ITALIC);
        return wrap(&inline(rest, style), width, vec![bar.clone()], bar);
    }
    if let Some((marker, rest)) = list_item(trimmed) {
        let first = format!("{}{marker} ", " ".repeat(indent.min(8)));
        let hang = Span::raw(" ".repeat(first.width()));
        return wrap(&inline(rest, Style::new()), width, vec![Span::raw(first)], hang);
    }
    wrap(&inline(trimmed, Style::new()), width, Vec::new(), Span::raw(""))
}

fn is_rule(line: &str) -> bool {
    let marks: Vec<char> = line.chars().filter(|ch| !ch.is_whitespace()).collect();
    marks.len() >= 3 && ['-', '*', '_'].iter().any(|mark| marks.iter().all(|ch| ch == mark))
}

fn heading(line: &str) -> Option<(usize, &str)> {
    let level = line.chars().take_while(|ch| *ch == '#').count();
    let rest = line[level..].strip_prefix(' ')?;
    (1..=6).contains(&level).then_some((level, rest))
}

fn list_item(line: &str) -> Option<(String, &str)> {
    for bullet in ["- ", "* ", "+ "] {
        if let Some(rest) = line.strip_prefix(bullet) {
            return Some(("•".to_string(), rest));
        }
    }
    let digits = line.chars().take_while(char::is_ascii_digit).count();
    let rest = &line[digits..];
    let rest = rest.strip_prefix(". ").or_else(|| rest.strip_prefix(") "))?;
    (digits > 0).then(|| (format!("{}.", &line[..digits]), rest))
}

/// Split inline markup into styled pieces. Emphasis opens only at the start
/// of a word, so `snake_case`, `__init__.py`, and `*mut T` stay as written.
fn inline(text: &str, base: Style) -> Vec<(String, Style)> {
    let mut pieces = Vec::new();
    let mut plain = String::new();
    let mut rest = text;
    let mut prev: Option<char> = None;
    while let Some(ch) = rest.chars().next() {
        let word_start = prev.is_none_or(|before| !before.is_alphanumeric());
        let emphasis = |marker| word_start.then(|| delimited(rest, marker)).flatten();
        if let Some((piece, after)) = code_span(rest) {
            flush(&mut pieces, &mut plain, base);
            pieces.push((piece.to_string(), base.fg(CODE)));
            rest = after;
            prev = Some('`');
        } else if let Some((inner, after)) = emphasis("**") {
            flush(&mut pieces, &mut plain, base);
            pieces.extend(inline(inner, base.add_modifier(Modifier::BOLD)));
            rest = after;
            prev = Some('*');
        } else if let Some((inner, after)) = emphasis("*") {
            flush(&mut pieces, &mut plain, base);
            pieces.extend(inline(inner, base.add_modifier(Modifier::ITALIC)));
            rest = after;
            prev = Some('*');
        } else if let Some((label, url, after)) = link(rest) {
            flush(&mut pieces, &mut plain, base);
            pieces.push((label.to_string(), base.add_modifier(Modifier::UNDERLINED)));
            pieces.push((format!(" ({url})"), base.fg(DIM)));
            rest = after;
            prev = Some(')');
        } else {
            plain.push(ch);
            rest = &rest[ch.len_utf8()..];
            prev = Some(ch);
        }
    }
    flush(&mut pieces, &mut plain, base);
    pieces
}

fn flush(pieces: &mut Vec<(String, Style)>, plain: &mut String, style: Style) {
    if !plain.is_empty() {
        pieces.push((std::mem::take(plain), style));
    }
}

fn code_span(text: &str) -> Option<(&str, &str)> {
    let after = text.strip_prefix('`')?;
    let end = after.find('`')?;
    Some((&after[..end], &after[end + 1..]))
}

/// `marker inner marker` as emphasis: `inner` is not empty, neither starts
/// nor ends with whitespace, and the closing marker ends a word.
fn delimited<'a>(text: &'a str, marker: &str) -> Option<(&'a str, &'a str)> {
    let after = text.strip_prefix(marker)?;
    if after.starts_with(char::is_whitespace) {
        return None;
    }
    let mut from = 0;
    while let Some(found) = after[from..].find(marker) {
        let end = from + found;
        let rest = &after[end + marker.len()..];
        let closes = end > 0
            && !after[..end].ends_with(char::is_whitespace)
            && !rest.starts_with(char::is_alphanumeric);
        if closes {
            return Some((&after[..end], rest));
        }
        from = end + marker.len();
    }
    None
}

fn link(text: &str) -> Option<(&str, &str, &str)> {
    let close = text.strip_prefix('[')?.find("](")? + 1;
    let tail = &text[close + 2..];
    let end = tail.find(')')?;
    Some((&text[1..close], &tail[..end], &tail[end + 1..]))
}

/// The first characters of `word` that fit in `cells`, at least one, and the rest.
fn split_cells(word: &str, cells: usize) -> (String, String) {
    let mut used = 0;
    let mut cut = 0;
    for (index, ch) in word.char_indices() {
        let width = ch.width().unwrap_or(0);
        if index > 0 && used + width > cells {
            break;
        }
        used += width;
        cut = index + ch.len_utf8();
    }
    (word[..cut].to_string(), word[cut..].to_string())
}

/// Word-wrap styled pieces. `first` leads the first row and `rest` each later one.
pub(crate) fn wrap(
    pieces: &[(String, Style)],
    width: usize,
    first: Vec<Span<'static>>,
    rest: Span<'static>,
) -> Vec<Line<'static>> {
    let width = width.max(1);
    let hang = rest.content.width();
    let mut lines = Vec::new();
    let mut len = first.iter().map(|span| span.content.width()).sum::<usize>();
    let mut row = first;
    let mut fresh = true;
    let mut space = false;
    for (text, style) in pieces {
        for (index, word) in text.split(' ').enumerate() {
            space |= index > 0;
            if word.is_empty() {
                continue;
            }
            let mut word_len = word.width();
            if !fresh && len + usize::from(space) + word_len > width {
                lines.push(Line::from(std::mem::replace(&mut row, vec![rest.clone()])));
                len = hang;
                fresh = true;
            }
            if space && !fresh {
                row.push(Span::raw(" "));
                len += 1;
            }
            let mut word = word.to_string();
            // A word longer than the row is split across rows.
            while len + word_len > width && word.chars().nth(1).is_some() {
                let (head, tail) = split_cells(&word, width.saturating_sub(len).max(1));
                word_len = tail.width();
                word = tail;
                row.push(Span::styled(head, *style));
                lines.push(Line::from(std::mem::replace(&mut row, vec![rest.clone()])));
                len = hang;
            }
            row.push(Span::styled(word, *style));
            len += word_len;
            fresh = false;
            space = false;
        }
    }
    lines.push(Line::from(row));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(lines: &[Line<'_>]) -> Vec<String> {
        lines
            .iter()
            .map(|line| line.spans.iter().map(|span| span.content.as_ref()).collect())
            .collect()
    }

    fn style_of<'a>(lines: &'a [Line<'a>], needle: &str) -> Style {
        lines
            .iter()
            .flat_map(|line| line.spans.iter())
            .find(|span| span.content.contains(needle))
            .map(|span| span.style)
            .unwrap_or_else(|| panic!("no span with {needle:?}"))
    }

    #[test]
    fn inline_markup_is_styled_and_the_markers_are_dropped() {
        let lines = render("Use **bold**, *it*, `code` and [docs](https://x.dev).", 80);
        assert_eq!(text(&lines), ["Use bold, it, code and docs (https://x.dev)."]);
        assert!(style_of(&lines, "bold").add_modifier.contains(Modifier::BOLD));
        assert!(style_of(&lines, "it").add_modifier.contains(Modifier::ITALIC));
        assert_eq!(style_of(&lines, "code").fg, Some(CODE));
        assert!(style_of(&lines, "docs").add_modifier.contains(Modifier::UNDERLINED));
    }

    #[test]
    fn arithmetic_and_snake_case_are_left_alone() {
        assert_eq!(
            text(&render("2 * 3 * 4 and snake_case_name", 80)),
            ["2 * 3 * 4 and snake_case_name"]
        );
    }

    #[test]
    fn identifiers_and_pointer_types_keep_their_markers() {
        let source = "edit __init__.py, use *mut T and *const T, see a_b_c";
        assert_eq!(text(&render(source, 80)), [source]);
        let lines = render("a *slanted* word and **heavy**, then", 80);
        assert_eq!(text(&lines), ["a slanted word and heavy, then"]);
        assert!(style_of(&lines, "slanted").add_modifier.contains(Modifier::ITALIC));
        assert!(style_of(&lines, "heavy").add_modifier.contains(Modifier::BOLD));
    }

    #[test]
    fn blocks_get_their_own_shapes() {
        let source =
            "# Title\n\n- one\n  - nested\n3. third\n> quoted\n---\n```rust\nfn main() {}\n```";
        assert_eq!(
            text(&render(source, 60)),
            [
                "Title",
                "",
                "• one",
                "  • nested",
                "3. third",
                "│ quoted",
                "─".repeat(40).as_str(),
                "  fn main() {}"
            ]
        );
    }

    #[test]
    fn list_items_wrap_under_their_text() {
        let rows = text(&render("- alpha beta gamma delta", 12));
        assert_eq!(rows, ["• alpha beta", "  gamma", "  delta"]);
    }

    #[test]
    fn a_word_longer_than_the_row_is_split() {
        let rows = text(&render("abcdefghijkl", 5));
        assert!(rows.iter().all(|row| row.width() <= 5), "{rows:?}");
        assert_eq!(rows.concat(), "abcdefghijkl");
    }
}
