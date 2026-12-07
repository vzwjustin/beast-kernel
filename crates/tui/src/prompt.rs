//! The prompt editor: text with a cursor, line editing keys, and a history.

/// The cursor is a byte offset that always sits on a char boundary.
#[derive(Clone, Debug, Default)]
pub struct Prompt {
    text: String,
    cursor: usize,
    history: Vec<String>,
    /// Index into `history` while browsing it with up and down.
    browsing: Option<usize>,
    /// What was typed before browsing started, restored past the newest entry.
    draft: String,
}

impl Prompt {
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Replace the text and put the cursor at its end.
    pub fn set(&mut self, text: impl Into<String>) {
        self.text = text.into();
        self.cursor = self.text.len();
    }

    pub fn clear(&mut self) {
        self.set(String::new());
        self.browsing = None;
    }

    /// Insert at the cursor. Carriage returns from a paste become newlines,
    /// tabs become spaces, and other control characters are dropped.
    pub fn insert(&mut self, text: &str) {
        let text = crate::chat::clean(&text.replace("\r\n", "\n").replace('\r', "\n"));
        self.text.insert_str(self.cursor, &text);
        self.cursor += text.len();
    }

    pub fn backspace(&mut self) {
        if let Some(start) = self.before().char_indices().next_back().map(|(index, _)| index) {
            self.text.replace_range(start..self.cursor, "");
            self.cursor = start;
        }
    }

    pub fn delete(&mut self) {
        if let Some(ch) = self.text[self.cursor..].chars().next() {
            self.text.replace_range(self.cursor..self.cursor + ch.len_utf8(), "");
        }
    }

    pub fn left(&mut self) {
        if let Some((index, _)) = self.before().char_indices().next_back() {
            self.cursor = index;
        }
    }

    pub fn right(&mut self) {
        if let Some(ch) = self.text[self.cursor..].chars().next() {
            self.cursor += ch.len_utf8();
        }
    }

    pub fn home(&mut self) {
        self.cursor = self.line_start();
    }

    pub fn end(&mut self) {
        self.cursor = self.line_end();
    }

    /// Delete back over spaces, then over the word before them.
    pub fn delete_word(&mut self) {
        let trimmed = self.before().trim_end_matches([' ', '\t']);
        let start = trimmed.rfind([' ', '\t', '\n']).map_or(0, |index| index + 1);
        self.text.replace_range(start..self.cursor, "");
        self.cursor = start;
    }

    pub fn delete_to_start(&mut self) {
        let start = self.line_start();
        self.text.replace_range(start..self.cursor, "");
        self.cursor = start;
    }

    pub fn delete_to_end(&mut self) {
        let end = self.line_end();
        self.text.replace_range(self.cursor..end, "");
    }

    /// The text between the last whitespace before the cursor and the cursor.
    #[must_use]
    pub fn word(&self) -> &str {
        self.before().rsplit(char::is_whitespace).next().unwrap_or("")
    }

    /// Replace [`Prompt::word`] with `text` and put the cursor after it.
    pub fn replace_word(&mut self, text: &str) {
        let start = self.cursor - self.word().len();
        self.text.replace_range(start..self.cursor, text);
        self.cursor = start + text.len();
    }

    #[must_use]
    pub fn on_first_line(&self) -> bool {
        !self.before().contains('\n')
    }

    #[must_use]
    pub fn on_last_line(&self) -> bool {
        !self.text[self.cursor..].contains('\n')
    }

    /// Move to the same column on the line above, or the end of a shorter line.
    pub fn up(&mut self) {
        let start = self.line_start();
        if start == 0 {
            return;
        }
        let column = self.text[start..self.cursor].chars().count();
        let above = self.text[..start - 1].rfind('\n').map_or(0, |index| index + 1);
        self.cursor = advance(&self.text, above, start - 1, column);
    }

    /// Move to the same column on the line below, or the end of a shorter line.
    pub fn down(&mut self) {
        let end = self.line_end();
        if end == self.text.len() {
            return;
        }
        let column = self.text[self.line_start()..self.cursor].chars().count();
        let below = end + 1;
        let below_end =
            self.text[below..].find('\n').map_or(self.text.len(), |index| below + index);
        self.cursor = advance(&self.text, below, below_end, column);
    }

    /// Take the trimmed text for sending and remember it. Empty text stays.
    pub fn take(&mut self) -> Option<String> {
        let text = self.text.trim().to_string();
        if text.is_empty() {
            return None;
        }
        if self.history.last() != Some(&text) {
            self.history.push(text.clone());
        }
        self.clear();
        Some(text)
    }

    /// Show the previous history entry. Returns whether there was one.
    pub fn history_back(&mut self) -> bool {
        let index = match self.browsing {
            Some(0) => return false,
            Some(index) => index - 1,
            None if self.history.is_empty() => return false,
            None => {
                self.draft = self.text.clone();
                self.history.len() - 1
            }
        };
        self.browsing = Some(index);
        self.set(self.history[index].clone());
        true
    }

    /// Show the next history entry, then the draft. Returns whether it moved.
    pub fn history_forward(&mut self) -> bool {
        let Some(index) = self.browsing else { return false };
        if index + 1 < self.history.len() {
            self.browsing = Some(index + 1);
            self.set(self.history[index + 1].clone());
        } else {
            self.browsing = None;
            let draft = std::mem::take(&mut self.draft);
            self.set(draft);
        }
        true
    }

    fn before(&self) -> &str {
        &self.text[..self.cursor]
    }

    fn line_start(&self) -> usize {
        self.before().rfind('\n').map_or(0, |index| index + 1)
    }

    fn line_end(&self) -> usize {
        self.text[self.cursor..].find('\n').map_or(self.text.len(), |index| self.cursor + index)
    }
}

/// The byte offset `column` chars past `start`, stopping at `end`.
fn advance(text: &str, start: usize, end: usize, column: usize) -> usize {
    text[start..end].char_indices().nth(column).map_or(end, |(index, _)| start + index)
}

#[cfg(test)]
mod tests {
    use super::Prompt;

    fn prompt(text: &str) -> Prompt {
        let mut prompt = Prompt::default();
        prompt.insert(text);
        prompt
    }

    #[test]
    fn insert_and_backspace_work_at_the_cursor_with_wide_chars() {
        let mut p = prompt("héllo");
        p.left();
        p.left();
        p.insert("✻");
        assert_eq!(p.text(), "hél✻lo");
        p.backspace();
        p.backspace();
        assert_eq!(p.text(), "hélo");
        p.home();
        p.delete();
        assert_eq!(p.text(), "élo");
    }

    #[test]
    fn paste_turns_carriage_returns_into_newlines() {
        assert_eq!(prompt("a\r\nb\rc").text(), "a\nb\nc");
    }

    #[test]
    fn word_and_line_deletes_stop_at_the_current_line() {
        let mut p = prompt("first line\nsecond word  ");
        p.delete_word();
        assert_eq!(p.text(), "first line\nsecond ");
        p.delete_to_start();
        assert_eq!(p.text(), "first line\n");
        let mut q = prompt("keep this\ncut");
        q.up();
        q.home();
        q.right();
        q.delete_to_end();
        assert_eq!(q.text(), "k\ncut");
    }

    #[test]
    fn up_and_down_keep_the_column_and_clamp_to_short_lines() {
        let mut p = prompt("abcdef\nxy\nlonger");
        assert!(p.on_last_line() && !p.on_first_line());
        p.up();
        assert_eq!(p.cursor(), "abcdef\nxy".len());
        p.up();
        assert_eq!(p.cursor(), 2);
        assert!(p.on_first_line());
        p.down();
        p.down();
        assert_eq!(p.cursor(), "abcdef\nxy\nlo".len());
    }

    #[test]
    fn history_walks_back_and_returns_to_the_draft() {
        let mut p = Prompt::default();
        for text in ["one", "two", "two"] {
            p.insert(text);
            p.take();
        }
        p.insert("draft");
        assert!(p.history_back());
        assert_eq!(p.text(), "two");
        assert!(p.history_back());
        assert_eq!(p.text(), "one");
        assert!(!p.history_back());
        assert!(p.history_forward() && p.history_forward());
        assert_eq!(p.text(), "draft");
        assert!(!p.history_forward());
    }

    #[test]
    fn take_trims_and_refuses_blank_text() {
        let mut p = prompt("   ");
        assert_eq!(p.take(), None);
        assert_eq!(p.text(), "   ");
        p.set("  go  ");
        assert_eq!(p.take().as_deref(), Some("go"));
        assert!(p.is_empty());
    }
}
