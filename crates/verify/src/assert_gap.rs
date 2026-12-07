//! Text scan for test functions that contain no assertion.
//!
//! Nothing here compiles the source. A listed name is not a contract verdict.

/// Test function names with no `assert`, `assert_eq`, or `assert_ne` in the body.
///
/// The signature line must contain `fn `. The function counts when its name
/// starts with `test_` or a `#[test]` line precedes it. Nested functions are
/// not a boundary: the body runs from the name to the next top-level `fn ` or
/// the end of the input. Names are returned in source order. Empty input
/// returns an empty vector. This does not compile code and does not decide a
/// contract verdict.
#[must_use]
pub fn tests_without_assertions(source: &str) -> Vec<String> {
    let functions = collect_functions(source);
    let mut names = Vec::new();
    for (index, function) in functions.iter().enumerate() {
        if !function.is_test {
            continue;
        }
        let end = next_top_level_start(&functions, index).unwrap_or(source.len());
        if !contains_assertion(span(source, function.body_start, end)) {
            names.push(function.name.clone());
        }
    }
    names
}

struct Function {
    name: String,
    start: usize,
    body_start: usize,
    is_test: bool,
    top_level: bool,
}

fn collect_functions(source: &str) -> Vec<Function> {
    let mut scan = Scan::new(source);
    let mut functions = Vec::new();
    while scan.index < scan.source.len() {
        if scan.skip_trivia() {
            continue;
        }
        if scan.peek().is_none() {
            break;
        }
        if scan.pending_fn {
            scan.consume_signature();
            continue;
        }
        let top_level = scan.open_functions.is_empty();
        if scan.at_fn_keyword() {
            if let Some(function) = scan.take_function(top_level) {
                functions.push(function);
                continue;
            }
        }
        scan.consume_code();
    }
    functions
}

fn next_top_level_start(functions: &[Function], index: usize) -> Option<usize> {
    functions[index + 1..].iter().find_map(|function| function.top_level.then_some(function.start))
}

fn span(source: &str, start: usize, end: usize) -> &str {
    if start >= end || start > source.len() {
        return "";
    }
    &source[start..end.min(source.len())]
}

fn contains_assertion(body: &str) -> bool {
    const MARKERS: [&str; 3] = ["assert_eq", "assert_ne", "assert"];
    MARKERS.iter().any(|marker| body.contains(marker))
}

fn has_test_attribute_before(source: &str, fn_at: usize) -> bool {
    let line_start = source[..fn_at].rfind('\n').map_or(0, |index| index + 1);
    if source[line_start..fn_at].contains("#[test]") {
        return true;
    }
    if line_start == 0 {
        return false;
    }
    for line in source[..line_start].lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        if trimmed.starts_with('#') {
            if trimmed.contains("#[test]") {
                return true;
            }
            continue;
        }
        break;
    }
    false
}

struct Scan<'a> {
    source: &'a str,
    index: usize,
    pending_fn: bool,
    paren: usize,
    block_depth: usize,
    open_functions: Vec<usize>,
}

impl<'a> Scan<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            index: 0,
            pending_fn: false,
            paren: 0,
            block_depth: 0,
            open_functions: Vec::new(),
        }
    }

    fn rest(&self) -> &'a str {
        &self.source[self.index..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.index += ch.len_utf8();
        Some(ch)
    }

    fn skip_ws(&mut self) {
        while self.peek().is_some_and(char::is_whitespace) {
            self.bump();
        }
    }

    fn at_fn_keyword(&self) -> bool {
        if !self.rest().starts_with("fn ") {
            return false;
        }
        self.source[..self.index].chars().next_back().is_none_or(|ch| !is_ident_char(ch))
    }

    fn take_function(&mut self, top_level: bool) -> Option<Function> {
        let start = self.index;
        self.index += "fn ".len();
        self.skip_ws();
        let Some(name) = self.take_ident() else {
            self.index = start;
            return None;
        };
        let is_test = name.starts_with("test_") || has_test_attribute_before(self.source, start);
        if top_level {
            self.pending_fn = true;
            self.paren = 0;
        }
        Some(Function { name, start, body_start: self.index, is_test, top_level })
    }

    fn take_ident(&mut self) -> Option<String> {
        let rest = self.rest();
        let len =
            rest.chars().take_while(|ch| is_ident_char(*ch)).map(char::len_utf8).sum::<usize>();
        if len == 0 {
            return None;
        }
        let name = rest[..len].to_string();
        self.index += len;
        Some(name)
    }

    fn consume_signature(&mut self) {
        let Some(ch) = self.peek() else {
            return;
        };
        match ch {
            '(' | '[' => {
                self.paren += 1;
                self.bump();
            }
            ')' | ']' => {
                self.paren = self.paren.saturating_sub(1);
                self.bump();
            }
            '{' if self.paren == 0 => {
                self.open_functions.push(self.block_depth);
                self.pending_fn = false;
                self.block_depth += 1;
                self.bump();
            }
            ';' if self.paren == 0 => {
                self.pending_fn = false;
                self.bump();
            }
            _ => {
                self.bump();
            }
        }
    }

    fn consume_code(&mut self) {
        let Some(ch) = self.peek() else {
            return;
        };
        match ch {
            '{' => {
                self.block_depth += 1;
                self.bump();
            }
            '}' => {
                self.block_depth = self.block_depth.saturating_sub(1);
                if self.open_functions.last().copied() == Some(self.block_depth) {
                    self.open_functions.pop();
                }
                self.bump();
            }
            _ => {
                self.bump();
            }
        }
    }

    /// Comments and literals are not function signatures. Returns whether the cursor moved.
    fn skip_trivia(&mut self) -> bool {
        let start = self.index;
        if self.rest().starts_with("//") {
            self.skip_line_comment();
        } else if self.rest().starts_with("/*") {
            self.skip_block_comment();
        } else if !self.try_skip_raw_string()
            && !self.try_skip_cooked_string()
            && !self.try_skip_char()
        {
            return false;
        }
        self.index > start
    }

    fn skip_line_comment(&mut self) {
        while let Some(ch) = self.bump() {
            if ch == '\n' {
                break;
            }
        }
    }

    fn skip_block_comment(&mut self) {
        let mut depth = 0i32;
        while let Some(ch) = self.bump() {
            if ch == '/' && self.peek() == Some('*') {
                self.bump();
                depth += 1;
            } else if ch == '*' && self.peek() == Some('/') {
                self.bump();
                depth -= 1;
                if depth == 0 {
                    return;
                }
            }
        }
    }

    fn try_skip_raw_string(&mut self) -> bool {
        let advanced = {
            let rest = self.rest();
            let bytes = rest.as_bytes();
            let mut cursor = 0usize;
            if matches!(bytes.first(), Some(b'b' | b'c')) {
                cursor += 1;
            }
            if bytes.get(cursor) != Some(&b'r') {
                return false;
            }
            cursor += 1;
            let hash_at = cursor;
            let mut hashes = 0usize;
            while bytes.get(hash_at + hashes) == Some(&b'#') {
                hashes += 1;
            }
            if bytes.get(hash_at + hashes) != Some(&b'"') {
                return false;
            }
            let content_at = hash_at + hashes + 1;
            let closer = format!("\"{}", "#".repeat(hashes));
            match rest[content_at..].find(&closer) {
                Some(found) => self.index + content_at + found + closer.len(),
                None => self.source.len(),
            }
        };
        self.index = advanced;
        true
    }

    fn try_skip_cooked_string(&mut self) -> bool {
        let rest = self.rest();
        let quote_at = if rest.starts_with('"') {
            0
        } else if rest.starts_with("b\"") || rest.starts_with("c\"") {
            1
        } else {
            return false;
        };
        self.index += quote_at + 1;
        let mut escaped = false;
        while let Some(ch) = self.bump() {
            if escaped {
                escaped = false;
                continue;
            }
            match ch {
                '\\' => escaped = true,
                '"' => return true,
                _ => {}
            }
        }
        true
    }

    fn try_skip_char(&mut self) -> bool {
        let rest = self.rest();
        if !rest.starts_with('\'') {
            return false;
        }
        let Some(end) = char_literal_len(rest) else {
            return false;
        };
        self.index += end;
        true
    }
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn char_literal_len(rest: &str) -> Option<usize> {
    let mut chars = rest.chars();
    if chars.next() != Some('\'') {
        return None;
    }
    let payload = chars.next()?;
    if payload != '\\' {
        if payload == '\'' {
            return None;
        }
        let after_payload = 1 + payload.len_utf8();
        return rest[after_payload..].starts_with('\'').then_some(after_payload + 1);
    }
    let escaped = chars.next()?;
    let after_payload = if escaped == 'u' {
        if chars.next() != Some('{') {
            return None;
        }
        for hex in chars.by_ref() {
            if hex == '}' {
                break;
            }
            if !hex.is_ascii_hexdigit() {
                return None;
            }
        }
        1 + rest[1..].find('}')? + 1
    } else {
        1 + '\\'.len_utf8() + escaped.len_utf8()
    };
    rest[after_payload..].starts_with('\'').then_some(after_payload + 1)
}

#[cfg(test)]
mod tests {
    use super::tests_without_assertions;

    #[test]
    fn empty_input_returns_empty() {
        assert!(tests_without_assertions("").is_empty());
    }

    #[test]
    fn empty_test_is_listed_and_assert_eq_and_helper_are_omitted() {
        let source = "\
fn helper() {
    let _ = 1;
}

#[test]
fn test_empty() {}

#[test]
fn test_checked() {
    assert_eq!(1, 1);
}
";
        assert_eq!(tests_without_assertions(source), ["test_empty"]);
    }

    #[test]
    fn lists_test_prefix_and_test_attribute_in_source_order() {
        let source = "\
fn test_ne() {
    assert_ne!(1, 2);
}

#[test]
fn plain_gap() {}

fn test_bool() {
    assert!(ready);
}

fn test_later() {}

fn helper() {}
";
        assert_eq!(tests_without_assertions(source), ["plain_gap", "test_later"]);
    }

    #[test]
    fn nested_fn_does_not_end_the_body_before_assert_eq() {
        let source = "\
fn test_outer() {
    fn helper() {}
    assert_eq!(1, 1);
}

fn test_after() {}
";
        assert_eq!(tests_without_assertions(source), ["test_after"]);
    }

    #[test]
    fn same_line_assert_eq_is_omitted() {
        let source = "#[test]\nfn test_same() { assert_eq!(1, 1); }\n#[test]\nfn test_empty() {}\n";
        assert_eq!(tests_without_assertions(source), ["test_empty"]);
    }

    #[test]
    fn module_test_without_an_assertion_is_listed() {
        let source = "\
mod tests {
    fn helper() {}

    #[test]
    fn test_empty() {}
}
";
        assert_eq!(tests_without_assertions(source), ["test_empty"]);
    }
}
