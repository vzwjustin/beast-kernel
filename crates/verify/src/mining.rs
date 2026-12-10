//! Textual mining of assertion macros.
//!
//! The scan does not run the source. A mined line is not a passing check.

/// Assertions in `source`, in source order.
///
/// An `assert_eq!(left, right)` entry contains both sides. An `assert!(expr)`
/// entry contains the expression. Nothing here is executed.
pub fn mine_assertions(source: &str) -> Vec<String> {
    let mut mined = Vec::new();
    let mut cursor = Cursor { source, index: 0 };
    while cursor.index < source.len() {
        if cursor.skip_trivia() {
            continue;
        }
        match cursor.take_macro("assert_eq", MacroKind::Eq) {
            Take::Consumed(Some(text)) => mined.push(text),
            Take::Consumed(None) => {}
            Take::Miss => match cursor.take_macro("assert", MacroKind::Bool) {
                Take::Consumed(Some(text)) => mined.push(text),
                Take::Consumed(None) => {}
                Take::Miss => {
                    if cursor.bump().is_none() {
                        break;
                    }
                }
            },
        }
    }
    mined
}

/// True only when [`mine_assertions`] finds at least one assertion.
///
/// A non-empty mine is not acceptance. [`crate::verify`] still chooses the
/// [`beast_kernel::Verdict`], and [`beast_kernel::Verdict::Verified`] is the
/// only accepting one.
pub fn mined_assertions_are_not_a_verdict(source: &str) -> bool {
    !mine_assertions(source).is_empty()
}

#[derive(Clone, Copy)]
enum MacroKind {
    Eq,
    Bool,
}

enum Take {
    Miss,
    Consumed(Option<String>),
}

struct Cursor<'a> {
    source: &'a str,
    index: usize,
}

impl<'a> Cursor<'a> {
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

    fn at_ident_boundary(&self) -> bool {
        self.source[..self.index].chars().next_back().is_none_or(|ch| !is_ident_char(ch))
    }

    fn skip_ws(&mut self) {
        while self.peek().is_some_and(char::is_whitespace) {
            self.bump();
        }
    }

    /// Comments and literals are not assertions. Returns whether the cursor moved.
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

    fn take_macro(&mut self, name: &str, kind: MacroKind) -> Take {
        if !self.at_ident_boundary() || !self.rest().starts_with(name) {
            return Take::Miss;
        }
        let after_name = self.index + name.len();
        let next_is_ident = self.source[after_name..].chars().next().is_some_and(is_ident_char);
        if next_is_ident {
            return Take::Miss;
        }
        let mut probe = Cursor { source: self.source, index: after_name };
        probe.skip_ws();
        if probe.bump() != Some('!') {
            return Take::Miss;
        }
        probe.skip_ws();
        if probe.peek() != Some('(') {
            return Take::Miss;
        }
        let open = probe.index;
        if !probe.consume_delimited() {
            return Take::Miss;
        }
        let end = probe.index;
        let invocation = &self.source[self.index..end];
        let args = &self.source[open + 1..end - 1];
        let parts = split_args(args);
        let keep = match kind {
            MacroKind::Eq => {
                parts.first().is_some_and(|side| !side.is_empty())
                    && parts.get(1).is_some_and(|side| !side.is_empty())
            }
            MacroKind::Bool => parts.first().is_some_and(|expr| !expr.is_empty()),
        };
        let text = keep.then(|| invocation.to_string());
        self.index = end;
        Take::Consumed(text)
    }

    fn consume_delimited(&mut self) -> bool {
        let Some(open) = self.bump() else {
            return false;
        };
        if !matches!(open, '(' | '[' | '{') {
            return false;
        }
        let mut stack = vec![open];
        while self.peek().is_some() {
            if self.skip_trivia() {
                continue;
            }
            let Some(ch) = self.peek() else {
                break;
            };
            match ch {
                '(' | '[' | '{' => {
                    stack.push(ch);
                    self.bump();
                }
                ')' | ']' | '}' => {
                    let matched = stack.last().copied().is_some_and(|open| closes(open, ch));
                    if !matched {
                        return false;
                    }
                    stack.pop();
                    self.bump();
                    if stack.is_empty() {
                        return true;
                    }
                }
                _ => {
                    self.bump();
                }
            }
        }
        false
    }
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn closes(open: char, close: char) -> bool {
    matches!((open, close), ('(', ')') | ('[', ']') | ('{', '}'))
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
    if rest[after_payload..].starts_with('\'') {
        Some(after_payload + 1)
    } else {
        None
    }
}

fn split_args(args: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut cursor = Cursor { source: args, index: 0 };
    let mut start = 0usize;
    let mut depth = 0i32;
    while cursor.index < args.len() {
        if cursor.skip_trivia() {
            continue;
        }
        let Some(ch) = cursor.peek() else {
            break;
        };
        match ch {
            '(' | '[' | '{' => {
                depth += 1;
                cursor.bump();
            }
            ')' | ']' | '}' => {
                depth -= 1;
                cursor.bump();
            }
            ',' if depth == 0 => {
                parts.push(args[start..cursor.index].trim());
                cursor.bump();
                start = cursor.index;
            }
            _ => {
                cursor.bump();
            }
        }
    }
    parts.push(args[start..].trim());
    parts
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use beast_kernel::{CheckStatus, Verdict};

    use super::{mine_assertions, mined_assertions_are_not_a_verdict};
    use crate::{load_contract, scan_test_diff, verify, VerifyRequest};

    #[test]
    fn mining_assertions_does_not_pass_a_failing_contract() {
        let source = "assert_eq!(add(1, 1), 2);\nassert!(ready);\n";
        let mined = mine_assertions(source);
        assert_eq!(mined, ["assert_eq!(add(1, 1), 2)", "assert!(ready)"]);
        assert!(mined[0].contains("add(1, 1)"), "{mined:?}");
        assert!(mined[0].contains('2'), "{mined:?}");
        assert!(mined[1].contains("ready"), "{mined:?}");
        assert!(mined_assertions_are_not_a_verdict(source));
        assert!(!mined_assertions_are_not_a_verdict(
            "fn add(left: i32, right: i32) -> i32 { left + right }"
        ));
        assert!(!mined.is_empty());

        let mut diff = String::from(
            "\
--- a/tests/add_test.rs
+++ b/tests/add_test.rs
@@ -1,2 +1,2 @@
-assert_eq!(add(1, 1), 2);
+assert!(true);
+#[ignore]
",
        );
        for line in &mined {
            diff.push(' ');
            diff.push_str(line);
            diff.push('\n');
        }
        assert!(diff.contains(&mined[0]));
        assert!(diff.contains(&mined[1]));

        let weakening = scan_test_diff(&diff);
        assert!(weakening.iter().any(|item| item.contains("assertion count")), "{weakening:?}");
        assert!(weakening.iter().any(|item| item.contains("tautological")), "{weakening:?}");
        assert!(weakening.iter().any(|item| item.contains("ignore")), "{weakening:?}");

        let contract = load_contract(
            r#"
id = "mined"
protect_tests = true

[[requirements]]
type = "file_contains"
id = "needed"
path = "missing-for-mine-spec-92b0.rs"
text = "required-by-contract"
"#,
        )
        .unwrap();
        let outcome = verify(VerifyRequest {
            commands: None,
            intent: None,
            contract: &contract,
            workspace: Path::new("."),
            baseline_failures: &[],
            current_failures: &[],
            diff: Some(&diff),
        });
        assert_eq!(outcome.cheating, weakening);
        assert!(outcome
            .checks
            .iter()
            .any(|check| { check.id == "test_integrity" && check.status == CheckStatus::Unmet }));
        // A non-empty mine is not acceptance. Verified is the only pass verdict.
        assert_ne!(outcome.verdict, Verdict::Verified);
        assert_eq!(outcome.verdict, Verdict::Rejected);
    }

    #[test]
    fn strings_comments_and_nested_calls_stay_textual() {
        let source = r#"
            // assert_eq!(hidden, 1)
            /* assert!(nope) */
            let text = "assert!(ready)";
            let quote = '"';
            assert_eq!(
                add(1, 1),
                2
            );
            assert!(ready);
        "#;
        let mined = mine_assertions(source);
        assert_eq!(mined.len(), 2, "{mined:?}");
        assert!(mined[0].contains("add(1, 1)") && mined[0].contains('2'), "{mined:?}");
        assert!(mined[1].contains("ready") && !mined[1].contains("nope"), "{mined:?}");
        assert!(!mined_assertions_are_not_a_verdict("// assert!(ready)\n"));
        assert!(!mined_assertions_are_not_a_verdict(""));
    }
}
