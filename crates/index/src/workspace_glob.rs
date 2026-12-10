//! Workspace member patterns: the globs that `[workspace] members` in a
//! `Cargo.toml` and `workspaces` in a `package.json` accept, matched against the
//! directories on disk with std only.
//!
//! The Cargo dialect follows the `glob` crate that Cargo expands `members` with:
//! `*` and `?` stay inside one path component, `[abc]`, `[a-z]` and `[!abc]` are
//! character classes, and `**` is only valid as a whole component, where it
//! matches the directory itself and every directory beneath it. Hidden
//! directories match like any other. Braces and `^` are literal characters.
//!
//! The npm dialect follows the glob rules `npm` uses for `workspaces`: the same
//! syntax, plus `{a,b}` alternatives (see [`expand_braces`]) and `[^abc]`, a
//! name that starts with `.` matches only a pattern that starts with a literal
//! `.`, and `node_modules` is never entered or matched. Extended globs such as
//! `+(a|b)` and numeric brace ranges are errors, not silent non-matches.
//!
//! Expansion walks the file system: `**` does not follow symbolic links, so a
//! link cannot make the walk loop, and a directory it cannot read is an error.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Which tool's glob rules apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Dialect {
    Cargo,
    Npm,
}

#[derive(Debug)]
enum Token {
    Literal(char),
    AnyChar,
    Star,
    Class { negate: bool, ranges: Vec<(char, char)> },
}

impl Token {
    fn matches_char(&self, c: char) -> bool {
        match self {
            Self::Literal(expected) => *expected == c,
            Self::AnyChar => true,
            Self::Star => false,
            Self::Class { negate, ranges } => {
                ranges.iter().any(|(low, high)| (*low..=*high).contains(&c)) != *negate
            }
        }
    }
}

#[derive(Debug)]
enum Component {
    Literal(String),
    Glob(Vec<Token>),
    /// `**`: the directory itself and every directory below it.
    Recursive,
}

/// Whether `pattern` uses any glob syntax, so it can match more than one path.
pub(crate) fn has_glob_syntax(pattern: &str) -> bool {
    pattern.contains(['*', '?', '['])
}

fn parse_component(text: &str, dialect: Dialect) -> Result<Component, String> {
    if text == "**" {
        return Ok(Component::Recursive);
    }
    if text.contains("**") {
        return Err(format!(
            "pattern component {text:?}: `**` must be a whole path component, as in `dir/**`"
        ));
    }
    if dialect == Dialect::Npm {
        let chars: Vec<char> = text.chars().collect();
        if chars.windows(2).any(|pair| "?*+@!".contains(pair[0]) && pair[1] == '(') {
            return Err(format!("pattern component {text:?}: extended globs are not supported"));
        }
    }
    if !has_glob_syntax(text) {
        return Ok(Component::Literal(text.to_string()));
    }
    let mut tokens = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' => {
                if !matches!(tokens.last(), Some(Token::Star)) {
                    tokens.push(Token::Star);
                }
            }
            '?' => tokens.push(Token::AnyChar),
            '[' => {
                let negation: &[char] = if dialect == Dialect::Npm { &['!', '^'] } else { &['!'] };
                let negate = chars.next_if(|next| negation.contains(next)).is_some();
                let mut ranges = Vec::new();
                let mut closed = false;
                while let Some(low) = chars.next() {
                    if low == ']' {
                        closed = true;
                        break;
                    }
                    let mut high = low;
                    if chars.peek() == Some(&'-') {
                        let mut ahead = chars.clone();
                        ahead.next();
                        if let Some(end) = ahead.next().filter(|end| *end != ']') {
                            chars = ahead;
                            high = end;
                        }
                    }
                    if low > high {
                        return Err(format!(
                            "pattern component {text:?}: the range {low}-{high} is reversed"
                        ));
                    }
                    ranges.push((low, high));
                }
                if !closed || ranges.is_empty() {
                    return Err(format!(
                        "pattern component {text:?}: a `[` needs a matching `]` with a character inside"
                    ));
                }
                tokens.push(Token::Class { negate, ranges });
            }
            other => tokens.push(Token::Literal(other)),
        }
    }
    Ok(Component::Glob(tokens))
}

fn name_matches(tokens: &[Token], name: &str, dialect: Dialect) -> bool {
    let name: Vec<char> = name.chars().collect();
    if dialect == Dialect::Npm
        && name.first() == Some(&'.')
        && !matches!(tokens.first(), Some(Token::Literal('.')))
    {
        return false;
    }
    let (mut token, mut at) = (0, 0);
    let mut backtrack: Option<(usize, usize)> = None;
    while at < name.len() {
        match tokens.get(token) {
            Some(Token::Star) => {
                backtrack = Some((token, at));
                token += 1;
            }
            Some(next) if next.matches_char(name[at]) => {
                token += 1;
                at += 1;
            }
            _ => match backtrack {
                Some((star, from)) => {
                    token = star + 1;
                    at = from + 1;
                    backtrack = Some((star, from + 1));
                }
                None => return false,
            },
        }
    }
    tokens[token..].iter().all(|rest| matches!(rest, Token::Star))
}

/// Never entered or matched: npm ignores `node_modules`, and hidden directories
/// are skipped by `*` and `**` in the npm dialect only.
fn skipped(name: &str, dialect: Dialect, via_wildcard: bool) -> bool {
    dialect == Dialect::Npm && (name == "node_modules" || (via_wildcard && name.starts_with('.')))
}

fn is_dir(path: &Path) -> bool {
    fs::metadata(path).map(|meta| meta.is_dir()).unwrap_or(false)
}

/// The names in `dir`, sorted. A path that is not a directory has none.
fn entry_names(dir: &Path) -> Result<Vec<String>, String> {
    if !is_dir(dir) {
        return Ok(Vec::new());
    }
    let entries =
        fs::read_dir(dir).map_err(|error| format!("could not read {}: {error}", dir.display()))?;
    let mut names: Vec<String> =
        entries.flatten().filter_map(|entry| entry.file_name().into_string().ok()).collect();
    names.sort();
    Ok(names)
}

fn walk(
    dir: &Path,
    components: &[Component],
    dialect: Dialect,
    found: &mut BTreeSet<PathBuf>,
) -> Result<(), String> {
    let Some((first, rest)) = components.split_first() else {
        if is_dir(dir) {
            found.insert(dir.to_path_buf());
        }
        return Ok(());
    };
    match first {
        Component::Literal(name) => {
            if !skipped(name, dialect, false) {
                let next = dir.join(name);
                if next.exists() {
                    walk(&next, rest, dialect, found)?;
                }
            }
        }
        Component::Glob(tokens) => {
            for name in entry_names(dir)? {
                if skipped(&name, dialect, false) || !name_matches(tokens, &name, dialect) {
                    continue;
                }
                let path = dir.join(&name);
                if is_dir(&path) {
                    walk(&path, rest, dialect, found)?;
                }
            }
        }
        Component::Recursive => {
            walk(dir, rest, dialect, found)?;
            for name in entry_names(dir)? {
                let path = dir.join(&name);
                let real_dir = fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir());
                if real_dir && !skipped(&name, dialect, true) {
                    walk(&path, components, dialect, found)?;
                }
            }
        }
    }
    Ok(())
}

/// The directories under `root` that `pattern` matches, in no particular order.
///
/// `pattern` is relative to `root` with `/` separators. Empty and `.`
/// components are ignored. The caller rejects absolute paths and `..` first.
///
/// # Errors
/// When the pattern is malformed for `dialect` or a directory cannot be read.
pub(crate) fn expand(root: &Path, pattern: &str, dialect: Dialect) -> Result<Vec<PathBuf>, String> {
    let components = pattern
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .map(|part| parse_component(part, dialect))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("invalid workspace pattern {pattern:?}: {error}"))?;
    let mut found = BTreeSet::new();
    walk(root, &components, dialect, &mut found)?;
    Ok(found.into_iter().collect())
}

fn components_match(components: &[Component], text: &[&str], dialect: Dialect) -> bool {
    let Some((first, rest)) = components.split_first() else {
        return text.is_empty();
    };
    let Some((name, tail)) = text.split_first() else {
        return matches!(first, Component::Recursive) && components_match(rest, text, dialect);
    };
    match first {
        Component::Literal(expected) => expected == name && components_match(rest, tail, dialect),
        Component::Glob(tokens) => {
            name_matches(tokens, name, dialect) && components_match(rest, tail, dialect)
        }
        Component::Recursive => {
            components_match(rest, text, dialect)
                || (!skipped(name, dialect, true) && components_match(components, tail, dialect))
        }
    }
}

/// Whether `text`, read as a relative path rather than looked up on disk,
/// matches `pattern` (braces included, in the npm dialect). `a/b/**` matches
/// `a/b` itself, as `**` may match nothing. This is the question npm asks when it
/// compares one `workspaces` entry with another.
///
/// # Errors
/// When the pattern is malformed for `dialect`.
pub(crate) fn path_matches(pattern: &str, text: &str, dialect: Dialect) -> Result<bool, String> {
    let alternatives =
        if dialect == Dialect::Npm { expand_braces(pattern)? } else { vec![pattern.to_string()] };
    let text: Vec<&str> = text.split('/').filter(|part| !part.is_empty() && *part != ".").collect();
    for alternative in alternatives {
        let components = alternative
            .split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .map(|part| parse_component(part, dialect))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("invalid workspace pattern {pattern:?}: {error}"))?;
        if components_match(&components, &text, dialect) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Expand `{a,b}` alternatives, as the npm dialect allows: `p/{a,b}/x` gives
/// `p/a/x` and `p/b/x`. Braces nest. A `{` with no closing `}` is a literal.
///
/// # Errors
/// On a numeric range such as `{1..3}`, which is not supported.
pub(crate) fn expand_braces(pattern: &str) -> Result<Vec<String>, String> {
    let Some(open) = pattern.find('{') else {
        return Ok(vec![pattern.to_string()]);
    };
    let mut depth = 0usize;
    let mut close = None;
    let mut commas = Vec::new();
    for (offset, c) in pattern[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + offset);
                    break;
                }
            }
            ',' if depth == 1 => commas.push(open + offset),
            _ => {}
        }
    }
    let Some(close) = close else {
        return Ok(vec![pattern.to_string()]);
    };
    let (prefix, suffix) = (&pattern[..open], &pattern[close + 1..]);
    let mut starts = vec![open + 1];
    starts.extend(commas.iter().map(|comma| comma + 1));
    let mut ends = commas;
    ends.push(close);
    if starts.len() == 1 && pattern[open + 1..close].contains("..") {
        return Err(format!("brace range in {pattern:?} is not supported"));
    }
    let mut out = Vec::new();
    for (start, end) in starts.into_iter().zip(ends) {
        out.extend(expand_braces(&format!("{prefix}{}{suffix}", &pattern[start..end]))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(paths: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for path in paths {
            fs::create_dir_all(dir.path().join(path)).unwrap();
        }
        dir
    }

    fn found(dir: &tempfile::TempDir, pattern: &str, dialect: Dialect) -> Vec<String> {
        let mut names: Vec<String> = expand(dir.path(), pattern, dialect)
            .unwrap()
            .iter()
            .map(|path| path.strip_prefix(dir.path()).unwrap().to_string_lossy().replace('\\', "/"))
            .collect();
        names.sort();
        names
    }

    #[test]
    fn star_stays_in_one_component_and_prefix_and_suffix_stars_match_names() {
        let dir = tree(&["crates/a", "crates/b", "crates/b/deep", "crates/lib-x", "crates/y-lib"]);
        assert_eq!(
            found(&dir, "crates/*", Dialect::Cargo),
            ["crates/a", "crates/b", "crates/lib-x", "crates/y-lib"]
        );
        assert_eq!(found(&dir, "crates/lib-*", Dialect::Cargo), ["crates/lib-x"]);
        assert_eq!(found(&dir, "crates/*-lib", Dialect::Cargo), ["crates/y-lib"]);
        assert_eq!(found(&dir, "crates/*-*", Dialect::Cargo), ["crates/lib-x", "crates/y-lib"]);
        assert_eq!(found(&dir, "cr*/b", Dialect::Cargo), ["crates/b"]);
        assert_eq!(found(&dir, "crates/?", Dialect::Cargo), ["crates/a", "crates/b"]);
        assert_eq!(found(&dir, "crates/[ab]", Dialect::Cargo), ["crates/a", "crates/b"]);
        assert_eq!(found(&dir, "crates/[!a]", Dialect::Cargo), ["crates/b"]);
        assert_eq!(found(&dir, "crates/[a-b]", Dialect::Cargo), ["crates/a", "crates/b"]);
        assert!(found(&dir, "crates/nothing-*", Dialect::Cargo).is_empty());
    }

    #[test]
    fn double_star_matches_the_directory_and_everything_below_it() {
        let dir = tree(&["libs/a/inner", "libs/b", ".hidden/x", "libs/.dot", "node_modules/p"]);
        assert_eq!(
            found(&dir, "libs/**", Dialect::Cargo),
            ["libs", "libs/.dot", "libs/a", "libs/a/inner", "libs/b"]
        );
        assert_eq!(found(&dir, "libs/**/inner", Dialect::Cargo), ["libs/a/inner"]);
        assert_eq!(found(&dir, "**/inner", Dialect::Cargo), ["libs/a/inner"]);
        // The Cargo dialect matches hidden directories and `node_modules` like any other.
        assert!(found(&dir, "**", Dialect::Cargo).contains(&".hidden/x".to_string()));
        assert!(found(&dir, "**", Dialect::Cargo).contains(&"node_modules/p".to_string()));
        // The npm dialect skips both.
        let npm = found(&dir, "**", Dialect::Npm);
        assert!(npm.contains(&"libs/a/inner".to_string()), "{npm:?}");
        assert!(!npm.iter().any(|path| path.contains(".hidden") || path.contains("node_modules")));
        assert!(!npm.contains(&"libs/.dot".to_string()));
        assert_eq!(found(&dir, "libs/*", Dialect::Npm), ["libs/a", "libs/b"]);
        assert_eq!(found(&dir, "libs/.*", Dialect::Npm), ["libs/.dot"]);
    }

    #[test]
    fn malformed_patterns_are_errors_not_silent_non_matches() {
        let dir = tree(&["a"]);
        for bad in ["a**", "**b/x", "a/***", "[abc", "[]", "[z-a]"] {
            let error = expand(dir.path(), bad, Dialect::Cargo).unwrap_err();
            assert!(error.contains("invalid workspace pattern"), "{bad}: {error}");
        }
        for bad in ["+(a|b)", "@(a)", "!(a)"] {
            assert!(expand(dir.path(), bad, Dialect::Npm).is_err(), "{bad}");
        }
        assert!(expand_braces("p/{1..3}").is_err());
    }

    #[test]
    fn a_symbolic_link_is_not_followed_by_double_star() {
        #[cfg(unix)]
        {
            let dir = tree(&["real/inner"]);
            std::os::unix::fs::symlink(dir.path(), dir.path().join("real/loop")).unwrap();
            let all = found(&dir, "**", Dialect::Cargo);
            assert!(all.contains(&"real/inner".to_string()));
            assert!(!all.iter().any(|path| path.starts_with("real/loop/")), "{all:?}");
        }
    }

    #[test]
    fn braces_expand_and_nest_and_an_unclosed_brace_is_literal() {
        assert_eq!(expand_braces("p/{a,b}/x").unwrap(), ["p/a/x", "p/b/x"]);
        assert_eq!(expand_braces("{a,b{c,d}}").unwrap(), ["a", "bc", "bd"]);
        assert_eq!(expand_braces("p/{a").unwrap(), ["p/{a"]);
        assert_eq!(expand_braces("plain").unwrap(), ["plain"]);
        assert_eq!(expand_braces("{a}").unwrap(), ["a"]);
    }

    #[test]
    fn a_pattern_is_matched_against_text_as_npm_compares_entries() {
        let matches =
            |pattern: &str, text: &str| path_matches(pattern, text, Dialect::Npm).unwrap();
        assert!(matches("packages/b/**", "packages/b/a"));
        assert!(matches("packages/b/**", "packages/b"));
        assert!(matches("packages/*", "packages/b"));
        assert!(matches("packages/{a,b}", "packages/b"));
        assert!(matches("packages/b", "packages/b/"));
        assert!(!matches("packages/b", "packages/b/a"));
        assert!(!matches("packages/b/**", "packages/c"));
        assert!(!matches("packages/*", "packages/.hidden"));
        assert!(!matches("**", "node_modules/x"));
        assert!(path_matches("a**", "a", Dialect::Npm).is_err());
    }

    #[test]
    fn the_npm_class_may_be_negated_with_a_caret_and_the_cargo_one_may_not() {
        let dir = tree(&["p/a", "p/b", "p/^"]);
        assert_eq!(found(&dir, "p/[^a]", Dialect::Npm), ["p/^", "p/b"]);
        assert_eq!(found(&dir, "p/[^a]", Dialect::Cargo), ["p/^", "p/a"]);
    }
}
