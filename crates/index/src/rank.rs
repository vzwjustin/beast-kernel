//! Lexical ranking of the indexed definitions against a task description.
//!
//! [`rank_symbols`] takes free text such as "retry failed provider requests
//! with backoff" and returns the definitions whose name, path, or comment best
//! share its words, best first, each with the parts of its score. This is
//! word matching, not understanding: there are no embeddings, no model, and no
//! synonyms, so a definition that never uses the task's words (or their light
//! stems) is not found, and a misleading name ranks as well as an honest one.
//! Nothing calls this on its own. It runs only when a user runs
//! `beast code-search` or a model asks the `code_index` tool for `search`; no
//! ranked symbol is put into a run's context automatically.
//!
//! # Scoring
//!
//! Every non-call symbol of the index is one document with three fields:
//!
//! * `name`: the symbol's name, split into words (`retry_request` and
//!   `retryRequest` both give `retry`, `request`);
//! * `path`: the file path without its extension, split the same way;
//! * `doc`: the comment lines directly above the definition (`//`, `///`,
//!   `/* */`, `#`; Rust attributes in between are skipped), plus a Python
//!   docstring that opens the body. The index does not keep comments, so these
//!   are read from the source file under the root given in [`RankOptions`]; with
//!   no root the `doc` field is empty.
//!
//! Query and document words are lowercased and lightly stemmed by [`stem`]
//! (plural, `-ing`, `-ed`, trailing `e`), and the query drops a short list of
//! stop words. For each query word `t` and each field `f` the score adds
//!
//! ```text
//! boost(f) * idf(t) * tf * (K1 + 1) / (tf + K1 * (1 - B + B * len_f / avg_len_f))
//! idf(t)   = ln(1 + (N - df + 0.5) / (df + 0.5))
//! ```
//!
//! which is the BM25 term weight, with `tf` the count of `t` in the field,
//! `len_f` the field's word count, `N` the number of definitions, and `df` the
//! number of definitions that have `t` in any field. A rare word therefore
//! weighs more than a common one. The boosts are [`NAME_BOOST`],
//! [`PATH_BOOST`], and [`DOC_BOOST`], so a name match outweighs a path-only
//! match.
//!
//! Two small nudges are added only to a definition that already matched at
//! least one word, so they reorder matches and never create one: `callers`
//! is [`CALLER_WEIGHT`] times `ln(1 + c)`, capped at [`CALLER_CAP`], where `c`
//! is the number of recorded call sites with the same name (by name only: the
//! index does not resolve which definition a call reaches), and `dirty` is
//! [`DIRTY_BONUS`] when the caller says the file has uncommitted changes.
//!
//! Ties (scores equal to six decimals) break by path, then line, then name, so
//! the same index and query always give the same order.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use crate::{CodeIndex, Symbol};

/// Weight of a word found in the symbol's name.
pub const NAME_BOOST: f64 = 3.0;
/// Weight of a word found in the symbol's file path.
pub const PATH_BOOST: f64 = 1.0;
/// Weight of a word found in the comment above the symbol.
pub const DOC_BOOST: f64 = 1.5;
/// BM25 term-frequency saturation.
pub const K1: f64 = 1.2;
/// BM25 length normalisation.
pub const B: f64 = 0.75;
/// Scale of the call-site nudge.
pub const CALLER_WEIGHT: f64 = 0.3;
/// The most the call-site nudge can add.
pub const CALLER_CAP: f64 = 1.0;
/// Added for a definition in a file with uncommitted changes.
pub const DIRTY_BONUS: f64 = 0.5;
/// The most comment lines read above one definition.
const DOC_LINES: usize = 20;

const STOP_WORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in", "into", "is", "it", "of",
    "on", "or", "that", "the", "this", "to", "with",
];

/// Split `text` into lowercase words: on anything that is not a letter or a
/// digit, at `snake_case` and `kebab-case` joins, and at `camelCase` humps
/// (`HTTPServer` gives `http`, `server`). A word of one character is dropped.
#[must_use]
pub fn tokenize(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    for piece in text.split(|c: char| !c.is_alphanumeric()) {
        let chars: Vec<char> = piece.chars().collect();
        let mut start = 0;
        for i in 1..=chars.len() {
            let boundary = i == chars.len() || {
                let (prev, cur) = (chars[i - 1], chars[i]);
                (prev.is_lowercase() && cur.is_uppercase())
                    || (prev.is_uppercase()
                        && cur.is_uppercase()
                        && chars.get(i + 1).is_some_and(|next| next.is_lowercase()))
            };
            if boundary {
                let word: String = chars[start..i].iter().collect::<String>().to_lowercase();
                if word.chars().count() > 1 {
                    words.push(word);
                }
                start = i;
            }
        }
    }
    words
}

/// A light English stemmer, applied to the query and the documents alike so
/// they meet in the same form. It handles `-ies`/`-ied` to `y`, plural `-s`
/// and `-es`, `-ing` and `-ed` (with a doubled final consonant undone), and a
/// trailing `e`: `retries`, `retried`, and `retry` agree, as do `caching`,
/// `cached`, and `cache`. It is not a full stemmer; `provider` and `provide`
/// stay apart. Words shorter than four letters and non-ASCII words are left as
/// they are.
#[must_use]
pub fn stem(word: &str) -> String {
    if !word.is_ascii() || word.len() < 4 {
        return word.to_string();
    }
    let mut stem = word.to_string();
    let mut verb_suffix = false;
    if stem.len() > 4 && (stem.ends_with("ies") || stem.ends_with("ied")) {
        stem.truncate(stem.len() - 3);
        stem.push('y');
    } else if stem.ends_with("sses")
        || (stem.len() > 4
            && stem.ends_with("es")
            && ["s", "x", "z", "ch", "sh"].iter().any(|end| stem[..stem.len() - 2].ends_with(end)))
    {
        stem.truncate(stem.len() - 2);
    } else if stem.ends_with('s')
        && !["ss", "us", "is"].iter().any(|end| stem.ends_with(end))
        && stem.len() > 3
    {
        stem.pop();
    } else if stem.len() > 5 && stem.ends_with("ing") && has_vowel(&stem[..stem.len() - 3]) {
        stem.truncate(stem.len() - 3);
        verb_suffix = true;
    } else if stem.len() > 4 && stem.ends_with("ed") && has_vowel(&stem[..stem.len() - 2]) {
        stem.truncate(stem.len() - 2);
        verb_suffix = true;
    }
    if verb_suffix {
        let bytes = stem.as_bytes();
        let n = bytes.len();
        if n >= 2
            && bytes[n - 1] == bytes[n - 2]
            && !matches!(bytes[n - 1], b'l' | b's' | b'z' | b'a' | b'e' | b'i' | b'o' | b'u')
        {
            stem.pop();
        }
    }
    if stem.len() > 4 && stem.ends_with('e') {
        stem.pop();
    }
    stem
}

fn has_vowel(text: &str) -> bool {
    text.chars().any(|c| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u' | 'y'))
}

/// The stemmed words of a document field.
fn field_terms(text: &str) -> Vec<String> {
    tokenize(text).iter().map(|word| stem(word)).collect()
}

/// The stemmed query words the ranking will look for: stop words removed,
/// repeats removed, in the order first written. Empty when the text holds no
/// searchable word.
#[must_use]
pub fn query_terms(query: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    tokenize(query)
        .into_iter()
        .filter(|word| !STOP_WORDS.contains(&word.as_str()))
        .map(|word| stem(&word))
        .filter(|term| seen.insert(term.clone()))
        .collect()
}

/// What to rank with, besides the index.
#[derive(Clone, Copy, Debug)]
pub struct RankOptions<'a> {
    /// The most hits to return.
    pub limit: usize,
    /// The directory the index paths are relative to. With it, comments above
    /// each definition are read from disk and scored; without it they are not.
    pub root: Option<&'a Path>,
    /// Paths with uncommitted changes, relative to the same root. `None` when
    /// that is unknown, which gives no dirty bonus to anything.
    pub dirty: Option<&'a BTreeSet<String>>,
}

/// The parts of one hit's score. `name`, `path`, and `doc` are the BM25 sums
/// described in the module documentation, boost included.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ScoreParts {
    pub name: f64,
    pub path: f64,
    pub doc: f64,
    pub callers: f64,
    pub dirty: f64,
}

impl ScoreParts {
    fn lexical(&self) -> f64 {
        self.name + self.path + self.doc
    }

    #[must_use]
    pub fn total(&self) -> f64 {
        self.lexical() + self.callers + self.dirty
    }
}

/// One query word and the fields it was found in, for one hit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchedTerm {
    pub term: String,
    pub fields: Vec<&'static str>,
}

/// A ranked definition with the reason for its score.
#[derive(Clone, Debug, PartialEq)]
pub struct RankedSymbol {
    pub name: String,
    pub kind: String,
    pub path: String,
    pub line: u32,
    /// Recorded call sites with this name, anywhere in the index.
    pub call_sites: usize,
    pub dirty: bool,
    pub parts: ScoreParts,
    pub score: f64,
    pub matched: Vec<MatchedTerm>,
}

impl RankedSymbol {
    /// One line: where the symbol is, its score, and every part of it.
    #[must_use]
    pub fn explain(&self) -> String {
        let matched = self
            .matched
            .iter()
            .map(|m| format!("{}[{}]", m.term, m.fields.join(",")))
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "{}:{} {} ({}) score {:.2} = name {:.2} + path {:.2} + doc {:.2} + callers {:.2} \
             ({} call site(s) by name) + dirty {:.2}; matched {matched}",
            self.path,
            self.line,
            self.name,
            self.kind,
            self.score,
            self.parts.name,
            self.parts.path,
            self.parts.doc,
            self.parts.callers,
            self.call_sites,
            self.parts.dirty,
        )
    }
}

struct Doc<'a> {
    symbol: &'a Symbol,
    /// Stemmed words of the name, path, and comment.
    fields: [Vec<String>; 3],
}

const FIELD_NAMES: [&str; 3] = ["name", "path", "doc"];
const FIELD_BOOSTS: [f64; 3] = [NAME_BOOST, PATH_BOOST, DOC_BOOST];

/// Rank the definitions of `index` against `query`, best first, at most
/// `options.limit`. A definition that shares no word with the query is not
/// returned, so the result can be shorter than the limit, or empty (also when
/// the query holds no searchable word). Calls are not ranked: only the
/// definitions they reach by name count them.
#[must_use]
pub fn rank_symbols(
    index: &CodeIndex,
    query: &str,
    options: &RankOptions<'_>,
) -> Vec<RankedSymbol> {
    let terms = query_terms(query);
    if terms.is_empty() || options.limit == 0 {
        return Vec::new();
    }
    let mut call_sites: HashMap<&str, usize> = HashMap::new();
    for symbol in index.symbols.iter().filter(|symbol| symbol.kind == "call") {
        *call_sites.entry(symbol.name.as_str()).or_default() += 1;
    }
    let docs = build_docs(index, options.root);
    let n = docs.len() as f64;
    let mut lengths = [0.0f64; 3];
    for doc in &docs {
        for (total, field) in lengths.iter_mut().zip(&doc.fields) {
            *total += field.len() as f64;
        }
    }
    let averages = lengths.map(|total| if docs.is_empty() { 1.0 } else { (total / n).max(1.0) });
    let idf: Vec<f64> = terms
        .iter()
        .map(|term| {
            let df = docs
                .iter()
                .filter(|doc| doc.fields.iter().any(|field| field.contains(term)))
                .count() as f64;
            (1.0 + (n - df + 0.5) / (df + 0.5)).ln()
        })
        .collect();

    let mut ranked = Vec::new();
    for doc in &docs {
        let mut sums = [0.0f64; 3];
        let mut matched = Vec::new();
        for (term, idf) in terms.iter().zip(&idf) {
            let mut fields = Vec::new();
            for f in 0..3 {
                let tf = doc.fields[f].iter().filter(|word| *word == term).count() as f64;
                if tf == 0.0 {
                    continue;
                }
                let length = doc.fields[f].len() as f64;
                let norm = tf * (K1 + 1.0) / (tf + K1 * (1.0 - B + B * length / averages[f]));
                sums[f] += FIELD_BOOSTS[f] * idf * norm;
                fields.push(FIELD_NAMES[f]);
            }
            if !fields.is_empty() {
                matched.push(MatchedTerm { term: term.clone(), fields });
            }
        }
        if matched.is_empty() {
            continue;
        }
        let symbol = doc.symbol;
        let calls = call_sites.get(symbol.name.as_str()).copied().unwrap_or(0);
        let dirty = options.dirty.is_some_and(|set| set.contains(&symbol.path));
        let parts = ScoreParts {
            name: sums[0],
            path: sums[1],
            doc: sums[2],
            callers: (CALLER_WEIGHT * (1.0 + calls as f64).ln()).min(CALLER_CAP),
            dirty: if dirty { DIRTY_BONUS } else { 0.0 },
        };
        ranked.push(RankedSymbol {
            name: symbol.name.clone(),
            kind: symbol.kind.clone(),
            path: symbol.path.clone(),
            line: symbol.line,
            call_sites: calls,
            dirty,
            score: parts.total(),
            parts,
            matched,
        });
    }
    ranked.sort_by(|a, b| {
        micro(b.score)
            .cmp(&micro(a.score))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.name.cmp(&b.name))
    });
    ranked.truncate(options.limit);
    ranked
}

/// A score in millionths, so scores that differ only by float noise tie.
fn micro(score: f64) -> i64 {
    (score * 1_000_000.0).round() as i64
}

/// One document per distinct definition (path, line, name) in index order.
fn build_docs<'a>(index: &'a CodeIndex, root: Option<&Path>) -> Vec<Doc<'a>> {
    let mut files: HashMap<&str, Option<Vec<String>>> = HashMap::new();
    let mut seen = HashSet::new();
    let mut docs = Vec::new();
    for symbol in &index.symbols {
        if symbol.kind == "call"
            || !seen.insert((symbol.path.as_str(), symbol.line, symbol.name.as_str()))
        {
            continue;
        }
        let comment = root
            .and_then(|root| {
                let lines = files.entry(symbol.path.as_str()).or_insert_with(|| {
                    fs::read_to_string(root.join(&symbol.path))
                        .ok()
                        .map(|text| text.lines().map(str::to_string).collect())
                });
                lines.as_deref()
            })
            .map(|lines| doc_text(lines, symbol.line, &symbol.path))
            .unwrap_or_default();
        let without_extension = match symbol.path.rsplit_once('.') {
            Some((stem, extension)) if !extension.contains('/') => stem,
            _ => symbol.path.as_str(),
        };
        docs.push(Doc {
            symbol,
            fields: [
                field_terms(&symbol.name),
                field_terms(without_extension),
                field_terms(&comment),
            ],
        });
    }
    docs
}

/// The comment text for the definition that starts on 1-based `line`: the
/// contiguous comment lines above it, then a Python docstring below it.
fn doc_text(lines: &[String], line: u32, path: &str) -> String {
    let rust = path.ends_with(".rs");
    let python = path.ends_with(".py");
    let def = (line as usize).saturating_sub(1);
    let mut text = Vec::new();
    let mut i = def.min(lines.len());
    while i > 0 && text.len() < DOC_LINES {
        let above = lines[i - 1].trim();
        if above.is_empty() {
            break;
        }
        if rust && above.starts_with("#[") {
            i -= 1;
        } else if above.starts_with("//")
            || above.starts_with("/*")
            || above.starts_with("* ")
            || above == "*"
            || above.starts_with("*/")
            || (!rust && above.starts_with('#'))
        {
            text.push(above);
            i -= 1;
        } else {
            break;
        }
    }
    if python {
        text.extend(python_docstring(lines, def));
    }
    text.join(" ")
}

/// The lines of the docstring that opens the body of the `def` at 0-based
/// index `def`, if there is one within a few lines of the signature's end.
fn python_docstring(lines: &[String], def: usize) -> Vec<&str> {
    let Some(signature_end) = (def..lines.len().min(def + 10))
        .find(|&k| lines[k].trim_end().trim_end_matches('\\').ends_with(':'))
    else {
        return Vec::new();
    };
    let Some(first) = (signature_end + 1..lines.len()).find(|&k| !lines[k].trim().is_empty())
    else {
        return Vec::new();
    };
    let opener = lines[first].trim().trim_start_matches(['r', 'R', 'u', 'U']);
    let Some(quote) = ["\"\"\"", "'''"].into_iter().find(|quote| opener.starts_with(quote)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (offset, line) in lines[first..].iter().take(DOC_LINES).enumerate() {
        out.push(line.trim());
        let closes =
            if offset == 0 { opener[quote.len()..].contains(quote) } else { line.contains(quote) };
        if closes {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ParserKind, Relationship};

    fn def(name: &str, path: &str, line: u32) -> Symbol {
        Symbol {
            name: name.into(),
            kind: "fn".into(),
            path: path.into(),
            line,
            end_line: 0,
            relationship: Relationship::Parsed,
            parser: ParserKind::TreeSitter,
            call_form: None,
        }
    }

    fn call(name: &str, path: &str, line: u32) -> Symbol {
        Symbol { kind: "call".into(), ..def(name, path, line) }
    }

    fn index(symbols: Vec<Symbol>) -> CodeIndex {
        CodeIndex { symbols, ..CodeIndex::default() }
    }

    fn rank(index: &CodeIndex, query: &str) -> Vec<RankedSymbol> {
        rank_symbols(index, query, &RankOptions { limit: 10, root: None, dirty: None })
    }

    fn names(ranked: &[RankedSymbol]) -> Vec<&str> {
        ranked.iter().map(|hit| hit.name.as_str()).collect()
    }

    #[test]
    fn tokenizer_splits_snake_camel_acronyms_paths_and_drops_single_letters() {
        assert_eq!(tokenize("retry_request"), ["retry", "request"]);
        assert_eq!(tokenize("retryRequest"), ["retry", "request"]);
        assert_eq!(tokenize("RetryRequest"), ["retry", "request"]);
        assert_eq!(tokenize("HTTPServer"), ["http", "server"]);
        assert_eq!(tokenize("parseHTTPResponse2"), ["parse", "http", "response2"]);
        assert_eq!(tokenize("src/provider/back-off.rs"), ["src", "provider", "back", "off", "rs"]);
        assert_eq!(tokenize("a_b c"), Vec::<String>::new());
        assert_eq!(tokenize(""), Vec::<String>::new());
    }

    #[test]
    fn stemmer_joins_plain_inflections_and_leaves_short_or_unrelated_words() {
        for (word, expected) in [
            ("retries", "retry"),
            ("retried", "retry"),
            ("retry", "retry"),
            ("failed", "fail"),
            ("requests", "request"),
            ("caching", "cach"),
            ("cached", "cach"),
            ("cache", "cach"),
            ("caches", "cach"),
            ("running", "run"),
            ("stopped", "stop"),
            ("status", "status"),
            ("class", "class"),
            ("string", "string"),
            ("use", "use"),
            ("backoff", "backoff"),
        ] {
            assert_eq!(stem(word), expected, "{word}");
        }
    }

    #[test]
    fn query_terms_drop_stop_words_and_repeats_and_keep_order() {
        assert_eq!(
            query_terms("Retry the failed provider requests, with backoff and retry"),
            ["retry", "fail", "provider", "request", "backoff"]
        );
        assert!(query_terms("the of a").is_empty());
    }

    #[test]
    fn a_name_match_beats_a_path_only_match() {
        let idx = index(vec![
            def("unrelated", "src/backoff.rs", 1),
            def("backoff_delay", "src/timing.rs", 1),
            def("filler_one", "src/other.rs", 1),
            def("filler_two", "src/more.rs", 1),
        ]);
        let ranked = rank(&idx, "backoff");
        assert_eq!(names(&ranked), ["backoff_delay", "unrelated"]);
        assert!(ranked[0].parts.name > 0.0 && ranked[0].parts.path == 0.0);
        assert!(ranked[1].parts.name == 0.0 && ranked[1].parts.path > 0.0);
        assert!(ranked[0].score > ranked[1].score);
    }

    #[test]
    fn a_rare_term_outweighs_a_common_one() {
        let mut symbols = vec![def("send_widget", "a.rs", 1), def("send_gizmo", "b.rs", 1)];
        for i in 0..8 {
            symbols.push(def(&format!("send_item_{i}"), &format!("c{i}.rs"), 1));
        }
        // One definition has the rare word, one the common word, both once in
        // a two-word name.
        symbols.push(def("gizmo_only", "d.rs", 1));
        let idx = index(symbols);
        let ranked = rank(&idx, "send gizmo");
        // `send_gizmo` has both words; `gizmo_only` has only the rare one and
        // must beat every definition that has only the common one.
        assert_eq!(ranked[0].name, "send_gizmo");
        assert_eq!(ranked[1].name, "gizmo_only");
        assert!(ranked[1].score > ranked[2].score, "{ranked:?}");
        assert!(ranked[2..].iter().all(|hit| hit.name.starts_with("send_")));
    }

    #[test]
    fn equal_scores_tie_break_by_path_then_line_then_name() {
        let idx = index(vec![
            def("poll", "z.rs", 1),
            def("poll", "a.rs", 9),
            def("poll", "a.rs", 2),
            def("poll", "m.rs", 1),
        ]);
        let ranked = rank(&idx, "poll");
        let order: Vec<(&str, u32)> =
            ranked.iter().map(|hit| (hit.path.as_str(), hit.line)).collect();
        assert_eq!(order, [("a.rs", 2), ("a.rs", 9), ("m.rs", 1), ("z.rs", 1)]);
        // Same input, same output, whatever the index order.
        let mut reversed = idx.symbols.clone();
        reversed.reverse();
        let again = rank(&index(reversed), "poll");
        assert_eq!(ranked, again);
    }

    #[test]
    fn call_sites_and_dirty_files_only_reorder_symbols_that_matched() {
        let idx = index(vec![
            def("flush", "a.rs", 1),
            def("flush", "b.rs", 1),
            def("other", "a.rs", 5),
            call("other", "c.rs", 1),
            call("other", "c.rs", 2),
        ]);
        let dirty: BTreeSet<String> = ["b.rs".to_string()].into();
        let options = RankOptions { limit: 10, root: None, dirty: Some(&dirty) };
        let ranked = rank_symbols(&idx, "flush", &options);
        // The called symbol `other` shares no word, so it is absent.
        assert_eq!(ranked.len(), 2);
        assert_eq!(ranked[0].path, "b.rs");
        assert!(ranked[0].dirty && ranked[0].parts.dirty == DIRTY_BONUS);
        assert!(!ranked[1].dirty && ranked[1].parts.dirty == 0.0);
        // Without the dirty set the tie falls back to the path.
        assert_eq!(rank(&idx, "flush")[0].path, "a.rs");

        let idx =
            index(vec![def("flush", "a.rs", 1), def("flush", "b.rs", 1), call("flush", "x.rs", 3)]);
        let ranked = rank(&idx, "flush");
        // The call-site count is by name, so both definitions get it equally.
        assert_eq!(ranked[0].call_sites, 1);
        assert_eq!(ranked[1].call_sites, 1);
        assert!(ranked[0].parts.callers > 0.0 && ranked[0].parts.callers <= CALLER_CAP);
    }

    #[test]
    fn parts_add_up_to_the_score_and_the_explanation_names_them() {
        let idx = index(vec![def("retry_request", "src/net.rs", 7), def("noise", "src/x.rs", 1)]);
        let ranked = rank(&idx, "retry requests");
        assert_eq!(ranked.len(), 1);
        let hit = &ranked[0];
        let sum =
            hit.parts.name + hit.parts.path + hit.parts.doc + hit.parts.callers + hit.parts.dirty;
        assert!((hit.score - sum).abs() < 1e-12);
        assert_eq!(
            hit.matched,
            [
                MatchedTerm { term: "retry".into(), fields: vec!["name"] },
                MatchedTerm { term: "request".into(), fields: vec!["name"] },
            ]
        );
        let text = hit.explain();
        assert!(text.starts_with("src/net.rs:7 retry_request (fn) score "), "{text}");
        assert!(text.contains("= name ") && text.contains("+ path 0.00"), "{text}");
        assert!(text.ends_with("matched retry[name] request[name]"), "{text}");
    }

    #[test]
    fn empty_query_or_limit_and_no_shared_word_give_nothing() {
        let idx = index(vec![def("alpha", "a.rs", 1)]);
        assert!(rank(&idx, "").is_empty());
        assert!(rank(&idx, "the of").is_empty());
        assert!(rank(&idx, "zebra").is_empty());
        let none = RankOptions { limit: 0, root: None, dirty: None };
        assert!(rank_symbols(&idx, "alpha", &none).is_empty());
        let one = RankOptions { limit: 1, root: None, dirty: None };
        let two = index(vec![def("alpha", "a.rs", 1), def("alpha", "b.rs", 1)]);
        assert_eq!(rank_symbols(&two, "alpha", &one).len(), 1);
    }

    #[test]
    fn comments_above_a_definition_are_scored_when_a_root_is_given() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("net.rs"),
            "/// Wait longer after each failure.\n#[inline]\nfn pause() {}\n\nfn plain() {}\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("job.py"),
            "def settle(x):\n    \"\"\"Throttle after errors\n    more text.\"\"\"\n    return x\n",
        )
        .unwrap();
        let idx = crate::index_path(dir.path()).unwrap();
        let with_root = RankOptions { limit: 10, root: Some(dir.path()), dirty: None };
        let ranked = rank_symbols(&idx, "failure wait", &with_root);
        assert_eq!(names(&ranked), ["pause"], "{ranked:?}");
        assert!(ranked[0].parts.doc > 0.0 && ranked[0].parts.name == 0.0);
        let ranked = rank_symbols(&idx, "throttle", &with_root);
        assert_eq!(names(&ranked), ["settle"], "{ranked:?}");
        assert_eq!(ranked[0].matched[0].fields, ["doc"]);
        // Blank line before `plain`: the comment above `pause` is not its.
        assert!(rank_symbols(&idx, "failure", &with_root).iter().all(|hit| hit.name != "plain"));
        // Without a root the comment is not read at all.
        assert!(rank(&idx, "failure wait").is_empty());
    }
}
