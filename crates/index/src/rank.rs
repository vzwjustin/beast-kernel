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
//! # Test code
//!
//! A definition in test code has its `name`, `path`, and `doc` parts multiplied
//! by [`TEST_SCALE`], unless the query itself contains the word `test`. Without
//! this, a test named after the behaviour it checks
//! (`a_lockfile_becomes_a_cyclonedx_bill_of_materials`) outranks the code under
//! test, because its long name shares many of the task's words. A definition is
//! test code when any of these holds:
//!
//! * the index recorded it inside a test (`#[test]`, `#[tokio::test]`, a
//!   Python `test_*`, a Go `Test*`);
//! * its path is a test file: a `tests` or `test` directory, `tests.rs`,
//!   `*_test.go`, `test_*.py`, `*_test.py`, `conftest.py`, `*.test.*`, or
//!   `*.spec.*`;
//! * (Rust, with a root) it is inside a `#[cfg(test)] mod name { .. }`, has a
//!   `#[cfg(test)]` or `#[test]`-like attribute above it, or is in the file of a
//!   `#[cfg(test)] mod name;` declared elsewhere. These are read from the source
//!   with the rustfmt layout in mind (a module closes at a line that is only its
//!   indentation and `}`), so unusual formatting can be missed.
//!
//! A function is not called test code for being named `test_*`: the name tells
//! nothing about where it lives, and a production `test_*` helper should not be
//! hidden.
//!
//! # Measured effect
//!
//! `crates/index/tests/rank_eval.rs` ranks 27 task descriptions that were
//! labelled by hand against this repository's own source: 18 `train`
//! queries, used to choose the weights, and 9 `validation` queries, not used
//! to choose them. Numbers are hit@1 / hit@3 / hit@10 / MRR, measured on the
//! repository as it was when they were taken:
//!
//! ```text
//!                                  train               validation          all
//! before any change (K=1.2 B=0.75  .167/.500/.611/.326 .111/.111/.556/.185 .148/.370/.593/.279
//!   name 3, path 1, doc 1.5)
//! + test demotion, scale 0.3       .333/.500/.667/.433 .111/.111/.556/.197 .259/.370/.630/.354
//! + doc boost 1.5 to 2.5 (kept)    .333/.556/.667/.469 .000/.333/.778/.197 .222/.481/.704/.378
//! ```
//!
//! Other changes were tried on the train queries and not kept, because they
//! did not move train hit@3 or MRR by 0.03: test scale 0.5 (train MRR .405) and
//! 0.15 (same as 0.3); a lower length normalisation for names, 0.4 (MRR +.006);
//! halving `impl` blocks (no change); a path boost of 2.0 (MRR +.022, one more
//! first place) and 3.0 (+.027); a doc boost of 4.0 (MRR +.002 over 2.5, and
//! the comment then outweighs the name).
//!
//! Tried later and not kept (train split only, both corpora, measured with the
//! scorer otherwise unchanged): joining adjacent name or path words into one
//! term (`file_system` also gives `filesystem`) lowered train MRR by .009 on
//! `semver` and .012 here; splitting an unknown query word into two known words,
//! and joining two adjacent query words, moved nothing here and lowered `semver`
//! train MRR by .003; a half-weight synonym list of 13 groups lifted this
//! repository's train hit@10 by one query (.611 to .667) and MRR by .005, all of
//! it from the `secret`/`credential`/`password`/`token` group, which was written
//! after reading those queries (without it nothing moved), so it was not kept.
//! The validation split was not read for any of them.
//!
//! What this shows and does not show. It is 27 self-labelled queries on one
//! repository, so it is a smoke test, not a benchmark: one query moves train
//! hit@k by .056 and validation hit@k by .111. The gain on `train` is clear
//! (MRR .326 to .469); on `validation` hit@3 and hit@10 rose by one or two
//! queries while hit@1 fell by one (`apply-patch` went from first to third),
//! and the MRR barely moved (.185 to .197). Eight of the 27 queries still have
//! no labelled definition in the first ten, mostly because the task wording and
//! the code share few words (a "private key files" task against a function named
//! `secret_path`), which a word-matching scorer cannot fix. Some top hits in
//! those misses are arguably also right (`protected_diff_paths` for the
//! "protected paths" task), so the figures may understate quality; the labels
//! were not widened to account for that.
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
/// Weight of a word found in the comment above the symbol. Raised from 1.5 to
/// 2.5 because a comment says in prose what the code does, which is how a task
/// is written; on the train queries hit@3 went from .500 to .556 and MRR from
/// .433 to .469 (4.0 gave MRR .471 and put the comment above the name).
pub const DOC_BOOST: f64 = 2.5;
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
/// What the word-match parts (name, path, doc) of a test definition are
/// multiplied by, unless the query is about tests. See the module
/// documentation, "Test code". On the train queries, 0.5 gave hit@1 .278 and
/// MRR .405, and 0.3 and 0.15 both gave .333 and .433 (before the doc boost),
/// against .167 and .326 with no demotion; 0.3 is the less extreme of the two
/// that tie, so test code that is exactly what the task names still shows.
pub const TEST_SCALE: f64 = 0.3;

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
    /// The definition is test code and its lexical score was scaled by
    /// [`TEST_SCALE`]. False for test code too when the query is about tests.
    pub demoted: bool,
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
        let demoted = if self.demoted {
            format!("; test code, word-match parts x{TEST_SCALE:.2}")
        } else {
            String::new()
        };
        format!(
            "{}:{} {} ({}) score {:.2} = name {:.2} + path {:.2} + doc {:.2} + callers {:.2} \
             ({} call site(s) by name) + dirty {:.2}{demoted}; matched {matched}",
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
    /// Whether the definition is test code; see [`TEST_SCALE`].
    test_code: bool,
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
    // A query that is itself about tests ("fix the flaky retry test") wants
    // test code, so it is not demoted.
    let about_tests = terms.iter().any(|term| term == "test");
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
        let demoted = doc.test_code && !about_tests;
        if demoted {
            sums = sums.map(|sum| sum * TEST_SCALE);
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
            demoted,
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
    let mut test_spans: HashMap<&str, Vec<(u32, u32)>> = HashMap::new();
    for site in &index.tests {
        test_spans.entry(site.path.as_str()).or_default().push((site.line, site.end_line));
    }
    // Read every file that holds a definition once, so a file that a
    // `#[cfg(test)] mod name;` elsewhere names is known before its own
    // definitions are classified.
    let mut files: HashMap<String, Option<SourceFile>> = HashMap::new();
    let mut test_files: HashSet<String> = HashSet::new();
    if let Some(root) = root {
        for symbol in index.symbols.iter().filter(|symbol| symbol.kind != "call") {
            files
                .entry(symbol.path.clone())
                .or_insert_with(|| SourceFile::read(&root.join(&symbol.path), &symbol.path));
        }
        // The file that declares a module may hold no definition itself (a
        // `lib.rs` of `mod` lines), so the files that could declare each
        // file's module are read too.
        let candidates: BTreeSet<String> = files
            .keys()
            .filter(|path| path.ends_with(".rs"))
            .flat_map(|path| declarers(path))
            .collect();
        for path in candidates {
            files.entry(path.clone()).or_insert_with(|| SourceFile::read(&root.join(&path), &path));
        }
        for (path, file) in &files {
            for module in file.iter().flat_map(|file| &file.test_modules) {
                test_files.extend(module_files(path, module));
            }
        }
    }
    let mut seen = HashSet::new();
    let mut docs = Vec::new();
    for symbol in &index.symbols {
        if symbol.kind == "call"
            || !seen.insert((symbol.path.as_str(), symbol.line, symbol.name.as_str()))
        {
            continue;
        }
        let source = files.get(symbol.path.as_str()).and_then(Option::as_ref);
        let comment = source
            .map(|source| doc_text(&source.lines, symbol.line, &symbol.path))
            .unwrap_or_default();
        let test_code = test_path(&symbol.path)
            || test_files.contains(&symbol.path)
            || test_spans
                .get(symbol.path.as_str())
                .is_some_and(|spans| spans.iter().any(|&(a, b)| (a..=b).contains(&symbol.line)))
            || source.is_some_and(|source| source.in_test(symbol.line));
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
            test_code,
        });
    }
    docs
}

/// A source file read for ranking: its lines, and for Rust the 1-based line
/// spans that are test code that the index does not record, and the files of
/// the `#[cfg(test)] mod name;` declarations it holds.
struct SourceFile {
    lines: Vec<String>,
    rust: bool,
    test_spans: Vec<(u32, u32)>,
    test_modules: Vec<String>,
}

impl SourceFile {
    fn read(path: &Path, relative: &str) -> Option<Self> {
        let text = fs::read_to_string(path).ok()?;
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        let rust = relative.ends_with(".rs");
        let (test_spans, test_modules) =
            if rust { rust_test_spans(&lines) } else { (Vec::new(), Vec::new()) };
        Some(Self { lines, rust, test_spans, test_modules })
    }

    /// Whether the definition on 1-based `line` sits in a `#[cfg(test)]`
    /// module, or is itself marked `#[cfg(test)]` or `#[test]`-like.
    fn in_test(&self, line: u32) -> bool {
        self.rust
            && (self.test_spans.iter().any(|&(a, b)| (a..=b).contains(&line))
                || test_attribute_above(&self.lines, line))
    }
}

/// Whether the path is a test file by name: a `tests` or `test` directory, a
/// Rust `tests.rs`, a Go `*_test.go`, a Python `test_*.py`, `*_test.py` or
/// `conftest.py`, or a JavaScript or TypeScript `*.test.*` or `*.spec.*`.
fn test_path(path: &str) -> bool {
    let mut parts = path.split('/').collect::<Vec<_>>();
    let file = parts.pop().unwrap_or("");
    if parts.iter().any(|dir| matches!(*dir, "tests" | "test" | "__tests__")) {
        return true;
    }
    let (stem, extension) = file.rsplit_once('.').unwrap_or((file, ""));
    match extension {
        "rs" => stem == "tests",
        "go" => stem.ends_with("_test"),
        "py" => stem.starts_with("test_") || stem.ends_with("_test") || stem == "conftest",
        "ts" | "tsx" | "js" | "jsx" => stem.ends_with(".test") || stem.ends_with(".spec"),
        _ => false,
    }
}

/// The 1-based `(start, end)` line spans of the `#[cfg(test)] mod name { .. }`
/// blocks of a Rust file. The end is the first later line that is exactly the
/// module line's indentation and `}`, which is where rustfmt puts it. Also the
/// names of the `#[cfg(test)] mod name;` declarations, whose files are test
/// files (see [`module_files`]).
fn rust_test_spans(lines: &[String]) -> (Vec<(u32, u32)>, Vec<String>) {
    let mut spans = Vec::new();
    let mut modules = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if !lines[i].trim().starts_with("#[cfg(test)]") {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < lines.len() && lines[j].trim().starts_with("#[") {
            j += 1;
        }
        let Some(module) = lines.get(j) else { break };
        let trimmed = module.trim();
        let is_module = (trimmed.starts_with("mod ")
            || trimmed.starts_with("pub mod ")
            || trimmed.starts_with("pub(crate) mod "))
            && trimmed.ends_with('{');
        if is_module {
            let indent = &module[..module.len() - module.trim_start().len()];
            let close = format!("{indent}}}");
            if let Some(end) = (j + 1..lines.len()).find(|&k| lines[k].trim_end() == close) {
                spans.push((i as u32 + 1, end as u32 + 1));
                i = end;
            }
        } else if let Some(name) = trimmed
            .strip_prefix("mod ")
            .or_else(|| trimmed.strip_prefix("pub mod "))
            .or_else(|| trimmed.strip_prefix("pub(crate) mod "))
            .and_then(|rest| rest.strip_suffix(';'))
        {
            modules.push(name.trim().to_string());
        }
        i += 1;
    }
    (spans, modules)
}

/// The files that can hold the `mod name;` line for the Rust file `path`: a
/// `lib.rs`, `main.rs` or `mod.rs` beside it, and the file named for its
/// directory one level up (`a/b/c.rs` is declared in `a/b/mod.rs`, or in
/// `a/b.rs`).
fn declarers(path: &str) -> Vec<String> {
    let (dir, _) = path.rsplit_once('/').unwrap_or(("", path));
    let join = |dir: &str, file: &str| {
        if dir.is_empty() {
            file.to_string()
        } else {
            format!("{dir}/{file}")
        }
    };
    let mut out: Vec<String> =
        ["lib.rs", "main.rs", "mod.rs"].iter().map(|file| join(dir, file)).collect();
    if let Some((up, name)) = dir.rsplit_once('/').or((!dir.is_empty()).then_some(("", dir))) {
        out.push(join(up, &format!("{name}.rs")));
    }
    out
}

/// The files a Rust `mod name;` declared in `parent` (a path relative to the
/// root) can live in: `name.rs` or `name/mod.rs` beside a `lib.rs`, `main.rs`
/// or `mod.rs`, otherwise inside the directory named for the parent's stem.
fn module_files(parent: &str, name: &str) -> [String; 2] {
    let (dir, file) = parent.rsplit_once('/').unwrap_or(("", parent));
    let stem = file.strip_suffix(".rs").unwrap_or(file);
    let base = match (dir, stem) {
        (dir, "lib" | "main" | "mod") => dir.to_string(),
        ("", stem) => stem.to_string(),
        (dir, stem) => format!("{dir}/{stem}"),
    };
    let join =
        |tail: &str| if base.is_empty() { tail.to_string() } else { format!("{base}/{tail}") };
    [join(&format!("{name}.rs")), join(&format!("{name}/mod.rs"))]
}

/// Whether the attributes directly above 1-based `line` mark a Rust item as
/// test code: `#[test]`, a path ending in `::test` such as `#[tokio::test]`,
/// or `#[cfg(test)]`. Comment lines between attributes are skipped.
fn test_attribute_above(lines: &[String], line: u32) -> bool {
    let mut i = (line as usize).saturating_sub(1).min(lines.len());
    while i > 0 {
        let above = lines[i - 1].trim();
        if above.starts_with("#[") {
            let inner = above.trim_start_matches("#[").trim_end_matches(']').trim();
            let path = inner.split('(').next().unwrap_or("").trim();
            if path == "test" || path.ends_with("::test") || inner.starts_with("cfg(test)") {
                return true;
            }
        } else if !above.starts_with("//") && !above.starts_with("/*") && !above.starts_with('*') {
            return false;
        }
        i -= 1;
    }
    false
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

    fn lines(text: &str) -> Vec<String> {
        text.lines().map(str::to_string).collect()
    }

    #[test]
    fn test_files_are_recognised_by_path() {
        for path in [
            "crates/cli/tests/cli.rs",
            "tests/helper.py",
            "src/tests.rs",
            "pkg/thing_test.go",
            "pkg/test_thing.py",
            "pkg/thing_test.py",
            "pkg/conftest.py",
            "web/app.test.ts",
            "web/app.spec.tsx",
            "web/__tests__/app.ts",
        ] {
            assert!(test_path(path), "{path}");
        }
        for path in [
            "src/lib.rs",
            "src/test_failures.rs",
            "src/attestation.rs",
            "pkg/thing.go",
            "pkg/testing.py",
            "web/app.ts",
            "docs/contest/a.rs",
        ] {
            assert!(!test_path(path), "{path}");
        }
    }

    #[test]
    fn cfg_test_modules_and_attributes_are_read_from_rust_source() {
        let source = lines(
            "fn real() {}\n\
             \n\
             #[cfg(test)]\n\
             mod tests {\n\
             \x20   use super::*;\n\
             \n\
             \x20   #[test]\n\
             \x20   fn checks() {\n\
             \x20       if true {\n\
             \x20       }\n\
             \x20   }\n\
             }\n\
             \n\
             fn after() {}\n\
             \n\
             #[cfg(test)]\n\
             mod helpers;\n\
             #[cfg(test)]\n\
             pub(crate) mod support;\n\
             /// A helper.\n\
             #[cfg(test)]\n\
             fn only_in_tests() {}\n\
             #[tokio::test]\n\
             async fn async_check() {}\n\
             #[derive(Debug)]\n\
             struct Plain;\n",
        );
        let (spans, modules) = rust_test_spans(&source);
        assert_eq!(spans, [(3, 12)]);
        assert_eq!(modules, ["helpers", "support"]);
        let file =
            SourceFile { lines: source, rust: true, test_spans: spans, test_modules: modules };
        assert!(!file.in_test(1), "real");
        assert!(file.in_test(8), "a function inside the module");
        assert!(!file.in_test(14), "after the module");
        assert!(file.in_test(22), "a #[cfg(test)] item with a doc comment above its attribute");
        assert!(file.in_test(24), "#[tokio::test]");
        assert!(!file.in_test(26), "an unrelated attribute");
        // Another language is never read for Rust attributes.
        let python = SourceFile { rust: false, ..file };
        assert!(!python.in_test(8));
    }

    #[test]
    fn module_files_follow_the_rust_module_layout() {
        assert_eq!(
            module_files("crates/runtime/src/lib.rs", "acceptance"),
            ["crates/runtime/src/acceptance.rs", "crates/runtime/src/acceptance/mod.rs"]
        );
        assert_eq!(
            module_files("crates/runtime/src/engine.rs", "tests"),
            ["crates/runtime/src/engine/tests.rs", "crates/runtime/src/engine/tests/mod.rs"]
        );
        assert_eq!(module_files("main.rs", "t"), ["t.rs", "t/mod.rs"]);
        assert_eq!(module_files("a/mod.rs", "t"), ["a/t.rs", "a/t/mod.rs"]);
        assert_eq!(declarers("a/b/c.rs"), ["a/b/lib.rs", "a/b/main.rs", "a/b/mod.rs", "a/b.rs"]);
        assert_eq!(declarers("c.rs"), ["lib.rs", "main.rs", "mod.rs"]);
        assert_eq!(declarers("a/c.rs"), ["a/lib.rs", "a/main.rs", "a/mod.rs", "a.rs"]);
    }

    /// A tree with the production function and a test that is named after the
    /// behaviour, so its name shares more words with the task.
    fn tree_with_a_test_named_after_the_behaviour() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/mailer.rs"),
            "/// Send the queued messages.\n\
             pub fn flush_outbox() {}\n\
             \n\
             #[cfg(test)]\n\
             mod tests {\n\
             \x20   use super::*;\n\
             \n\
             \x20   #[test]\n\
             \x20   fn flush_outbox_sends_every_queued_message_to_the_smtp_server() {}\n\
             \n\
             \x20   fn queued_message_fixture() {}\n\
             }\n",
        )
        .unwrap();
        dir
    }

    #[test]
    fn code_under_test_outranks_the_test_that_is_named_after_it() {
        let dir = tree_with_a_test_named_after_the_behaviour();
        let idx = crate::index_path(dir.path()).unwrap();
        let task = "flush the outbox and send every queued message";
        let with_root = RankOptions { limit: 10, root: Some(dir.path()), dirty: None };

        let ranked = rank_symbols(&idx, task, &with_root);
        assert_eq!(ranked[0].name, "flush_outbox", "{ranked:?}");
        let test = ranked
            .iter()
            .find(|hit| hit.name == "flush_outbox_sends_every_queued_message_to_the_smtp_server")
            .unwrap();
        assert!(test.demoted && !ranked[0].demoted);
        // A fixture that has no attribute is still test code through the module.
        let fixture = ranked.iter().find(|hit| hit.name == "queued_message_fixture").unwrap();
        assert!(fixture.demoted);
        // The parts still add up to the score, and the line says why.
        let sum = test.parts.name + test.parts.path + test.parts.doc;
        assert!((test.score - (sum + test.parts.callers + test.parts.dirty)).abs() < 1e-12);
        assert!(
            test.explain().contains("; test code, word-match parts x0.30;"),
            "{}",
            test.explain()
        );

        // Without the root only what the index records is known: the `#[test]`
        // function is demoted, the plain fixture in the module is not.
        let ranked = rank(&idx, task);
        let by_name = |name: &str| ranked.iter().find(|hit| hit.name == name).unwrap();
        assert!(by_name("flush_outbox_sends_every_queued_message_to_the_smtp_server").demoted);
        assert!(!by_name("queued_message_fixture").demoted);
    }

    #[test]
    fn a_query_about_tests_does_not_demote_test_code() {
        let dir = tree_with_a_test_named_after_the_behaviour();
        let idx = crate::index_path(dir.path()).unwrap();
        let with_root = RankOptions { limit: 10, root: Some(dir.path()), dirty: None };
        let ranked = rank_symbols(
            &idx,
            "test that every queued message is sent to the smtp server",
            &with_root,
        );
        assert_eq!(
            ranked[0].name, "flush_outbox_sends_every_queued_message_to_the_smtp_server",
            "{ranked:?}"
        );
        assert!(ranked.iter().all(|hit| !hit.demoted));
    }

    #[test]
    fn a_file_named_by_a_cfg_test_mod_declaration_is_test_code() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), "#[cfg(test)]\nmod acceptance;\nmod real;\n")
            .unwrap();
        std::fs::write(dir.path().join("src/acceptance.rs"), "fn build_widget_world() {}\n")
            .unwrap();
        std::fs::write(dir.path().join("src/real.rs"), "fn build_widget() {}\n").unwrap();
        let idx = crate::index_path(dir.path()).unwrap();
        let options = RankOptions { limit: 10, root: Some(dir.path()), dirty: None };
        let ranked = rank_symbols(&idx, "build widget", &options);
        let demoted: Vec<(&str, bool)> =
            ranked.iter().map(|hit| (hit.name.as_str(), hit.demoted)).collect();
        assert!(demoted.contains(&("build_widget_world", true)), "{demoted:?}");
        assert!(demoted.contains(&("build_widget", false)), "{demoted:?}");
        assert_eq!(ranked[0].name, "build_widget");
    }
}
