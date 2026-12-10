//! Semantic three-way merge.
//!
//! [`merge_refs`] merges three git revisions (`base`, `ours`, `theirs`) in a
//! scratch worktree of `ours` under `.beast/worktrees`. The user's checkout,
//! index and branches are not touched. Git does the plumbing (listing what
//! changed, reading blobs, writing the result tree); the merge of a file's
//! text is done here, because it asks one thing git does not: do the two sides
//! change the same *definition*?
//!
//! For a file both sides changed, each side's change against the base is cut
//! into regions (base lines that became other lines, from a line diff). Two
//! regions from different sides conflict when they share base lines, or when
//! they fall in the same definition, where a definition is a symbol whose
//! syntax node the Tree-sitter index gives a start and an end line. Edits to
//! two different functions of one file merge cleanly, even on adjacent lines
//! git would stop at. Edits to two different lines of the same function do not:
//! they are reported with the file, the symbol and both hunks. A definition
//! the line parser found has no recorded end; [`line_extents`] gives it one that
//! reaches to the next definition, so it can only over-report. Where no
//! definition holds them, insertions at one point are both kept, ordered by
//! their text, and reported in [`MergeReport::insertions`]. A file one side renamed and the other edited is merged at its new
//! path. A file with a conflict is left as `ours` has it, and nothing is
//! written to a directory or branch.
//!
//! [`check_diffs`] is the same merge for diffs against one revision, for work
//! that was done in parallel (`beast compete`, sub-agents of one batch). It
//! applies each diff alone to a scratch worktree and merges the pairs that
//! changed a common file; it writes no tree.
//!
//! Not handled: a file both sides renamed to different names (a `rename_rename`
//! conflict) and a rename git's similarity does not find (it is a delete plus an
//! add), binary files (a file both sides changed is a conflict), symlinks and
//! submodules (changed by both sides is a conflict). The diffs `check_diffs`
//! reads name no renames. A clean merge is a text and extent check only,
//! unless [`MergeOptions::verify`] asks for a build or test of the merged tree:
//! then [`MergeReport::accepted`] is true only when that check passed.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use beast_kernel::{BeastError, Policy, Result};
use beast_tools::{
    apply_unified_diff, git_in, network_isolation_available, patch_target_paths, run_guarded_shell,
    ToolContext,
};
use serde::Serialize;

use crate::bisect::{git_text, resolve};
use crate::compete::{scratch_at, Candidate};
use crate::BeastConfig;

/// Lines of one side of a hunk that are kept in a report; the rest are counted
/// in `elided`.
const MAX_HUNK_LINES: usize = 40;

/// The most edits a line diff may need before a changed span is taken as one
/// replaced block. It bounds memory (the work grows with its square); a block
/// is a safe answer, since it overlaps more and so conflicts more.
const MYERS_LIMIT: usize = 1500;

/// A hunk of one side's change, in base line numbers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HunkView {
    /// The first base line the hunk replaces, or the line an insertion goes before.
    pub start_line: usize,
    /// The base lines the hunk removes (empty for an insertion).
    pub removed: Vec<String>,
    /// The lines it puts in their place.
    pub added: Vec<String>,
    /// Lines left out of `removed` and `added` to keep the report short.
    pub elided: usize,
}

/// One place where the two sides cannot be combined.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Conflict {
    pub file: String,
    /// `same_definition`, `same_lines`, `add_add`, `delete_modify`, `binary`,
    /// `mode` or `unsupported_entry`.
    pub kind: &'static str,
    /// The definition both sides changed, when the conflict is in one.
    pub symbol: Option<String>,
    pub ours: Option<HunkView>,
    pub theirs: Option<HunkView>,
    pub detail: String,
}

/// Lines one side inserted at a point both sides inserted at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InsertedBlock {
    /// `ours` or `theirs`.
    pub side: &'static str,
    pub added: Vec<String>,
    /// Lines left out of `added` to keep the report short.
    pub elided: usize,
}

/// Two insertions at one point of the base, outside any shared definition, that
/// the merge kept both of. Nothing says which should come first, so they are
/// ordered by their text: the result is the same whichever side is `ours`. A
/// reader may want the other order, which is why they are reported.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OrderedInsertion {
    pub file: String,
    /// The base line the insertions go before (one past the last line when
    /// they go at the end of the file).
    pub line: usize,
    /// The insertions in the order they were written to the merged file.
    pub order: Vec<InsertedBlock>,
}

/// What merging one file gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileMerge {
    /// The merged bytes, `None` when the file is gone. When there are
    /// conflicts this is `ours`, unchanged.
    pub content: Option<Vec<u8>>,
    pub conflicts: Vec<Conflict>,
    /// Same-point insertions of both sides that were both kept, ordered by text.
    pub insertions: Vec<OrderedInsertion>,
}

// ---- line diff ----

/// Base lines `start..end` that a side replaced with `new`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Region<'t> {
    start: usize,
    end: usize,
    new: Vec<&'t str>,
}

fn split_lines(text: &str) -> Vec<&str> {
    text.split_inclusive('\n').collect()
}

/// The pairs `(i, j)` of a common subsequence of `a` and `b`, by Myers'
/// O(ND) algorithm, or `None` when more than [`MYERS_LIMIT`] edits are needed.
fn myers(a: &[&str], b: &[&str]) -> Option<Vec<(usize, usize)>> {
    let (n, m) = (a.len() as isize, b.len() as isize);
    if n == 0 || m == 0 {
        return Some(Vec::new());
    }
    let max = ((n + m) as usize).min(MYERS_LIMIT) as isize;
    let offset = max + 1;
    let mut v = vec![0isize; (2 * max + 3) as usize];
    // `trace[d]` is `v` over `k` in `-d-1..=d+1` before round `d`.
    let mut trace: Vec<Vec<isize>> = Vec::new();
    let mut found = None;
    'search: for d in 0..=max {
        trace.push(v[(offset - d - 1) as usize..=(offset + d + 1) as usize].to_vec());
        let mut k = -d;
        while k <= d {
            let at = |k: isize| v[(offset + k) as usize];
            let down = k == -d || (k != d && at(k - 1) < at(k + 1));
            let mut x = if down { at(k + 1) } else { at(k - 1) + 1 };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[(offset + k) as usize] = x;
            if x >= n && y >= m {
                found = Some(d);
                break 'search;
            }
            k += 2;
        }
    }
    let last = found?;
    let (mut x, mut y) = (n, m);
    let mut pairs = Vec::new();
    for d in (0..=last).rev() {
        let snapshot = &trace[d as usize];
        let at = |k: isize| snapshot[(k + d + 1) as usize];
        let k = x - y;
        let previous = if k == -d || (k != d && at(k - 1) < at(k + 1)) { k + 1 } else { k - 1 };
        let (prev_x, prev_y) = (at(previous), at(previous) - previous);
        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            pairs.push((x as usize, y as usize));
        }
        if d > 0 {
            x = prev_x;
            y = prev_y;
        }
    }
    pairs.reverse();
    Some(pairs)
}

/// The regions where `side` differs from `base`, in order.
fn diff_regions<'t>(base: &[&str], side: &[&'t str]) -> Vec<Region<'t>> {
    let prefix = base.iter().zip(side).take_while(|(a, b)| a == b).count();
    let suffix = base[prefix..]
        .iter()
        .rev()
        .zip(side[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let a = &base[prefix..base.len() - suffix];
    let b = &side[prefix..side.len() - suffix];
    // Past the limit the whole middle is one replaced block.
    let pairs = myers(a, b).unwrap_or_default();
    let mut regions = Vec::new();
    let (mut ai, mut bi) = (0, 0);
    for (x, y) in pairs.into_iter().chain(std::iter::once((a.len(), b.len()))) {
        if x > ai || y > bi {
            regions.push(Region {
                start: prefix + ai,
                end: prefix + x,
                new: side[prefix + bi..prefix + y].to_vec(),
            });
        }
        ai = x + 1;
        bi = y + 1;
    }
    regions
}

// ---- definitions ----

/// A definition of the base file, lines 1-based and inclusive.
struct Def {
    name: String,
    start: usize,
    end: usize,
}

/// The definitions of `text`. Tree-sitter gives each an extent. A definition the
/// line parser found has none; [`line_extents`] gives it one.
fn definitions(path: &str, text: &str) -> Vec<Def> {
    let symbols: Vec<_> = beast_index::index_text(path, text)
        .symbols
        .into_iter()
        .filter(|symbol| symbol.kind != "call")
        .collect();
    line_extents(text, symbols)
}

/// `symbols` as definitions. One with no recorded end (the line parser's) runs
/// to the line before the next such definition that is indented no more than it
/// is, or to the end of the text, less trailing blank lines. That reaches past
/// the definition's own end when other code follows it, which makes more
/// conflicts and never fewer; no brace or indent count is trusted to find an end.
fn line_extents(text: &str, symbols: Vec<beast_index::Symbol>) -> Vec<Def> {
    let lines: Vec<&str> = text.lines().collect();
    let indent = |line: u32| {
        let text = lines.get(line as usize - 1).copied().unwrap_or("");
        text.len() - text.trim_start().len()
    };
    let open: Vec<(u32, usize)> = symbols
        .iter()
        .filter(|symbol| symbol.end_line == 0 && symbol.line > 0)
        .map(|symbol| (symbol.line, indent(symbol.line)))
        .collect();
    symbols
        .into_iter()
        .filter(|symbol| symbol.line > 0)
        .filter_map(|symbol| {
            let end = if symbol.end_line > 0 {
                symbol.end_line
            } else {
                let own = indent(symbol.line);
                let next = open.iter().filter(|(line, at)| *line > symbol.line && *at <= own);
                let mut end = next.map(|(line, _)| line - 1).min().unwrap_or(lines.len() as u32);
                while end > symbol.line && lines[end as usize - 1].trim().is_empty() {
                    end -= 1;
                }
                end
            };
            (end >= symbol.line).then_some(Def {
                name: symbol.name,
                start: symbol.line as usize,
                end: end as usize,
            })
        })
        .collect()
}

/// For each 1-based base line (index 0 is unused), the innermost definition
/// that contains it.
fn owners(defs: &[Def], lines: usize) -> Vec<Option<usize>> {
    let mut order: Vec<usize> = (0..defs.len()).collect();
    // The largest first, so a definition inside another paints over it.
    order.sort_by_key(|&index| std::cmp::Reverse(defs[index].end - defs[index].start));
    let mut owner = vec![None; lines + 2];
    for index in order {
        owner[defs[index].start..=defs[index].end.min(lines)].fill(Some(index));
    }
    owner
}

/// The definitions a region of the base falls in: the innermost one of each
/// line it removes, and for an insertion the innermost one that holds the
/// lines on both sides of it.
fn region_defs(defs: &[Def], owner: &[Option<usize>], region: &Region<'_>) -> BTreeSet<usize> {
    if region.start < region.end {
        return (region.start + 1..=region.end).filter_map(|line| owner[line]).collect();
    }
    let at = region.start;
    defs.iter()
        .enumerate()
        .filter(|(_, def)| def.start <= at && at < def.end)
        .min_by_key(|(_, def)| def.end - def.start)
        .map(|(index, _)| index)
        .into_iter()
        .collect()
}

fn lines_overlap(a: &Region<'_>, b: &Region<'_>) -> bool {
    a.start < b.end && b.start < a.end
}

// ---- hunks and conflicts ----

fn plain(line: &str) -> String {
    line.trim_end_matches('\n').trim_end_matches('\r').to_string()
}

fn capped(lines: &[&str], budget: &mut usize) -> Vec<String> {
    let take = lines.len().min(*budget);
    *budget -= take;
    lines[..take].iter().map(|line| plain(line)).collect()
}

fn hunk_view(start_line: usize, removed: &[&str], added: &[&str]) -> HunkView {
    let mut budget = MAX_HUNK_LINES;
    let removed_kept = capped(removed, &mut budget);
    let added_kept = capped(added, &mut budget);
    let elided = removed.len() + added.len() - removed_kept.len() - added_kept.len();
    HunkView { start_line, removed: removed_kept, added: added_kept, elided }
}

fn region_view(base: &[&str], region: &Region<'_>) -> HunkView {
    hunk_view(region.start + 1, &base[region.start..region.end], &region.new)
}

fn conflict(
    file: &str,
    kind: &'static str,
    detail: String,
    hunks: (Option<HunkView>, Option<HunkView>),
) -> Conflict {
    Conflict { file: file.to_string(), kind, symbol: None, ours: hunks.0, theirs: hunks.1, detail }
}

/// The text of `bytes`, or `None` when it is binary (not UTF-8, or holding a NUL).
fn as_text(bytes: &[u8]) -> Option<&str> {
    if bytes.contains(&0) {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}

// ---- the three-way merge of one file ----

/// Merge the text of one file, or say where the sides collide.
fn merge_text(
    path: &str,
    base: &str,
    ours: &str,
    theirs: &str,
) -> std::result::Result<Merged, Vec<Conflict>> {
    merge_with_defs(path, &definitions(path, base), base, ours, theirs)
}

/// The text of a merge and the same-point insertions it ordered.
#[derive(Debug)]
struct Merged {
    text: String,
    insertions: Vec<OrderedInsertion>,
}

/// [`merge_text`] with the definitions of `base` given.
fn merge_with_defs(
    path: &str,
    defs: &[Def],
    base: &str,
    ours: &str,
    theirs: &str,
) -> std::result::Result<Merged, Vec<Conflict>> {
    let (base_lines, our_lines, their_lines) =
        (split_lines(base), split_lines(ours), split_lines(theirs));
    let our_regions = diff_regions(&base_lines, &our_lines);
    let their_regions = diff_regions(&base_lines, &their_lines);
    let owner = owners(defs, base_lines.len());
    let our_defs: Vec<_> = our_regions.iter().map(|r| region_defs(defs, &owner, r)).collect();
    let their_defs: Vec<_> = their_regions.iter().map(|r| region_defs(defs, &owner, r)).collect();

    let mut conflicts = Vec::new();
    // A region both sides made the same way is taken once.
    let mut same_as_ours = vec![false; their_regions.len()];
    for (i, ours) in our_regions.iter().enumerate() {
        for (j, theirs) in their_regions.iter().enumerate() {
            if ours == theirs {
                same_as_ours[j] = true;
                continue;
            }
            let mut shared: Vec<usize> =
                our_defs[i].intersection(&their_defs[j]).copied().collect();
            if shared.is_empty() && !lines_overlap(ours, theirs) {
                continue;
            }
            shared.sort_by_key(|&index| defs[index].end - defs[index].start);
            let (kind, symbol, detail) = match shared.first() {
                Some(&index) => {
                    let def = &defs[index];
                    (
                        "same_definition",
                        Some(def.name.clone()),
                        format!(
                            "both sides changed `{}` (base lines {}-{})",
                            def.name, def.start, def.end
                        ),
                    )
                }
                None => (
                    "same_lines",
                    None,
                    format!(
                        "both sides changed the same lines (base line {})",
                        ours.start.max(theirs.start) + 1
                    ),
                ),
            };
            let mut found = conflict(
                path,
                kind,
                detail,
                (Some(region_view(&base_lines, ours)), Some(region_view(&base_lines, theirs))),
            );
            found.symbol = symbol;
            conflicts.push(found);
        }
    }
    if !conflicts.is_empty() {
        return Err(conflicts);
    }

    let mut all: Vec<(&'static str, &Region<'_>)> =
        our_regions.iter().map(|region| ("ours", region)).collect();
    all.extend(
        their_regions
            .iter()
            .zip(&same_as_ours)
            .filter(|(_, same)| !**same)
            .map(|(region, _)| ("theirs", region)),
    );
    // An insertion at a line goes before a change that starts there. Insertions
    // at one point, which no shared definition holds, go in the order of their
    // text, so the result does not depend on which side is `ours`.
    all.sort_by(|a, b| (a.1.start, a.1.end, &a.1.new).cmp(&(b.1.start, b.1.end, &b.1.new)));
    // Two sides' insertions at one point are neighbours after the sort: a region
    // that removes lines is not an insertion, and one side has one region per point.
    let mut insertions = Vec::new();
    for pair in all.windows(2) {
        let [(first_side, first), (second_side, second)] = pair else { continue };
        if first.start == first.end && second.start == second.end && first.start == second.start {
            let block = |side: &'static str, region: &Region<'_>| {
                let mut budget = MAX_HUNK_LINES;
                let added = capped(&region.new, &mut budget);
                InsertedBlock { side, elided: region.new.len() - added.len(), added }
            };
            insertions.push(OrderedInsertion {
                file: path.to_string(),
                line: first.start + 1,
                order: vec![block(first_side, first), block(second_side, second)],
            });
        }
    }
    let mut text = String::new();
    let mut at = 0;
    for (_, region) in all {
        text.extend(base_lines[at..region.start].iter().copied());
        text.extend(region.new.iter().copied());
        at = region.end;
    }
    text.extend(base_lines[at..].iter().copied());
    Ok(Merged { text, insertions })
}

/// Merge one file. `None` for a side means the file does not exist there.
/// Nothing is read from disk.
#[must_use]
pub fn merge_file(
    path: &str,
    base: Option<&[u8]>,
    ours: Option<&[u8]>,
    theirs: Option<&[u8]>,
) -> FileMerge {
    let take = |content: Option<&[u8]>| FileMerge {
        content: content.map(<[u8]>::to_vec),
        conflicts: Vec::new(),
        insertions: Vec::new(),
    };
    if ours == theirs || theirs == base {
        return take(ours);
    }
    if ours == base {
        return take(theirs);
    }
    let blocked = |conflicts: Vec<Conflict>| FileMerge {
        content: ours.map(<[u8]>::to_vec),
        conflicts,
        insertions: Vec::new(),
    };
    match (base, ours, theirs) {
        (None, Some(o), Some(t)) => {
            let view =
                |bytes: &[u8]| as_text(bytes).map(|text| hunk_view(1, &[], &split_lines(text)));
            blocked(vec![conflict(
                path,
                "add_add",
                "both sides added this file with different content".into(),
                (view(o), view(t)),
            )])
        }
        (Some(b), Some(m), None) => blocked(vec![delete_modify(path, b, m, false)]),
        (Some(b), None, Some(m)) => blocked(vec![delete_modify(path, b, m, true)]),
        (Some(b), Some(o), Some(t)) => match (as_text(b), as_text(o), as_text(t)) {
            (Some(b), Some(o), Some(t)) => match merge_text(path, b, o, t) {
                Ok(merged) => FileMerge {
                    insertions: merged.insertions,
                    ..take(Some(merged.text.as_bytes()))
                },
                Err(conflicts) => blocked(conflicts),
            },
            _ => blocked(vec![conflict(
                path,
                "binary",
                "both sides changed a file that is not text; it is not merged".into(),
                (None, None),
            )]),
        },
        // Every other shape has two equal sides, which was answered above.
        _ => blocked(Vec::new()),
    }
}

/// One side deleted a file the other side changed. `ours_deleted` says which.
fn delete_modify(path: &str, base: &[u8], modified: &[u8], ours_deleted: bool) -> Conflict {
    let (deleted, changed) = match (as_text(base), as_text(modified)) {
        (Some(base), Some(modified)) => {
            let base_lines = split_lines(base);
            let new_lines = split_lines(modified);
            let regions = diff_regions(&base_lines, &new_lines);
            let first = regions.first().map(|region| region_view(&base_lines, region));
            (Some(hunk_view(1, &base_lines, &[])), first)
        }
        _ => (None, None),
    };
    let (ours, theirs) = if ours_deleted { (deleted, changed) } else { (changed, deleted) };
    let side = if ours_deleted { "ours" } else { "theirs" };
    conflict(
        path,
        "delete_modify",
        format!("{side} deleted the file and the other side changed it"),
        (ours, theirs),
    )
}

// ---- git ----

fn git_error(args: &[&str], stderr: &[u8]) -> BeastError {
    BeastError::Other(format!("git {}: {}", args.join(" "), String::from_utf8_lossy(stderr).trim()))
}

/// Stdout of `git` run in `repo`, byte for byte.
fn git_bytes(repo: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = git_in(repo)
        .args(args)
        .output()
        .map_err(|error| BeastError::Other(format!("git failed to start: {error}")))?;
    if !output.status.success() {
        return Err(git_error(args, &output.stderr));
    }
    Ok(output.stdout)
}

/// Stdout of `git` run in `repo` with `input` on its standard input.
fn git_with_input(repo: &Path, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
    let mut command = git_in(repo);
    command.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| BeastError::Other(format!("git failed to start: {error}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input)
            .map_err(|error| BeastError::Other(format!("git {}: {error}", args.join(" "))))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|error| BeastError::Other(format!("git {}: {error}", args.join(" "))))?;
    if !output.status.success() {
        return Err(git_error(args, &output.stderr));
    }
    Ok(output.stdout)
}

/// One path's change between two revisions, from `git diff --raw`.
#[derive(Clone)]
struct Raw {
    old_mode: String,
    new_mode: String,
    old_sha: String,
    new_sha: String,
}

impl Raw {
    fn gone(&self) -> bool {
        self.new_mode == "000000"
    }
    fn absent_before(&self) -> bool {
        self.old_mode == "000000"
    }
}

/// What changed between `from` and `to`, by path, without rename detection.
fn raw_changes(repo: &Path, from: &str, to: &str) -> Result<BTreeMap<String, Raw>> {
    let args = [
        "diff",
        "--raw",
        "-z",
        "--no-renames",
        "--no-abbrev",
        "--no-ext-diff",
        "--no-textconv",
        from,
        to,
        "--",
    ];
    let out = git_bytes(repo, &args)?;
    let mut tokens = out.split(|byte| *byte == 0).filter(|token| !token.is_empty());
    let mut changes = BTreeMap::new();
    while let Some(header) = tokens.next() {
        let header = String::from_utf8_lossy(header);
        let fields: Vec<&str> = header.trim_start_matches(':').split_whitespace().collect();
        let (Some(path), [old_mode, new_mode, old_sha, new_sha, _status]) =
            (tokens.next(), fields.as_slice())
        else {
            return Err(BeastError::Other(format!(
                "git diff --raw gave an unreadable line: {header}"
            )));
        };
        let path = String::from_utf8(path.to_vec()).map_err(|_| {
            BeastError::Invalid("a changed path is not UTF-8; it cannot be merged".into())
        })?;
        changes.insert(
            path,
            Raw {
                old_mode: (*old_mode).to_string(),
                new_mode: (*new_mode).to_string(),
                old_sha: (*old_sha).to_string(),
                new_sha: (*new_sha).to_string(),
            },
        );
    }
    Ok(changes)
}

/// The files `to` renamed from `from`, as `(old, new)` paths, by git's rename
/// detection (a file moved and edited a little still counts).
fn renames(repo: &Path, from: &str, to: &str) -> Result<Vec<(String, String)>> {
    let args = [
        "diff",
        "--raw",
        "-z",
        "-M",
        "--diff-filter=R",
        "--no-abbrev",
        "--no-ext-diff",
        "--no-textconv",
        from,
        to,
        "--",
    ];
    let out = git_bytes(repo, &args)?;
    let mut tokens = out.split(|byte| *byte == 0).filter(|token| !token.is_empty());
    let mut found = Vec::new();
    while tokens.next().is_some() {
        let (Some(old), Some(new)) = (tokens.next(), tokens.next()) else {
            return Err(BeastError::Other("git diff --raw gave an unreadable rename".into()));
        };
        let text = |bytes: &[u8]| {
            String::from_utf8(bytes.to_vec()).map_err(|_| {
                BeastError::Invalid("a renamed path is not UTF-8; it cannot be merged".into())
            })
        };
        found.push((text(old)?, text(new)?));
    }
    Ok(found)
}

fn blob(repo: &Path, sha: &str) -> Result<Vec<u8>> {
    git_bytes(repo, &["cat-file", "blob", sha])
}

/// The file at `path` in `rev`, or `None` when it does not exist there.
fn blob_at(repo: &Path, rev: &str, path: &str) -> Result<Option<Vec<u8>>> {
    let spec = format!("{rev}:{path}");
    let found = git_in(repo)
        .args(["rev-parse", "--verify", "--quiet", &spec])
        .output()
        .map_err(|error| BeastError::Other(format!("git failed to start: {error}")))?;
    match found.status.code() {
        Some(0) => {
            let sha = String::from_utf8_lossy(&found.stdout).trim().to_string();
            blob(repo, &sha).map(Some)
        }
        Some(1) => Ok(None),
        _ => Err(git_error(&["rev-parse", "--verify", &spec], &found.stderr)),
    }
}

// ---- merging revisions ----

/// What `beast merge` should leave behind besides the report.
#[derive(Clone, Copy, Debug, Default)]
pub struct MergeOptions<'a> {
    /// Write the merged tree to this new (or empty) directory. A relative path
    /// is read against the workspace. A directory inside the workspace is only
    /// allowed under `.beast/`.
    pub write_to: Option<&'a Path>,
    /// Commit the merged tree (parents `ours`, then `theirs`) on this new
    /// branch. The branch must not exist, and the checkout is not moved to it.
    pub branch: Option<&'a str>,
    /// Build or test the merged tree before the merge is called clean. See
    /// [`MergeCheck`].
    pub verify: Option<MergeCheck<'a>>,
}

/// What `beast merge --verify` runs on the merged tree.
#[derive(Clone, Copy, Debug)]
pub struct MergeCheck<'a> {
    /// The run's configuration: its policy (the Exec check), shell limits and
    /// sandbox decide how the commands run, as for the `shell` tool.
    pub config: &'a BeastConfig,
    /// The command to run with `sh -c`. Without one, the requirements of the
    /// standing contracts (`contracts/protected/`) are run: their commands and
    /// the rest as for `contract`. They are read from the merged tree, not from
    /// the checkout or the base, so a contract either side added is run and one
    /// either side removed is not. A contract with `paths` runs only when the
    /// merge changes a file under one of them from the base.
    pub command: Option<&'a str>,
    /// A task contract. Its command requirements run with the others, and its
    /// other requirements are checked on the merged tree: `file_contains`
    /// against its files, and `intent`, which has no recorded session in a merge
    /// and is judged from the base-to-merged diff against the requirement's own
    /// `scope`. An `intent` with no `scope` leaves the check `Unchecked`.
    pub contract: Option<&'a beast_verify::Contract>,
    /// The longest one command may run before it is killed. A contract
    /// requirement's own `max_seconds` replaces it.
    pub timeout: Duration,
}

/// How the check of a merged tree ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyStatus {
    /// Every command gave the exit code it was expected to.
    Verified,
    /// A command gave another exit code or ran out of time.
    Failed,
    /// No check ran to an end: there was nothing to run, the merge has a
    /// conflict, or the policy refused the command.
    Unchecked,
}

impl std::fmt::Display for VerifyStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::Unchecked => "unchecked",
        })
    }
}

/// One command run on the merged tree.
#[derive(Clone, Debug, Serialize)]
pub struct MergeCommand {
    /// `--test-command`, or `<contract id>/<requirement id>`.
    pub source: String,
    pub command: String,
    pub expect_exit: i32,
    pub exit_code: Option<i32>,
    pub passed: bool,
    pub timed_out: bool,
    /// The end of what the command printed, when it did not pass.
    pub output_tail: Option<String>,
}

/// The result of building or testing a merged tree.
#[derive(Clone, Debug, Serialize)]
pub struct MergeVerify {
    pub status: VerifyStatus,
    pub reason: String,
    pub commands: Vec<MergeCommand>,
    /// The contract's requirements other than commands, as `beast verify` reports them.
    pub checks: Vec<beast_kernel::CheckResult>,
    /// Standing contracts of the merged tree that were not run because their
    /// `paths` name no file the merge changes from the base.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub set_aside: Vec<String>,
    /// Files of `contracts/protected/` the merge changes from the base. The
    /// check ran the merged tree's version of them, so a side that loosened a
    /// gate was checked against the loosened gate; this names them for review.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contracts_changed: Vec<String>,
}

impl MergeVerify {
    fn unchecked(reason: impl Into<String>) -> Self {
        Self {
            status: VerifyStatus::Unchecked,
            reason: reason.into(),
            commands: Vec::new(),
            checks: Vec::new(),
            set_aside: Vec::new(),
            contracts_changed: Vec::new(),
        }
    }
}

/// The standing contracts of `tree` (a tree or commit of `repo`): every `*.toml`
/// blob directly in `contracts/protected/`, in file-name order, as
/// `beast_verify::load_standing_contracts` reads them from a checkout. A file
/// that does not parse is an error that names it. A link is not followed.
fn standing_contracts_at(
    repo: &Path,
    tree: &str,
) -> std::result::Result<Vec<beast_verify::Contract>, String> {
    let directory = format!("{}/", beast_verify::STANDING_CONTRACT_DIRECTORY);
    let listing = git_bytes(repo, &["ls-tree", "-z", tree, &directory])
        .map_err(|error| format!("reading {directory} of {tree}: {error}"))?;
    let mut contracts = Vec::new();
    for entry in listing.split(|byte| *byte == 0).filter(|entry| !entry.is_empty()) {
        let entry = String::from_utf8_lossy(entry);
        let Some((meta, name)) = entry.split_once('\t') else { continue };
        let fields: Vec<&str> = meta.split_whitespace().collect();
        let [mode, "blob", sha] = fields.as_slice() else { continue };
        if !matches!(*mode, "100644" | "100755") || !name.ends_with(".toml") {
            continue;
        }
        let text = blob(repo, sha).map_err(|error| format!("{name}: {error}"))?;
        let text = String::from_utf8(text).map_err(|_| format!("{name}: not UTF-8 text"))?;
        let mut contract =
            beast_verify::load_contract(&text).map_err(|error| format!("{name}: {error}"))?;
        contract.standing.clear();
        contracts.push(contract);
    }
    Ok(contracts)
}

/// The files `to` changes from `from`, by path and without rename detection, in
/// `repo`; limited to `under` when it is given.
fn changed_paths(repo: &Path, from: &str, to: &str, under: Option<&str>) -> Result<Vec<String>> {
    let mut args = vec![
        "diff",
        "--name-only",
        "-z",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        from,
        to,
    ];
    args.push("--");
    args.extend(under);
    let out = git_bytes(repo, &args)?;
    out.split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
        .map(|name| {
            String::from_utf8(name.to_vec()).map_err(|_| {
                BeastError::Invalid("a changed path is not UTF-8; it cannot be merged".into())
            })
        })
        .collect()
}

/// Characters of a failed command's output a report keeps.
const OUTPUT_TAIL: usize = 1500;

/// How one changed file came out.
#[derive(Clone, Debug, Serialize)]
pub struct MergedFile {
    pub path: String,
    /// `ours_only`, `theirs_only`, `same` (both made the same change),
    /// `merged` (both changed it and the changes were combined), `renamed`
    /// (one side renamed it, the other changed it, and the changes were
    /// combined at the new path) or `conflict`.
    pub how: &'static str,
    /// The old path, for a `renamed` file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renamed_from: Option<String>,
}

/// The result of merging three revisions.
#[derive(Clone, Debug, Serialize)]
pub struct MergeReport {
    pub base: String,
    pub ours: String,
    pub theirs: String,
    /// Every file either side changed.
    pub files: Vec<MergedFile>,
    pub conflicts: Vec<Conflict>,
    /// Places where both sides inserted lines at one point and both were kept,
    /// in the order they were written (by their text). A file with a conflict
    /// lists none, since it is left as ours has it.
    pub insertions: Vec<OrderedInsertion>,
    /// No conflicts: the merged tree is complete.
    pub clean: bool,
    /// The tree the merge gives. Files with a conflict are as `ours` has them.
    pub merged_tree: String,
    /// What the merge adds to `ours`, as a diff (`git diff ours merged_tree`).
    pub diff: String,
    pub written_to: Option<String>,
    pub branch: Option<String>,
    pub commit: Option<String>,
    /// Why `write_to` or `branch` was not done, when it was asked for.
    pub not_written: Option<String>,
    /// The check of the merged tree, when `options.verify` asked for one.
    pub verify: Option<MergeVerify>,
    pub note: &'static str,
}

impl MergeReport {
    /// The merge may be called clean: no conflict and, when a check was asked
    /// for, a passing one. `clean` alone is the text merge only.
    #[must_use]
    pub fn accepted(&self) -> bool {
        self.clean && self.verify.as_ref().is_none_or(|v| v.status == VerifyStatus::Verified)
    }
}

const MERGE_NOTE: &str = "a scratch worktree of `ours` was used and the checkout, its index and \
                          HEAD were not touched. Two edits conflict when they share lines or fall \
                          in one definition (by the Tree-sitter index); a clean merge is not proof \
                          the result builds or passes tests. A rename git detects is followed; a \
                          rewrite is read as a delete and an add; binary files, symlinks and \
                          submodules changed on both sides are conflicts";

/// Where `--write-to` may write: a new or empty directory that is not inside
/// `.git`, and inside the workspace only under `.beast/`.
fn checked_destination(workspace: &Path, dir: &Path) -> Result<PathBuf> {
    let full = if dir.is_absolute() { dir.to_path_buf() } else { workspace.join(dir) };
    if full.components().any(|part| matches!(part, Component::ParentDir)) {
        return Err(BeastError::Invalid(format!("{} must not contain `..`", full.display())));
    }
    if full.exists() {
        let empty =
            full.is_dir() && std::fs::read_dir(&full).is_ok_and(|mut it| it.next().is_none());
        if !empty {
            return Err(BeastError::Conflict(format!(
                "{} exists and is not an empty directory",
                full.display()
            )));
        }
    }
    // Resolve the part that exists, so a symlink cannot lead back into the checkout.
    let mut existing = full.as_path();
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    while !existing.exists() {
        let (Some(name), Some(parent)) = (existing.file_name(), existing.parent()) else {
            return Err(BeastError::Invalid(format!("{} has no existing parent", full.display())));
        };
        tail.push(name);
        existing = parent;
    }
    let mut resolved = existing.canonicalize()?;
    resolved.extend(tail.iter().rev());
    let root = workspace.canonicalize()?;
    if resolved.starts_with(root.join(".git")) {
        return Err(BeastError::Invalid("the merged tree cannot be written inside .git".into()));
    }
    if resolved.starts_with(&root) && !resolved.starts_with(root.join(".beast")) {
        return Err(BeastError::Invalid(format!(
            "{} is inside the workspace; write the merged tree outside it or under .beast/",
            full.display()
        )));
    }
    Ok(resolved)
}

/// A branch name that git accepts and that does not exist yet.
fn checked_branch(repo: &Path, name: &str) -> Result<()> {
    let reference = format!("refs/heads/{name}");
    let valid = !name.starts_with('-')
        && git_in(repo)
            .args(["check-ref-format", &reference])
            .output()
            .is_ok_and(|output| output.status.success());
    if !valid {
        return Err(BeastError::Invalid(format!("{name:?} is not a valid branch name")));
    }
    let exists = git_in(repo)
        .args(["rev-parse", "--verify", "--quiet", &reference])
        .output()
        .is_ok_and(|output| output.status.success());
    if exists {
        return Err(BeastError::Conflict(format!("branch {name} already exists")));
    }
    Ok(())
}

fn is_blob_mode(mode: &str) -> bool {
    matches!(mode, "000000" | "100644" | "100755")
}

/// The last [`OUTPUT_TAIL`] characters of `text`.
fn tail(text: &str) -> String {
    let skip = text.chars().count().saturating_sub(OUTPUT_TAIL);
    text.chars().skip(skip).collect()
}

/// Build or test the tree `merged_tree` in the scratch worktree `scratch`.
///
/// The worktree is put at the merged tree, then the commands run through the
/// same guarded path as the `shell` tool (the Exec check, network isolation,
/// the configured limits and sandbox). A command the policy refuses leaves the
/// merge `Unchecked`; it is not a failure of the merged code. The commands run
/// in order and the first one that does not pass ends the check. When they all
/// pass, the task contract's other requirements are checked on the tree.
fn check_merged_tree(
    scratch: &Path,
    base: &str,
    merged_tree: &str,
    check: &MergeCheck<'_>,
) -> Result<MergeVerify> {
    // (source, command, expected exit, time limit)
    let mut plan: Vec<(String, String, i32, Duration)> = Vec::new();
    if let Some(command) = check.command {
        if command.trim().is_empty() {
            return Err(BeastError::Invalid("the merge check needs a non-empty command".into()));
        }
        plan.push(("--test-command".into(), command.to_string(), 0, check.timeout));
    }
    // The standing contracts of the merged tree stand in for a command that was not given. One
    // with `paths` applies only when the merge changes a file under them from the base, as a
    // standing contract applies to a run's change.
    let (mut standing, mut set_aside, mut contracts_changed) = (Vec::new(), Vec::new(), Vec::new());
    if check.command.is_none() {
        let changed = changed_paths(scratch, base, merged_tree, None)?;
        for contract in standing_contracts_at(scratch, merged_tree).map_err(BeastError::Invalid)? {
            if beast_verify::standing_applies(&contract, Some(&changed)) {
                standing.push(contract);
            } else {
                set_aside.push(contract.id);
            }
        }
        contracts_changed = changed_paths(
            scratch,
            base,
            merged_tree,
            Some(beast_verify::STANDING_CONTRACT_DIRECTORY),
        )?;
    }
    let finish = |mut verify: MergeVerify| {
        verify.set_aside.clone_from(&set_aside);
        verify.contracts_changed.clone_from(&contracts_changed);
        verify
    };
    for contract in standing.iter().chain(check.contract) {
        for requirement in &contract.requirements {
            if let beast_verify::Requirement::Command { id, command, expect_exit, max_seconds } =
                requirement
            {
                let limit = max_seconds.map_or(check.timeout, Duration::from_secs);
                plan.push((format!("{}/{id}", contract.id), command.clone(), *expect_exit, limit));
            }
        }
    }
    // The requirements that need no command: the standing contracts' (under the same rule as
    // their commands) and the task contract's. A standing contract's carry its id as a prefix.
    let others: Vec<(Option<&str>, &beast_verify::Requirement)> = standing
        .iter()
        .map(|contract| (Some(contract.id.as_str()), contract))
        .chain(check.contract.map(|contract| (None, contract)))
        .flat_map(|(prefix, contract)| {
            contract
                .requirements
                .iter()
                .filter(|requirement| {
                    !matches!(requirement, beast_verify::Requirement::Command { .. })
                })
                .map(move |requirement| (prefix, requirement))
        })
        .collect();
    if plan.is_empty() && others.is_empty() {
        let reason = if set_aside.is_empty() {
            "no --test-command was given and neither the merged tree's contracts/protected nor a \
             --contract holds a requirement to run, so nothing was built or tested"
                .to_string()
        } else {
            format!(
                "no --test-command was given and no requirement applies: the standing contract(s) \
                 {} name `paths` the merge does not change, so nothing was built or tested",
                set_aside.join(", ")
            )
        };
        return Ok(finish(MergeVerify::unchecked(reason)));
    }

    // The scratch index already holds the merged tree; this makes the files match it,
    // removing what the merge deleted.
    git_text(scratch, &["read-tree", "-u", "--reset", merged_tree])?;
    let context = ToolContext {
        policy: check.config.policy_for(scratch),
        session_id: "merge-verify".into(),
        claims: HashMap::new(),
        network_isolation: network_isolation_available(),
        filesystem_sandbox: check.config.sandbox_enabled(),
        sandbox: check.config.sandbox_settings(),
        shell_limits: check.config.shell_limits(),
        stop: None,
    };
    let mut commands = Vec::new();
    for (source, command, expect_exit, limit) in plan {
        let output = match run_guarded_shell(&context, &command, limit, None) {
            Ok(output) => output,
            Err(reason) => {
                return Ok(finish(MergeVerify {
                    status: VerifyStatus::Unchecked,
                    reason: format!("{source}: the command did not run: {reason}"),
                    commands,
                    ..MergeVerify::unchecked("")
                }));
            }
        };
        let passed = output.exit_code == Some(expect_exit);
        commands.push(MergeCommand {
            source,
            command,
            expect_exit,
            exit_code: output.exit_code,
            passed,
            timed_out: output.exit_code == Some(124),
            output_tail: (!passed).then(|| tail(&output.content)),
        });
        if !passed {
            break;
        }
    }
    if let Some(last) = commands.last().filter(|last| !last.passed) {
        let reason = format!(
            "{} exited {} (expected {}){}",
            last.source,
            last.exit_code.map_or("by a signal".into(), |code| code.to_string()),
            last.expect_exit,
            if last.timed_out { " after the time limit" } else { "" }
        );
        return Ok(finish(MergeVerify {
            status: VerifyStatus::Failed,
            reason,
            commands,
            ..MergeVerify::unchecked("")
        }));
    }

    // The other requirements, judged on the merged tree by the code `beast verify` uses. A
    // `file_contains` reads the merged files. An `intent` has no recorded session here, so it is
    // judged from the base-to-merged diff (both sides' changes) when it declares a scope.
    let mut merged_diff: Option<String> = None;
    let mut checks = Vec::new();
    for (prefix, requirement) in others {
        let mut result = if let beast_verify::Requirement::Intent { id, scope, .. } = requirement {
            if merged_diff.is_none() {
                merged_diff = Some(git_text(
                    scratch,
                    &[
                        "diff",
                        "--no-ext-diff",
                        "--no-textconv",
                        "--no-renames",
                        base,
                        merged_tree,
                        "--",
                    ],
                )?);
            }
            merged_intent_check(id, scope, merged_diff.as_deref().unwrap_or_default(), scratch)
        } else {
            let contract = beast_verify::Contract {
                id: prefix.unwrap_or_default().to_string(),
                protect_tests: false,
                requirements: vec![requirement.clone()],
                paths: Vec::new(),
                budget: beast_kernel::ContractBudget::default(),
                standing: Vec::new(),
            };
            // No diff is given, so the test-integrity scans do not run.
            let outcome = beast_verify::verify(beast_verify::VerifyRequest {
                commands: None,
                contract: &contract,
                workspace: scratch,
                baseline_failures: &[],
                current_failures: &[],
                diff: None,
                intent: None,
            });
            outcome.checks.into_iter().next().ok_or_else(|| {
                BeastError::Other("verifying one requirement returned no check".into())
            })?
        };
        if let Some(prefix) = prefix {
            result.id = format!("{prefix}/{}", result.id);
        }
        checks.push(result);
    }
    let unmet = checks.iter().find(|check| check.status == beast_kernel::CheckStatus::Unmet);
    let blocked = checks.iter().find(|check| check.status == beast_kernel::CheckStatus::Blocked);
    let (status, reason) = match (unmet, blocked) {
        (Some(unmet), _) => (VerifyStatus::Failed, format!("{}: {}", unmet.id, unmet.detail)),
        (None, Some(blocked)) => {
            (VerifyStatus::Unchecked, format!("{}: {}", blocked.id, blocked.detail))
        }
        (None, None) => (
            VerifyStatus::Verified,
            format!(
                "{} command(s) gave the expected exit code and {} other requirement(s) held on the merged tree",
                commands.len(),
                checks.len()
            ),
        ),
    };
    Ok(finish(MergeVerify { status, reason, commands, checks, ..MergeVerify::unchecked("") }))
}

/// An `intent` requirement on a merged tree. A merge has no task text and no recorded session, so
/// the requirement's own `scope` is all there is to judge against: the files the merge changes
/// from the base (the changes of both sides together, `diff`) must lie within it. Without a scope
/// the requirement is blocked, not met. Satisfied, the detail names the definitions the changed
/// lines sit in (read from `tree`, the merged tree, by the code index).
fn merged_intent_check(
    id: &str,
    scope: &[String],
    diff: &str,
    tree: &Path,
) -> beast_kernel::CheckResult {
    use beast_kernel::{CheckResult, CheckStatus};
    let result = |status, detail: String| CheckResult { id: id.to_string(), status, detail };
    if scope.is_empty() {
        return result(
            CheckStatus::Blocked,
            "a merge has no task text or recorded session, and this requirement declares no \
             `scope`, so the changed files cannot be judged against anything"
                .into(),
        );
    }
    let files = beast_verify::diff_files(diff);
    if files.is_empty() {
        return result(
            CheckStatus::Unmet,
            "the merge changes no file from the base, so there is nothing to compare with the scope"
                .into(),
        );
    }
    let record = beast_verify::IntentRecord::default();
    match beast_verify::judge_intent(&record, scope, true, &files, Some(diff), Some(tree)) {
        Ok(mut detail) => {
            let touched: Vec<String> = beast_verify::changed_symbols(diff, Some(tree))
                .into_iter()
                .flat_map(|(file, names)| {
                    names.into_iter().map(move |name| format!("{file}::{name}"))
                })
                .collect();
            if !touched.is_empty() {
                detail.push_str(&format!("; definitions changed: {}", touched.join(", ")));
            }
            result(CheckStatus::Satisfied, detail)
        }
        Err(detail) => result(CheckStatus::Unmet, detail),
    }
}

/// Add a line to `index_info`: `mode` `0` removes the path.
fn set_entry(index_info: &mut Vec<u8>, mode: &str, sha: &str, path: &str) {
    index_info.extend_from_slice(format!("{mode} {sha}\t{path}").as_bytes());
    index_info.push(0);
}

/// Merge one path that both sides changed, `sides` being their changes (ours,
/// then theirs) against the base. Sets the entry for the result, adds any
/// conflicts and same-point insertions, and says how it came out (`merged` or
/// `conflict`).
fn merge_changed(
    workspace: &Path,
    scratch: &Path,
    path: &str,
    sides: (&Raw, &Raw),
    index_info: &mut Vec<u8>,
    (conflicts, insertions): (&mut Vec<Conflict>, &mut Vec<OrderedInsertion>),
) -> Result<&'static str> {
    let (o, t) = sides;
    if ![&o.old_mode, &o.new_mode, &t.new_mode].into_iter().all(|m| is_blob_mode(m)) {
        conflicts.push(conflict(
            path,
            "unsupported_entry",
            "a symlink or submodule was changed on both sides; it is not merged".into(),
            (None, None),
        ));
        return Ok("conflict");
    }
    let content = |raw_gone: bool, sha: &str| -> Result<Option<Vec<u8>>> {
        if raw_gone {
            Ok(None)
        } else {
            blob(workspace, sha).map(Some)
        }
    };
    let base_text = if o.absent_before() { None } else { Some(blob(workspace, &o.old_sha)?) };
    let our_text = content(o.gone(), &o.new_sha)?;
    let their_text = content(t.gone(), &t.new_sha)?;
    let merged = merge_file(path, base_text.as_deref(), our_text.as_deref(), their_text.as_deref());
    let mode = if o.new_mode == t.new_mode || t.new_mode == o.old_mode {
        Some(o.new_mode.as_str())
    } else if o.new_mode == o.old_mode {
        Some(t.new_mode.as_str())
    } else {
        None
    };
    conflicts.extend(merged.conflicts.iter().cloned());
    if !merged.conflicts.is_empty() {
        return Ok("conflict");
    }
    insertions.extend(merged.insertions.iter().cloned());
    match (&merged.content, mode) {
        (Some(bytes), Some(mode)) => {
            let sha =
                git_with_input(scratch, &["hash-object", "-w", "--no-filters", "--stdin"], bytes)?;
            set_entry(index_info, mode, String::from_utf8_lossy(&sha).trim(), path);
        }
        (Some(_), None) => {
            conflicts.push(conflict(
                path,
                "mode",
                "both sides changed the file mode, differently".into(),
                (None, None),
            ));
            return Ok("conflict");
        }
        (None, _) => set_entry(index_info, "0", &o.new_sha, path),
    }
    Ok("merged")
}

/// Merge `ours` and `theirs`, two revisions in `workspace`, against `base`.
///
/// Files only one side changed are taken from that side. Files both changed
/// are merged by [`merge_file`] (a mode both sides changed differently is a
/// conflict). The tree is built with git plumbing in a scratch worktree of
/// `ours`, so the checkout, index and branches are untouched; only
/// `options.write_to` and `options.branch`, which the caller names, are
/// written, and only when there is no conflict.
pub fn merge_refs(
    workspace: &Path,
    base: &str,
    ours: &str,
    theirs: &str,
    options: &MergeOptions<'_>,
) -> Result<MergeReport> {
    let destination =
        options.write_to.map(|dir| checked_destination(workspace, dir)).transpose()?;
    if let Some(name) = options.branch {
        checked_branch(workspace, name)?;
    }
    let (base, ours, theirs) =
        (resolve(workspace, base)?, resolve(workspace, ours)?, resolve(workspace, theirs)?);

    let run = uuid::Uuid::new_v4().simple().to_string();
    let (tree, _) = scratch_at(workspace, &format!("merge-{}", &run[..8]), &ours)?;
    let scratch = tree.path.as_path();

    let ours_changes = raw_changes(workspace, &base, &ours)?;
    let their_changes = raw_changes(workspace, &base, &theirs)?;
    let mut files = Vec::new();
    let mut conflicts = Vec::new();
    let mut insertions = Vec::new();
    // Lines of `git update-index --index-info -z` that turn ours' tree into the result.
    let mut index_info = Vec::new();

    // A file one side renamed and the other edited is merged at its new path.
    let (our_renames, their_renames) =
        (renames(workspace, &base, &ours)?, renames(workspace, &base, &theirs)?);
    let mut followed = Vec::new();
    for by_theirs in [false, true] {
        let (own, own_changes, other, other_changes) = if by_theirs {
            (&their_renames, &their_changes, &our_renames, &ours_changes)
        } else {
            (&our_renames, &ours_changes, &their_renames, &their_changes)
        };
        for (from, to) in own {
            if let Some((_, other_to)) = other.iter().find(|(other_from, _)| other_from == from) {
                if !by_theirs && other_to != to {
                    conflicts.push(conflict(
                        from,
                        "rename_rename",
                        format!("ours renamed it to {to} and theirs renamed it to {other_to}"),
                        (None, None),
                    ));
                }
                continue;
            }
            let (Some(gone), Some(added), Some(edited)) =
                (own_changes.get(from), own_changes.get(to), other_changes.get(from))
            else {
                continue;
            };
            if other_changes.contains_key(to) {
                continue;
            }
            let moved = Raw {
                old_mode: gone.old_mode.clone(),
                old_sha: gone.old_sha.clone(),
                new_mode: added.new_mode.clone(),
                new_sha: added.new_sha.clone(),
            };
            let (o, t) = if by_theirs { (edited.clone(), moved) } else { (moved, edited.clone()) };
            followed.push((from.clone(), to.clone(), o, t, by_theirs));
        }
    }
    let mut paths: BTreeSet<&String> = ours_changes.keys().chain(their_changes.keys()).collect();
    for (from, to, o, t, by_theirs) in &followed {
        paths.remove(from);
        paths.remove(to);
        let mut how = merge_changed(
            workspace,
            scratch,
            to,
            (o, t),
            &mut index_info,
            (&mut conflicts, &mut insertions),
        )?;
        if how == "merged" {
            how = "renamed";
            if *by_theirs {
                // ours still has the file under its old name.
                set_entry(&mut index_info, "0", &t.old_sha, from);
            }
        }
        files.push(MergedFile { path: to.clone(), how, renamed_from: Some(from.clone()) });
    }

    for path in paths {
        let how = match (ours_changes.get(path), their_changes.get(path)) {
            (Some(_), None) => "ours_only",
            (None, Some(theirs)) => {
                let mode = if theirs.gone() { "0" } else { &theirs.new_mode };
                set_entry(&mut index_info, mode, &theirs.new_sha, path);
                "theirs_only"
            }
            (Some(o), Some(t)) => {
                if (&o.new_mode, &o.new_sha) == (&t.new_mode, &t.new_sha) {
                    "same"
                } else {
                    merge_changed(
                        workspace,
                        scratch,
                        path,
                        (o, t),
                        &mut index_info,
                        (&mut conflicts, &mut insertions),
                    )?
                }
            }
            (None, None) => continue,
        };
        files.push(MergedFile { path: path.clone(), how, renamed_from: None });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    if !index_info.is_empty() {
        git_with_input(scratch, &["update-index", "-z", "--index-info"], &index_info)?;
    }
    let merged_tree = git_text(scratch, &["write-tree"])?.trim().to_string();
    let diff = git_bytes(
        scratch,
        &[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--binary",
            &ours,
            &merged_tree,
            "--",
        ],
    )?;

    insertions.sort_by(|a, b| (&a.file, a.line).cmp(&(&b.file, b.line)));
    let clean = conflicts.is_empty();
    let verify = match (&options.verify, clean) {
        (Some(check), true) => Some(check_merged_tree(scratch, &base, &merged_tree, check)?),
        (Some(_), false) => Some(MergeVerify::unchecked(
            "the merge has a conflict, so there is no complete merged tree to build or test",
        )),
        (None, _) => None,
    };
    let mut report = MergeReport {
        base,
        ours,
        theirs,
        files,
        conflicts,
        insertions,
        clean,
        merged_tree,
        diff: String::from_utf8_lossy(&diff).into_owned(),
        written_to: None,
        branch: None,
        commit: None,
        not_written: None,
        verify,
        note: MERGE_NOTE,
    };
    if !report.accepted() && (destination.is_some() || options.branch.is_some()) {
        report.not_written = Some(match &report.verify {
            Some(verify) if report.clean => format!(
                "the merged tree was not verified ({}): {}; nothing was written",
                verify.status, verify.reason
            ),
            _ => format!(
                "{} conflict(s): nothing was written; the merged tree would be missing those files",
                report.conflicts.len()
            ),
        });
        return Ok(report);
    }
    if let Some(dir) = destination {
        let mut prefix = OsString::from("--prefix=");
        prefix.push(dir.as_os_str());
        prefix.push("/");
        let output = git_in(scratch)
            .args(["checkout-index", "--all"])
            .arg(prefix)
            .output()
            .map_err(|error| BeastError::Other(format!("git failed to start: {error}")))?;
        if !output.status.success() {
            return Err(git_error(&["checkout-index", "--all"], &output.stderr));
        }
        report.written_to = Some(dir.display().to_string());
    }
    if let Some(name) = options.branch {
        let message = format!("beast merge: {} into {}", &report.theirs[..12], &report.ours[..12]);
        let mut command = git_in(workspace);
        // A repository with no identity configured still gets a commit.
        let has_identity = git_in(workspace)
            .args(["var", "GIT_COMMITTER_IDENT"])
            .output()
            .is_ok_and(|output| output.status.success());
        if !has_identity {
            command
                .env("GIT_COMMITTER_NAME", "beast")
                .env("GIT_COMMITTER_EMAIL", "beast@localhost");
            command.env("GIT_AUTHOR_NAME", "beast").env("GIT_AUTHOR_EMAIL", "beast@localhost");
        }
        let output = command
            .args(["commit-tree", &report.merged_tree, "-p", &report.ours, "-p", &report.theirs])
            .args(["-m", &message])
            .output()
            .map_err(|error| BeastError::Other(format!("git failed to start: {error}")))?;
        if !output.status.success() {
            return Err(git_error(&["commit-tree"], &output.stderr));
        }
        let commit = String::from_utf8_lossy(&output.stdout).trim().to_string();
        // An empty old value makes git refuse if the branch appeared meanwhile.
        git_text(workspace, &["update-ref", &format!("refs/heads/{name}"), &commit, ""])?;
        report.branch = Some(name.to_string());
        report.commit = Some(commit);
    }
    Ok(report)
}

// ---- merging diffs ----

/// Whether two diffs of one batch can be merged, for each pair that changed a
/// common file.
#[derive(Clone, Debug, Serialize)]
pub struct PairMerge {
    pub a: String,
    pub b: String,
    /// The files both diffs changed, which are the ones merged.
    pub files: Vec<String>,
    pub clean: bool,
    pub conflicts: Vec<Conflict>,
}

/// A diff that could not be checked, and why.
#[derive(Clone, Debug, Serialize)]
pub struct Unchecked {
    pub name: String,
    pub reason: String,
}

/// The merge check of a batch of diffs made against one revision. Pairs that
/// changed no common file are not listed: nothing needs merging there.
#[derive(Clone, Debug, Default, Serialize)]
pub struct DiffMergeCheck {
    pub pairs: Vec<PairMerge>,
    /// Diffs that did not apply alone to the revision, so no pair with them was merged.
    pub unchecked: Vec<Unchecked>,
    /// Set when the check itself failed (git, the scratch worktree); then nothing was checked.
    pub error: Option<String>,
}

impl DiffMergeCheck {
    /// Every pair listed merges without a conflict, and nothing was left unchecked.
    #[must_use]
    pub fn clean(&self) -> bool {
        self.error.is_none()
            && self.unchecked.is_empty()
            && self.pairs.iter().all(|pair| pair.clean)
    }
}

/// The text of a file as the patch applier leaves it: `\n` line ends and one
/// final newline.
fn as_applied(bytes: Vec<u8>) -> Vec<u8> {
    let Some(text) = as_text(&bytes) else {
        return bytes;
    };
    let mut lines: Vec<&str> = text.split('\n').map(|line| line.trim_end_matches('\r')).collect();
    if text.ends_with('\n') {
        lines.pop();
    }
    let mut body = lines.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    body.into_bytes()
}

/// Check that the diffs of `items`, each made against `rev` in `workspace`,
/// can be merged pairwise. Each diff that shares a file with another is
/// applied alone, through `policy`, in one scratch worktree of `rev`, and the
/// file contents read back; then every such pair is merged with
/// [`merge_file`]. Nothing is applied to the workspace and no tree is written.
/// A failure of the check is returned in `error`, not raised, so a caller that
/// only adds this to a report is not stopped by it.
#[must_use]
pub fn check_diffs(
    workspace: &Path,
    policy: &Policy,
    rev: &str,
    items: &[Candidate],
) -> DiffMergeCheck {
    check_diffs_inner(workspace, policy, rev, items).unwrap_or_else(|error| DiffMergeCheck {
        error: Some(error.to_string()),
        ..Default::default()
    })
}

fn check_diffs_inner(
    workspace: &Path,
    policy: &Policy,
    rev: &str,
    items: &[Candidate],
) -> Result<DiffMergeCheck> {
    let paths: Vec<Vec<String>> = items.iter().map(|item| patch_target_paths(&item.diff)).collect();
    let mut pairs = Vec::new();
    let mut wanted = BTreeSet::new();
    for i in 0..items.len() {
        for j in i + 1..items.len() {
            let shared: Vec<String> =
                paths[i].iter().filter(|path| paths[j].contains(path)).cloned().collect();
            if !shared.is_empty() {
                wanted.extend([i, j]);
                pairs.push((i, j, shared));
            }
        }
    }
    if pairs.is_empty() {
        return Ok(DiffMergeCheck::default());
    }

    let run = uuid::Uuid::new_v4().simple().to_string();
    let (tree, _) = scratch_at(workspace, &format!("merge-{}", &run[..8]), rev)?;
    let mut policy = policy.clone();
    policy.workspace.clone_from(&tree.path);
    let mut bases: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
    let mut sides: BTreeMap<usize, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    let mut unchecked = Vec::new();
    for &index in &wanted {
        let item = &items[index];
        let touched = match apply_unified_diff(&policy, "merge-check", &HashMap::new(), &item.diff)
        {
            Ok(touched) => touched,
            Err(reason) => {
                unchecked.push(Unchecked { name: item.name.clone(), reason });
                continue;
            }
        };
        let mut side = BTreeMap::new();
        for path in touched {
            let full = tree.path.join(&path);
            side.insert(path.clone(), std::fs::read(&full)?);
            // Put the file back, so the next diff is applied to the revision too.
            let original = match bases.get(&path) {
                Some(original) => original.clone(),
                None => {
                    let original = blob_at(workspace, rev, &path)?;
                    bases.insert(path.clone(), original.clone());
                    original
                }
            };
            match original {
                Some(bytes) => std::fs::write(&full, bytes)?,
                None => {
                    let _ = std::fs::remove_file(&full);
                }
            }
        }
        sides.insert(index, side);
    }

    let mut checked = Vec::new();
    for (i, j, shared) in pairs {
        let (Some(a), Some(b)) = (sides.get(&i), sides.get(&j)) else { continue };
        let mut conflicts = Vec::new();
        for path in &shared {
            let (Some(ours), Some(theirs)) = (a.get(path), b.get(path)) else { continue };
            let base = bases.get(path).cloned().flatten().map(as_applied);
            conflicts.extend(merge_file(path, base.as_deref(), Some(ours), Some(theirs)).conflicts);
        }
        checked.push(PairMerge {
            a: items[i].name.clone(),
            b: items[j].name.clone(),
            files: shared,
            clean: conflicts.is_empty(),
            conflicts,
        });
    }
    Ok(DiffMergeCheck { pairs: checked, unchecked, error: None })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::Command;

    use super::*;

    const RUST: &str = "pub fn one() -> i32 {\n    1\n}\npub fn two() -> i32 {\n    2\n}\npub fn three() -> i32 {\n    3\n}\n";

    fn text(merged: &FileMerge) -> String {
        String::from_utf8(merged.content.clone().expect("a merged file")).unwrap()
    }

    fn merge(path: &str, base: &str, ours: &str, theirs: &str) -> FileMerge {
        merge_file(path, Some(base.as_bytes()), Some(ours.as_bytes()), Some(theirs.as_bytes()))
    }

    #[test]
    fn the_line_diff_finds_the_changed_regions_and_applying_them_gives_the_side_back() {
        let base: Vec<&str> = "a\nb\nc\nd\ne\nf\ng\n".split_inclusive('\n').collect();
        let side: Vec<&str> = "a\nB\nc\nd\nx\ny\ne\ng\n".split_inclusive('\n').collect();
        let regions = diff_regions(&base, &side);
        let shape: Vec<(usize, usize, Vec<&str>)> =
            regions.iter().map(|r| (r.start, r.end, r.new.clone())).collect();
        assert_eq!(
            shape,
            [(1, 2, vec!["B\n"]), (4, 4, vec!["x\n", "y\n"]), (5, 6, vec![])],
            "{regions:?}"
        );
        // Identical text has no region; an empty side is one region.
        assert!(diff_regions(&base, &base).is_empty());
        assert_eq!(diff_regions(&base, &[]).len(), 1);
        assert_eq!(diff_regions(&[], &base).len(), 1);
    }

    #[test]
    fn edits_to_two_different_functions_merge_cleanly_even_on_adjacent_lines() {
        // `one` ends on line 3 and `two` starts on line 4: git would stop here.
        let ours =
            RUST.replace("    1\n", "    10\n").replace("}\npub fn two", "} // end\npub fn two");
        let theirs = RUST.replace("pub fn two() -> i32 {", "pub fn two() -> i64 {");
        let merged = merge("lib.rs", RUST, &ours, &theirs);
        assert!(merged.conflicts.is_empty(), "{:?}", merged.conflicts);
        assert_eq!(
            text(&merged),
            "pub fn one() -> i32 {\n    10\n} // end\npub fn two() -> i64 {\n    2\n}\npub fn three() -> i32 {\n    3\n}\n"
        );
    }

    #[test]
    fn edits_to_the_same_function_conflict_and_name_the_symbol_and_both_hunks() {
        // Different lines of `two`: git merges these, a definition-level merge does not.
        let ours = RUST.replace("pub fn two() -> i32 {", "pub fn two() -> i64 {");
        let theirs = RUST.replace("    2\n", "    20\n");
        let merged = merge("lib.rs", RUST, &ours, &theirs);
        assert_eq!(merged.conflicts.len(), 1, "{:?}", merged.conflicts);
        let found = &merged.conflicts[0];
        assert_eq!((found.file.as_str(), found.kind), ("lib.rs", "same_definition"));
        assert_eq!(found.symbol.as_deref(), Some("two"));
        let (ours_hunk, theirs_hunk) =
            (found.ours.as_ref().unwrap(), found.theirs.as_ref().unwrap());
        assert_eq!(ours_hunk.start_line, 4);
        assert_eq!(ours_hunk.removed, ["pub fn two() -> i32 {"]);
        assert_eq!(ours_hunk.added, ["pub fn two() -> i64 {"]);
        assert_eq!(
            (theirs_hunk.start_line, &theirs_hunk.added[..]),
            (5, &["    20".to_string()][..])
        );
        // The file is left as ours has it.
        assert_eq!(text(&merged), ours);
    }

    #[test]
    fn a_method_edit_does_not_conflict_with_an_edit_to_another_method_of_the_same_impl() {
        let base = "struct S;\nimpl S {\n    fn a(&self) -> i32 {\n        1\n    }\n    fn b(&self) -> i32 {\n        2\n    }\n}\n";
        let ours = base.replace("        1\n", "        10\n");
        let theirs = base.replace("        2\n", "        20\n");
        let merged = merge("s.rs", base, &ours, &theirs);
        assert!(merged.conflicts.is_empty(), "{:?}", merged.conflicts);
        assert!(text(&merged).contains("10") && text(&merged).contains("20"));
        // Two edits to one method still conflict.
        let both = base.replace("        1\n", "        11\n");
        assert_eq!(merge("s.rs", base, &ours, &both).conflicts[0].symbol.as_deref(), Some("a"));
    }

    #[test]
    fn without_an_extent_only_the_same_lines_conflict() {
        let base = "1\n2\n3\n4\n5\n";
        // Adjacent lines of a text file: no definition says they belong together.
        let merged = merge("n.txt", base, "1\nTWO\n3\n4\n5\n", "1\n2\nTHREE\n4\n5\n");
        assert!(merged.conflicts.is_empty(), "{:?}", merged.conflicts);
        assert_eq!(text(&merged), "1\nTWO\nTHREE\n4\n5\n");
        // The same line changed two ways is a conflict with no symbol.
        let clash = merge("n.txt", base, "1\nTWO\n3\n4\n5\n", "1\ndos\n3\n4\n5\n");
        assert_eq!(clash.conflicts.len(), 1);
        assert_eq!(
            (clash.conflicts[0].kind, clash.conflicts[0].symbol.clone()),
            ("same_lines", None)
        );
        // The same change on both sides is taken once.
        let twice = merge("n.txt", base, "1\nTWO\n3\n4\n5\n", "1\nTWO\n3\n4\n5\nsix\n");
        assert_eq!(text(&twice), "1\nTWO\n3\n4\n5\nsix\n");
        // Two insertions at one point outside any definition are both kept, in the order of
        // their text, whichever side is ours.
        let (x, y) = ("1\nx\n2\n3\n4\n5\n", "1\ny\n2\n3\n4\n5\n");
        let inserts = merge("n.txt", base, x, y);
        assert!(inserts.conflicts.is_empty(), "{:?}", inserts.conflicts);
        assert_eq!(text(&inserts), "1\nx\ny\n2\n3\n4\n5\n");
        assert_eq!(text(&merge("n.txt", base, y, x)), text(&inserts));
    }

    #[test]
    fn insertions_at_one_point_are_reported_in_the_order_they_were_written_not_by_side() {
        let base = "1\n2\n3\n";
        let (x, y) = ("1\nx\n2\n3\n", "1\ny\n2\n3\n");
        // "line: side=text side=text", for each place.
        let shape = |merged: &FileMerge| -> Vec<String> {
            merged
                .insertions
                .iter()
                .map(|found| {
                    assert_eq!(found.file, "n.txt");
                    let order: Vec<String> = found
                        .order
                        .iter()
                        .map(|block| format!("{}={}", block.side, block.added.join("|")))
                        .collect();
                    format!("{}: {}", found.line, order.join(" "))
                })
                .collect()
        };
        assert_eq!(shape(&merge("n.txt", base, x, y)), ["2: ours=x theirs=y"]);
        // Swapped, the text order is the same and the side labels follow the text.
        assert_eq!(shape(&merge("n.txt", base, y, x)), ["2: theirs=x ours=y"]);
        // Appended at the end of the file: one past the last line.
        let end = merge("n.txt", base, "1\n2\n3\nb\n", "1\n2\n3\na\n");
        assert_eq!(shape(&end), ["4: theirs=a ours=b"]);
        assert_eq!(text(&end), "1\n2\n3\na\nb\n");
        // The same insertion on both sides is one change, not an ordering; an insertion beside
        // an edit elsewhere, an insertion inside a definition (a conflict) and a one-sided
        // insertion report nothing.
        assert!(merge("n.txt", base, x, x).insertions.is_empty());
        assert!(merge("n.txt", base, x, "1\n2\nTHREE\n").insertions.is_empty());
        assert!(merge("n.txt", base, x, base).insertions.is_empty());
        let a = RUST.replace("    2\n", "    let a = 1;\n    2\n");
        let b = RUST.replace("    2\n", "    let b = 1;\n    2\n");
        assert!(merge("lib.rs", RUST, &a, &b).insertions.is_empty());
        // Two functions appended at the end, outside every definition.
        let ours = format!("{RUST}pub fn beta() {{}}\n");
        let theirs = format!("{RUST}pub fn alpha() {{}}\n");
        let appended = merge("lib.rs", RUST, &ours, &theirs);
        assert_eq!(appended.insertions.len(), 1);
        assert_eq!(appended.insertions[0].order[0].added, ["pub fn alpha() {}"]);
        assert_eq!(appended.insertions[0].order[0].side, "theirs");
    }

    #[test]
    fn two_functions_appended_at_the_end_merge_in_a_fixed_order_but_two_edits_in_one_body_conflict()
    {
        let ours = format!("{RUST}pub fn beta() {{}}\n");
        let theirs = format!("{RUST}pub fn alpha() {{}}\n");
        let merged = merge("lib.rs", RUST, &ours, &theirs);
        assert!(merged.conflicts.is_empty(), "{:?}", merged.conflicts);
        assert_eq!(text(&merged), format!("{RUST}pub fn alpha() {{}}\npub fn beta() {{}}\n"));
        assert_eq!(text(&merge("lib.rs", RUST, &theirs, &ours)), text(&merged));
        // Both inserting a line at one point inside `two` is still two edits to one definition.
        let a = RUST.replace("    2\n", "    let a = 1;\n    2\n");
        let b = RUST.replace("    2\n", "    let b = 1;\n    2\n");
        let clash = merge("lib.rs", RUST, &a, &b);
        assert_eq!(clash.conflicts.len(), 1, "{:?}", clash.conflicts);
        assert_eq!(clash.conflicts[0].symbol.as_deref(), Some("two"));
    }

    fn line_symbol(name: &str, line: u32) -> beast_index::Symbol {
        beast_index::Symbol {
            name: name.into(),
            kind: "fn".into(),
            path: "x.rs".into(),
            line,
            end_line: 0,
            relationship: beast_index::Relationship::Parsed,
            parser: beast_index::ParserKind::Line,
            call_form: None,
        }
    }

    #[test]
    fn a_definition_the_line_parser_found_gets_an_extent_to_the_next_one() {
        // The line parser records no end. Tree-sitter always gives a tree for the file types
        // the index reads, so this is tested on the parser's symbols directly.
        let text = "fn one() {
    1
}

fn two() {
    let x = {
        2
    };
}

fn three() {}
";
        let defs = line_extents(
            text,
            vec![line_symbol("one", 1), line_symbol("two", 5), line_symbol("three", 11)],
        );
        let extents: Vec<(&str, usize, usize)> =
            defs.iter().map(|d| (d.name.as_str(), d.start, d.end)).collect();
        assert_eq!(extents, [("one", 1, 3), ("two", 5, 9), ("three", 11, 11)]);
        // A method indented under a type ends at the next definition no more indented.
        let nested = "impl S {
    fn a() {
        1
    }
    fn b() {}
}
";
        let defs = line_extents(nested, vec![line_symbol("a", 2), line_symbol("b", 5)]);
        assert_eq!((defs[0].start, defs[0].end, defs[1].end), (2, 4, 6));

        // Two edits in different lines of `two` conflict; edits to `one` and `two` do not.
        let one = text.replace("    1\n", "    10\n");
        let two_a = text.replace("    let x = {", "    let y = {");
        let two_b = text.replace("        2\n", "        20\n");
        let defs = line_extents(
            text,
            vec![line_symbol("one", 1), line_symbol("two", 5), line_symbol("three", 11)],
        );
        let clash = merge_with_defs("x.rs", &defs, text, &two_a, &two_b).unwrap_err();
        assert_eq!((clash.len(), clash[0].symbol.as_deref()), (1, Some("two")));
        let apart = merge_with_defs("x.rs", &defs, text, &one, &two_b).unwrap().text;
        assert!(apart.contains("    10\n") && apart.contains("        20\n"));
    }

    #[test]
    fn add_add_conflicts_unless_the_content_is_the_same() {
        let different = merge_file("new.rs", None, Some(b"fn a() {}\n"), Some(b"fn b() {}\n"));
        assert_eq!(different.conflicts.len(), 1);
        assert_eq!(different.conflicts[0].kind, "add_add");
        assert_eq!(different.conflicts[0].ours.as_ref().unwrap().added, ["fn a() {}"]);
        assert_eq!(different.content.as_deref(), Some(&b"fn a() {}\n"[..]));
        let same = merge_file("new.rs", None, Some(b"fn a() {}\n"), Some(b"fn a() {}\n"));
        assert!(same.conflicts.is_empty());
        assert_eq!(same.content.as_deref(), Some(&b"fn a() {}\n"[..]));
        // One side adding a file the other never had is not a merge at all.
        let one = merge_file("new.rs", None, Some(b"fn a() {}\n"), None);
        assert_eq!((one.conflicts.len(), one.content.as_deref()), (0, Some(&b"fn a() {}\n"[..])));
    }

    #[test]
    fn delete_modify_conflicts_on_either_side_and_a_delete_of_an_unchanged_file_wins() {
        let (base, edited) = (RUST.as_bytes(), RUST.replace("    1\n", "    10\n"));
        let ours_deleted = merge_file("lib.rs", Some(base), None, Some(edited.as_bytes()));
        assert_eq!(ours_deleted.conflicts.len(), 1, "{ours_deleted:?}");
        let found = &ours_deleted.conflicts[0];
        assert_eq!(found.kind, "delete_modify");
        assert!(found.detail.contains("ours deleted"), "{}", found.detail);
        assert_eq!(found.ours.as_ref().unwrap().removed.len(), 9);
        assert_eq!(found.theirs.as_ref().unwrap().added, ["    10"]);
        assert_eq!(ours_deleted.content, None);

        let theirs_deleted = merge_file("lib.rs", Some(base), Some(edited.as_bytes()), None);
        assert!(theirs_deleted.conflicts[0].detail.contains("theirs deleted"));
        assert_eq!(theirs_deleted.content.as_deref(), Some(edited.as_bytes()));

        let clean = merge_file("lib.rs", Some(base), None, Some(base));
        assert!(clean.conflicts.is_empty());
        assert_eq!(clean.content, None);
        assert_eq!(merge_file("lib.rs", Some(base), None, None).content, None);
    }

    #[test]
    fn a_binary_file_both_sides_changed_is_a_conflict_and_one_side_alone_is_taken() {
        let merged = merge_file("a.bin", Some(b"\0a"), Some(b"\0b"), Some(b"\0c"));
        assert_eq!(merged.conflicts[0].kind, "binary");
        assert_eq!(merged.content.as_deref(), Some(&b"\0b"[..]));
        let one = merge_file("a.bin", Some(b"\0a"), Some(b"\0a"), Some(b"\0c"));
        assert!(one.conflicts.is_empty());
        assert_eq!(one.content.as_deref(), Some(&b"\0c"[..]));
    }

    #[test]
    fn a_large_rewrite_beyond_the_diff_limit_is_one_block_that_conflicts_with_any_edit_in_it() {
        let base: String = (0..4000).map(|n| format!("line {n}\n")).collect();
        let rewritten: String = (0..4000).map(|n| format!("changed {n}\n")).collect();
        let touched = base.replace("line 2000\n", "edited\n");
        let merged = merge("big.txt", &base, &rewritten, &touched);
        assert_eq!(merged.conflicts.len(), 1, "{:?}", merged.conflicts.len());
        // An edit outside the rewritten span does not collide with it.
        let tail = format!("{base}extra\n");
        let kept = merge("big.txt", &base, &rewritten, &tail);
        assert!(kept.conflicts.is_empty());
        assert!(text(&kept).ends_with("changed 3999\nextra\n"));
    }

    // ---- real git repositories ----

    fn git(repo: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["-c", "user.email=t@example.com", "-c", "user.name=t"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    /// A repository with `lib.rs` on `main`, plus `ours` and `theirs` branches
    /// that `change` each edit. HEAD is left on `main`.
    fn repo_with_branches(
        base_files: &[(&str, &str)],
        ours: impl Fn(&Path),
        theirs: impl Fn(&Path),
    ) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "-q", "-b", "main"]);
        fs::write(dir.path().join(".gitignore"), ".beast/\n").unwrap();
        for (name, body) in base_files {
            fs::write(dir.path().join(name), body).unwrap();
        }
        git(dir.path(), &["add", "-A"]);
        git(dir.path(), &["commit", "-q", "-m", "base"]);
        let branch = |name: &str, change: &dyn Fn(&Path)| {
            git(dir.path(), &["checkout", "-q", "-b", name, "main"]);
            change(dir.path());
            git(dir.path(), &["add", "-A"]);
            git(dir.path(), &["commit", "-q", "--allow-empty", "-m", name]);
        };
        branch("ours", &ours);
        branch("theirs", &theirs);
        git(dir.path(), &["checkout", "-q", "main"]);
        dir
    }

    #[test]
    fn merging_revisions_combines_files_and_leaves_the_checkout_index_and_refs_alone() {
        let dir = repo_with_branches(
            &[("lib.rs", RUST), ("keep.txt", "keep\n"), ("gone.txt", "gone\n")],
            |repo| {
                fs::write(repo.join("lib.rs"), RUST.replace("    1\n", "    10\n")).unwrap();
                fs::write(repo.join("ours.txt"), "only ours\n").unwrap();
            },
            |repo| {
                fs::write(repo.join("lib.rs"), RUST.replace("    3\n", "    30\n")).unwrap();
                fs::remove_file(repo.join("gone.txt")).unwrap();
                fs::write(repo.join("keep.txt"), "kept, changed\n").unwrap();
            },
        );
        // A dirty checkout and index that the merge must not disturb.
        fs::write(dir.path().join("keep.txt"), "uncommitted\n").unwrap();
        fs::write(dir.path().join("staged.txt"), "staged\n").unwrap();
        git(dir.path(), &["add", "staged.txt"]);
        let before = (
            git(dir.path(), &["status", "--porcelain"]),
            git(dir.path(), &["ls-files", "-s"]),
            git(dir.path(), &["for-each-ref"]),
            git(dir.path(), &["rev-parse", "HEAD"]),
        );

        let report =
            merge_refs(dir.path(), "main", "ours", "theirs", &MergeOptions::default()).unwrap();
        assert!(report.clean, "{:?}", report.conflicts);
        let how: Vec<(&str, &str)> =
            report.files.iter().map(|file| (file.path.as_str(), file.how)).collect();
        assert_eq!(
            how,
            [
                ("gone.txt", "theirs_only"),
                ("keep.txt", "theirs_only"),
                ("lib.rs", "merged"),
                ("ours.txt", "ours_only"),
            ]
        );
        // The diff turns ours into the merge: theirs' edits, not ours' own.
        assert!(
            report.diff.contains("+    30") && report.diff.contains("-gone"),
            "{}",
            report.diff
        );
        assert!(!report.diff.contains("ours.txt"), "{}", report.diff);
        let merged_lib = git(dir.path(), &["show", &format!("{}:lib.rs", report.merged_tree)]);
        assert!(merged_lib.contains("    10\n") && merged_lib.contains("    30"), "{merged_lib}");

        let after = (
            git(dir.path(), &["status", "--porcelain"]),
            git(dir.path(), &["ls-files", "-s"]),
            git(dir.path(), &["for-each-ref"]),
            git(dir.path(), &["rev-parse", "HEAD"]),
        );
        assert_eq!(before, after);
        assert_eq!(fs::read_to_string(dir.path().join("keep.txt")).unwrap(), "uncommitted\n");
        assert_eq!(fs::read_dir(dir.path().join(".beast/worktrees")).unwrap().count(), 0);
    }

    #[test]
    fn a_conflicting_merge_names_the_symbol_keeps_the_file_as_ours_and_writes_nothing() {
        let dir = repo_with_branches(
            &[("lib.rs", RUST)],
            |repo| fs::write(repo.join("lib.rs"), RUST.replace("    2\n", "    20\n")).unwrap(),
            |repo| {
                let edited = RUST.replace("pub fn two() -> i32 {", "pub fn two() -> i64 {");
                fs::write(repo.join("lib.rs"), edited).unwrap();
            },
        );
        let out = tempfile::tempdir().unwrap();
        let target = out.path().join("merged");
        let report = merge_refs(
            dir.path(),
            "main",
            "ours",
            "theirs",
            &MergeOptions { write_to: Some(&target), branch: Some("merged"), ..Default::default() },
        )
        .unwrap();
        assert!(!report.clean);
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.conflicts[0].symbol.as_deref(), Some("two"));
        assert_eq!(report.files[0].how, "conflict");
        assert!(report.not_written.as_deref().unwrap().contains("1 conflict"));
        assert!(!target.exists());
        assert!(git(dir.path(), &["branch", "--list", "merged"]).is_empty());
        assert!(report.diff.is_empty(), "the file stays as ours has it: {}", report.diff);
    }

    #[test]
    fn a_clean_merge_can_be_written_to_a_new_directory_and_to_a_new_branch() {
        let dir = repo_with_branches(
            &[("lib.rs", RUST), ("run.sh", "echo hi\n")],
            |repo| fs::write(repo.join("lib.rs"), RUST.replace("    1\n", "    10\n")).unwrap(),
            |repo| {
                fs::write(repo.join("lib.rs"), RUST.replace("    3\n", "    30\n")).unwrap();
                fs::write(repo.join("added.txt"), "added\n").unwrap();
            },
        );
        let out = tempfile::tempdir().unwrap();
        let target = out.path().join("nested/merged");
        let report = merge_refs(
            dir.path(),
            "main",
            "ours",
            "theirs",
            &MergeOptions {
                write_to: Some(&target),
                branch: Some("combined"),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(report.clean && report.not_written.is_none());
        let written = fs::read_to_string(target.join("lib.rs")).unwrap();
        assert!(written.contains("    10\n") && written.contains("    30\n"), "{written}");
        assert_eq!(fs::read_to_string(target.join("added.txt")).unwrap(), "added\n");
        assert_eq!(fs::read_to_string(target.join("run.sh")).unwrap(), "echo hi\n");
        assert!(!target.join(".git").exists());

        let commit = report.commit.clone().unwrap();
        assert_eq!(git(dir.path(), &["rev-parse", "combined"]), commit);
        assert_eq!(
            git(dir.path(), &["rev-parse", &format!("{commit}^{{tree}}")]),
            report.merged_tree
        );
        let parents = git(dir.path(), &["log", "-1", "--format=%P", &commit]);
        assert_eq!(parents, format!("{} {}", report.ours, report.theirs));
        // The checkout did not move to it.
        assert_eq!(git(dir.path(), &["rev-parse", "--abbrev-ref", "HEAD"]), "main");
        assert!(!dir.path().join("added.txt").exists());

        // A used name, a bad name, a non-empty directory and one in the checkout are refused.
        let again =
            |options: MergeOptions<'_>| merge_refs(dir.path(), "main", "ours", "theirs", &options);
        assert!(again(MergeOptions { branch: Some("combined"), ..Default::default() }).is_err());
        assert!(again(MergeOptions { branch: Some("bad..name"), ..Default::default() }).is_err());
        assert!(again(MergeOptions { branch: Some("-x"), ..Default::default() }).is_err());
        assert!(again(MergeOptions { write_to: Some(&target), ..Default::default() }).is_err());
        let inside = dir.path().join("out");
        assert!(again(MergeOptions { write_to: Some(&inside), ..Default::default() }).is_err());
        assert!(!inside.exists());
        let under_beast = dir.path().join(".beast/merged");
        assert!(again(MergeOptions { write_to: Some(&under_beast), ..Default::default() }).is_ok());
        assert!(under_beast.join("lib.rs").exists());
    }

    #[test]
    fn add_add_delete_modify_and_a_mode_change_are_reported_across_revisions() {
        let dir = repo_with_branches(
            &[("old.rs", RUST), ("tool.sh", "echo\n")],
            |repo| {
                fs::write(repo.join("new.rs"), "fn a() {}\n").unwrap();
                fs::remove_file(repo.join("old.rs")).unwrap();
                let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
                fs::set_permissions(repo.join("tool.sh"), mode).unwrap();
            },
            |repo| {
                fs::write(repo.join("new.rs"), "fn b() {}\n").unwrap();
                fs::write(repo.join("old.rs"), RUST.replace("    1\n", "    10\n")).unwrap();
                fs::write(repo.join("tool.sh"), "echo there\n").unwrap();
            },
        );
        let report =
            merge_refs(dir.path(), "main", "ours", "theirs", &MergeOptions::default()).unwrap();
        let kinds: Vec<(&str, &str)> =
            report.conflicts.iter().map(|c| (c.file.as_str(), c.kind)).collect();
        assert_eq!(kinds, [("new.rs", "add_add"), ("old.rs", "delete_modify")]);
        // The mode change on one side and the edit on the other combine.
        let tool = report.files.iter().find(|file| file.path == "tool.sh").unwrap();
        assert_eq!(tool.how, "merged");
        let entry = git(dir.path(), &["ls-tree", &report.merged_tree, "tool.sh"]);
        assert!(entry.starts_with("100755 blob"), "{entry}");
        assert_eq!(
            git(dir.path(), &["show", &format!("{}:tool.sh", report.merged_tree)]),
            "echo there"
        );
    }

    #[test]
    fn check_diffs_merges_a_pair_that_shares_a_file_and_names_the_clash() {
        let dir = repo_with_branches(&[("lib.rs", RUST), ("other.txt", "x\n")], |_| {}, |_| {});
        let edit = |name: &str, from: &str, to: &str, line: usize| Candidate {
            name: name.into(),
            diff: format!("--- a/lib.rs\n+++ b/lib.rs\n@@ -{line} +{line} @@\n-{from}\n+{to}\n"),
        };
        let items = [
            edit("one", "    1", "    10", 2),
            edit("three", "    3", "    30", 8),
            edit("one-again", "pub fn one() -> i32 {", "pub fn one() -> i64 {", 1),
            Candidate {
                name: "elsewhere".into(),
                diff: "--- a/other.txt\n+++ b/other.txt\n@@ -1 +1 @@\n-x\n+y\n".into(),
            },
            edit("stale", "    nothing like it", "    5", 2),
        ];
        let head = git(dir.path(), &["rev-parse", "HEAD"]);
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let check = check_diffs(dir.path(), &policy, &head, &items);
        assert!(check.error.is_none(), "{:?}", check.error);
        let pair = |a: &str, b: &str| check.pairs.iter().find(|p| p.a == a && p.b == b);
        // Different functions of one file: clean.
        assert!(pair("one", "three").unwrap().clean, "{check:?}");
        // Two edits inside `one`, on different lines: a conflict in that definition.
        let clash = pair("one", "one-again").unwrap();
        assert!(!clash.clean);
        assert_eq!(clash.conflicts[0].symbol.as_deref(), Some("one"));
        assert_eq!(clash.files, ["lib.rs"]);
        // A diff that touches another file is not paired; one that does not apply is unchecked.
        assert!(check.pairs.iter().all(|p| p.a != "elsewhere" && p.b != "elsewhere"));
        assert_eq!(check.unchecked.len(), 1);
        assert_eq!(check.unchecked[0].name, "stale");
        assert!(!check.clean());
        // Nothing reached the checkout, and the scratch worktree is gone.
        assert_eq!(fs::read_to_string(dir.path().join("lib.rs")).unwrap(), RUST);
        assert_eq!(fs::read_dir(dir.path().join(".beast/worktrees")).unwrap().count(), 0);

        // Diffs that share no file need no worktree and no pair.
        let apart = check_diffs(dir.path(), &policy, &head, &[items[0].clone(), items[3].clone()]);
        assert!(apart.pairs.is_empty() && apart.clean());
        // A revision that does not exist is reported, not raised.
        let broken = check_diffs(dir.path(), &policy, "no-such-rev", &items[..2]);
        assert!(broken.error.is_some() && !broken.clean());
    }
    #[test]
    fn a_file_renamed_on_one_side_and_edited_on_the_other_merges_at_the_new_path() {
        let big = format!(
            "{RUST}// padding so the rename is found by similarity\n{}",
            "// pad\n".repeat(6)
        );
        let rename = |repo: &Path| {
            git(repo, &["mv", "lib.rs", "core.rs"]);
            fs::write(repo.join("core.rs"), big.replace("    1\n", "    10\n")).unwrap();
        };
        let edit = |repo: &Path| {
            fs::write(repo.join("lib.rs"), big.replace("    3\n", "    30\n")).unwrap()
        };
        for (ours_renames, expected_from) in [(true, "lib.rs"), (false, "lib.rs")] {
            let dir = if ours_renames {
                repo_with_branches(&[("lib.rs", &big)], rename, edit)
            } else {
                repo_with_branches(&[("lib.rs", &big)], edit, rename)
            };
            let report =
                merge_refs(dir.path(), "main", "ours", "theirs", &MergeOptions::default()).unwrap();
            assert!(report.clean, "{:?}", report.conflicts);
            let renamed = report.files.iter().find(|f| f.path == "core.rs").unwrap();
            assert_eq!(
                (renamed.how, renamed.renamed_from.as_deref()),
                ("renamed", Some(expected_from))
            );
            let listing = git(dir.path(), &["ls-tree", "-r", "--name-only", &report.merged_tree]);
            assert!(
                listing.lines().any(|l| l == "core.rs") && !listing.contains("lib.rs"),
                "{listing}"
            );
            let core = git(dir.path(), &["show", &format!("{}:core.rs", report.merged_tree)]);
            assert!(core.contains("    10\n") && core.contains("    30"), "{core}");
        }

        // Both edit the renamed function: a conflict at the new path.
        let clash = |repo: &Path| {
            fs::write(repo.join("lib.rs"), big.replace("    1\n", "    11\n")).unwrap()
        };
        let dir = repo_with_branches(&[("lib.rs", &big)], rename, clash);
        let report =
            merge_refs(dir.path(), "main", "ours", "theirs", &MergeOptions::default()).unwrap();
        assert!(!report.clean);
        assert_eq!(
            (report.conflicts[0].file.as_str(), report.conflicts[0].symbol.as_deref()),
            ("core.rs", Some("one"))
        );

        // Renamed to two different names: a conflict, not two copies.
        let to_a = |repo: &Path| {
            git(repo, &["mv", "lib.rs", "a.rs"]);
        };
        let to_b = |repo: &Path| {
            git(repo, &["mv", "lib.rs", "b.rs"]);
        };
        let dir = repo_with_branches(&[("lib.rs", &big)], to_a, to_b);
        let report =
            merge_refs(dir.path(), "main", "ours", "theirs", &MergeOptions::default()).unwrap();
        assert!(report.conflicts.iter().any(|c| c.kind == "rename_rename" && c.file == "lib.rs"));
    }
}
