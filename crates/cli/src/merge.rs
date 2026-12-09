//! `beast merge`: a three-way merge of git revisions that knows definitions.

use std::path::Path;

use beast_runtime::{MergeConflict, MergeOptions, MergeReport};

pub(crate) struct MergeArgs {
    pub base: String,
    pub ours: String,
    pub theirs: String,
    pub write_to: Option<std::path::PathBuf>,
    pub branch: Option<String>,
    pub json: bool,
}

/// Run the merge and print it. Exits 0 when it is clean and 1 when it has a
/// conflict, so a script can tell; nothing is written to the checkout either way.
pub(crate) fn merge_command(workspace: &Path, args: &MergeArgs) -> beast_kernel::Result<u8> {
    let options =
        MergeOptions { write_to: args.write_to.as_deref(), branch: args.branch.as_deref() };
    let report =
        beast_runtime::merge_refs(workspace, &args.base, &args.ours, &args.theirs, &options)?;
    if args.json {
        crate::print_value(true, &report);
    } else {
        for line in render(&report) {
            println!("{line}");
        }
    }
    Ok(u8::from(!report.clean))
}

fn short(hash: &str) -> &str {
    &hash[..hash.len().min(12)]
}

fn render(report: &MergeReport) -> Vec<String> {
    let mut lines = vec![format!(
        "merge of {} into {} (base {})",
        short(&report.theirs),
        short(&report.ours),
        short(&report.base)
    )];
    for file in &report.files {
        lines.push(format!("- {}: {}", file.path, file.how));
    }
    for found in &report.conflicts {
        lines.extend(render_conflict(found));
    }
    lines.push(if report.clean {
        format!("clean; merged tree {}", report.merged_tree)
    } else {
        format!(
            "{} conflict(s); files with a conflict are left as ours has them (merged tree {})",
            report.conflicts.len(),
            report.merged_tree
        )
    });
    if let Some(dir) = &report.written_to {
        lines.push(format!("merged tree written to {dir}"));
    }
    if let (Some(name), Some(commit)) = (&report.branch, &report.commit) {
        lines.push(format!("branch {name} created at {}", short(commit)));
    }
    if let Some(why) = &report.not_written {
        lines.push(format!("not written: {why}"));
    }
    if !report.diff.is_empty() {
        lines.push("diff to apply to ours:".to_string());
        lines.extend(report.diff.lines().map(str::to_string));
    }
    lines.push(report.note.to_string());
    lines
}

fn render_conflict(found: &MergeConflict) -> Vec<String> {
    let symbol = found.symbol.as_ref().map(|name| format!(" in `{name}`")).unwrap_or_default();
    let mut lines =
        vec![format!("conflict: {} ({}{symbol}): {}", found.file, found.kind, found.detail)];
    for (side, hunk) in [("ours", &found.ours), ("theirs", &found.theirs)] {
        let Some(hunk) = hunk else { continue };
        lines.push(format!("  {side}, base line {}:", hunk.start_line));
        lines.extend(hunk.removed.iter().map(|line| format!("    - {line}")));
        lines.extend(hunk.added.iter().map(|line| format!("    + {line}")));
        if hunk.elided > 0 {
            lines.push(format!("    ({} more line(s) not shown)", hunk.elided));
        }
    }
    lines
}
