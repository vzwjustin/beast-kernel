//! `beast merge`: a three-way merge of git revisions that knows definitions.

use std::path::Path;

use beast_runtime::{MergeCheck, MergeConflict, MergeOptions, MergeReport, VerifyStatus};

pub(crate) struct MergeArgs {
    pub base: String,
    pub ours: String,
    pub theirs: String,
    pub write_to: Option<std::path::PathBuf>,
    pub branch: Option<String>,
    pub verify: bool,
    pub test_command: Option<String>,
    pub timeout_secs: u64,
    pub contract: Option<std::path::PathBuf>,
    pub json: bool,
}

/// Run the merge and print it. Exits 0 when it is clean (and, with `--verify`,
/// the merged tree passed its check) and 1 otherwise, so a script can tell;
/// nothing is written to the checkout either way.
pub(crate) fn merge_command(workspace: &Path, args: &MergeArgs) -> beast_kernel::Result<u8> {
    // A plain merge needs no configuration, so it still runs in a workspace never initialized.
    let config = args.verify.then(|| beast_runtime::BeastConfig::load(workspace)).transpose()?;
    let contract = args.contract.as_deref().map(beast_runtime::load_contract_file).transpose()?;
    let verify = config.as_ref().map(|config| MergeCheck {
        config,
        command: args.test_command.as_deref(),
        contract: contract.as_ref(),
        timeout: std::time::Duration::from_secs(args.timeout_secs.max(1)),
    });
    let options =
        MergeOptions { write_to: args.write_to.as_deref(), branch: args.branch.as_deref(), verify };
    let report =
        beast_runtime::merge_refs(workspace, &args.base, &args.ours, &args.theirs, &options)?;
    if args.json {
        crate::print_value(true, &report);
    } else {
        for line in render(&report) {
            println!("{line}");
        }
    }
    Ok(u8::from(!report.accepted()))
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
        let from =
            file.renamed_from.as_ref().map(|old| format!(" (from {old})")).unwrap_or_default();
        lines.push(format!("- {}: {}{from}", file.path, file.how));
    }
    for found in &report.conflicts {
        lines.extend(render_conflict(found));
    }
    for insertion in &report.insertions {
        lines.push(format!(
            "both sides inserted at base line {} of {}; both are kept, ordered by their text (not by side):",
            insertion.line, insertion.file
        ));
        for (number, block) in insertion.order.iter().enumerate() {
            lines.push(format!("  {}. from {}:", number + 1, block.side));
            lines.extend(block.added.iter().map(|line| format!("    + {line}")));
            if block.elided > 0 {
                lines.push(format!("    ({} more line(s) not shown)", block.elided));
            }
        }
    }
    if let Some(verify) = &report.verify {
        for path in &verify.contracts_changed {
            lines.push(format!(
                "note: the merge changes {path}; the check used the merged tree's standing contracts"
            ));
        }
        for id in &verify.set_aside {
            lines.push(format!(
                "standing contract {id} was not run: its `paths` name no file the merge changes"
            ));
        }
        for run in &verify.commands {
            let state = if run.passed { "passed" } else { "did not pass" };
            lines.push(format!(
                "check {}: `{}` {state} (exit {}, expected {})",
                run.source,
                run.command,
                run.exit_code.map_or("none".into(), |code| code.to_string()),
                run.expect_exit
            ));
            if let Some(output) = &run.output_tail {
                lines.extend(output.lines().map(|line| format!("    | {line}")));
            }
        }
        for check in &verify.checks {
            lines.push(format!("check {}: {:?}: {}", check.id, check.status, check.detail));
        }
        lines.push(format!("merged tree check: {}: {}", verify.status, verify.reason));
    }
    lines.push(if report.accepted() {
        let how = if report.verify.is_some() { "clean and verified" } else { "clean" };
        format!("{how}; merged tree {}", report.merged_tree)
    } else if report.clean {
        let status = report.verify.as_ref().map_or(VerifyStatus::Unchecked, |v| v.status);
        format!(
            "no text conflict, but NOT clean: the merged tree is {status} (merged tree {})",
            report.merged_tree
        )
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
