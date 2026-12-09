//! Workspace extensions the run loop loads once per run, and the bookkeeping
//! it does after each tool call.
//!
//! Hooks come from `.beast/hooks.toml` and filter packs from
//! `.beast/filters/*.toml`. File tools cannot write under `.beast/`, and the
//! filesystem sandbox mounts it read-only. A shell call outside that sandbox
//! can still change these files, so a hook runs with the same network
//! isolation and deny-list as the shell tool and gains nothing over it.

use std::path::Path;

use beast_filters::{parse_pack_toml, FilterPack};
use beast_kernel::{
    now_rfc3339, resolve_in_workspace, Capability, MemoryClass, MemoryRecord, Policy, Result,
    VerificationState,
};
use beast_store::Store;
use beast_tools::{load_hooks, run_hook, Hook, ToolOutput};
use uuid::Uuid;

/// Hook name that runs before a tool call and can refuse it.
pub(crate) const PRE_TOOL: &str = "pre_tool";
/// Hook name that runs after a tool call. Its exit code is recorded only.
pub(crate) const POST_TOOL: &str = "post_tool";

#[derive(Clone, Debug, Default)]
pub(crate) struct Extensions {
    pub packs: Vec<FilterPack>,
    pub pre_tool: Vec<Hook>,
    pub post_tool: Vec<Hook>,
    /// Files that were skipped, with the reason.
    pub problems: Vec<String>,
}

impl Extensions {
    pub(crate) fn is_empty(&self) -> bool {
        self.packs.is_empty()
            && self.pre_tool.is_empty()
            && self.post_tool.is_empty()
            && self.problems.is_empty()
    }
}

/// Read hooks and filter packs from `workspace/.beast`. A file that does not
/// parse is skipped and named in `problems`; it never stops the run.
///
/// With `require_signature` a file that is not signed by a trusted key is
/// skipped the same way, and its problem says why.
pub(crate) fn load_extensions(workspace: &Path, require_signature: bool) -> Extensions {
    use crate::ext::{enforce_signature, ManifestKind};
    let mut extensions = Extensions::default();
    let state = workspace.join(".beast");
    if let Ok(text) = std::fs::read_to_string(state.join("hooks.toml")) {
        let allowed = enforce_signature(
            workspace,
            &state.join("hooks.toml"),
            ManifestKind::Hooks,
            require_signature,
        );
        if let Err(reason) = allowed {
            extensions.problems.push(reason);
        } else {
            match load_hooks(&text) {
                Ok(hooks) => {
                    for hook in hooks {
                        match hook.name.as_str() {
                        PRE_TOOL => extensions.pre_tool.push(hook),
                        POST_TOOL => extensions.post_tool.push(hook),
                        other => extensions.problems.push(format!(
                            "hooks.toml: hook '{other}' is not run; the name must be {PRE_TOOL} or {POST_TOOL}"
                        )),
                    }
                    }
                }
                Err(error) => extensions.problems.push(format!("hooks.toml: {error}")),
            }
        }
    }
    let mut files: Vec<_> = std::fs::read_dir(state.join("filters"))
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|extension| extension == "toml"))
        .collect();
    files.sort();
    for path in files {
        let name = path.file_name().map(|name| name.to_string_lossy().to_string());
        let name = name.unwrap_or_default();
        if let Err(reason) =
            enforce_signature(workspace, &path, ManifestKind::Filters, require_signature)
        {
            extensions.problems.push(reason);
            continue;
        }
        match std::fs::read_to_string(&path).map_err(|error| error.to_string()) {
            Ok(text) => match parse_pack_toml(&text) {
                Ok(pack) => extensions.packs.push(pack),
                Err(error) => extensions.problems.push(format!("filters/{name}: {error}")),
            },
            Err(error) => extensions.problems.push(format!("filters/{name}: {error}")),
        }
    }
    extensions
}

/// Run one hook under the shell tool's network rule.
///
/// When the policy denies the network and requires OS isolation, the hook runs
/// with no network (`unshare --net`, or Seatbelt on macOS), or is refused when isolation is unavailable and the
/// policy fails closed.
pub(crate) fn run_tool_hook(
    policy: &Policy,
    hook: &Hook,
    isolation_available: bool,
    env: &[(&str, &str)],
) -> std::result::Result<i32, String> {
    let isolate = !policy.allows(&Capability::Network) && policy.require_os_network_isolation;
    if isolate && !isolation_available && policy.fail_closed {
        return Err(
            "OS network isolation is unavailable; hook refused because the policy fails closed"
                .to_string(),
        );
    }
    run_hook(policy, hook, &policy.workspace, isolate && isolation_available, env)
}

/// Longest `BEAST_TOOL_COMMAND` a hook is given, in bytes.
const HOOK_COMMAND_LIMIT: usize = 4_096;

/// What a hook may know about a call beyond the tool's name.
///
/// `BEAST_TOOL_PATH` is the `path` argument and `BEAST_TOOL_COMMAND` is the
/// `command` argument, redacted and cut to [`HOOK_COMMAND_LIMIT`] bytes. No
/// other argument is passed, so file contents and patch bodies never reach a
/// hook. A value holding a NUL byte cannot be an environment value and is left
/// out.
pub(crate) fn hook_detail(arguments: &serde_json::Value) -> Vec<(&'static str, String)> {
    let text = |key: &str| arguments.get(key).and_then(|value| value.as_str());
    let mut detail = Vec::new();
    if let Some(path) = text("path") {
        detail.push(("BEAST_TOOL_PATH", path.to_string()));
    }
    if let Some(command) = text("command") {
        let mut command = beast_kernel::redact(command);
        let mut end = command.len().min(HOOK_COMMAND_LIMIT);
        while !command.is_char_boundary(end) {
            end -= 1;
        }
        command.truncate(end);
        detail.push(("BEAST_TOOL_COMMAND", command));
    }
    detail.retain(|(_, value)| !value.contains('\0'));
    detail
}

/// Run `tool` between the pre and post hooks.
///
/// Each hook sees `BEAST_HOOK` (`pre_tool` or `post_tool`) and `BEAST_TOOL`
/// (the tool's name), then the pairs in `detail` (see [`hook_detail`]). A post
/// hook also sees `BEAST_TOOL_EXIT`.
///
/// A pre hook that fails to start or exits non-zero refuses the call: the tool
/// is not run and the model receives an error result. Returns the output and
/// one `(hook, outcome)` line per hook that ran.
pub(crate) fn run_with_hooks(
    policy: &Policy,
    extensions: &Extensions,
    isolation_available: bool,
    tool_name: &str,
    detail: &[(&'static str, String)],
    tool: impl FnOnce() -> ToolOutput,
) -> (ToolOutput, Vec<(String, String)>) {
    let (refusal, mut outcomes) =
        run_pre_hooks(policy, extensions, isolation_available, tool_name, detail);
    if let Some(refusal) = refusal {
        return (refusal, outcomes);
    }
    let output = tool();
    outcomes.extend(run_post_hooks(
        policy,
        extensions,
        isolation_available,
        tool_name,
        detail,
        &output,
    ));
    (output, outcomes)
}

/// Run the `pre_tool` hooks. The first value is the error to return in place
/// of the tool's output when a hook refused the call.
pub(crate) fn run_pre_hooks(
    policy: &Policy,
    extensions: &Extensions,
    isolation_available: bool,
    tool_name: &str,
    detail: &[(&'static str, String)],
) -> (Option<ToolOutput>, Vec<(String, String)>) {
    let mut outcomes = Vec::new();
    let mut before = vec![("BEAST_HOOK", PRE_TOOL), ("BEAST_TOOL", tool_name)];
    before.extend(detail.iter().map(|(name, value)| (*name, value.as_str())));
    for hook in &extensions.pre_tool {
        let label = format!("{PRE_TOOL}:{}", hook.program);
        let reason = match run_tool_hook(policy, hook, isolation_available, &before) {
            Ok(0) => {
                outcomes.push((label, "exit 0".to_string()));
                continue;
            }
            Ok(code) => {
                outcomes.push((label, format!("exit {code}; call refused")));
                format!("exited {code}")
            }
            Err(error) => {
                outcomes.push((label, format!("{error}; call refused")));
                format!("did not run ({error})")
            }
        };
        let message =
            format!("{PRE_TOOL} hook '{}' {reason}; the tool call was not run", hook.program);
        return (Some(ToolOutput::error(message)), outcomes);
    }
    (None, outcomes)
}

/// Run the `post_tool` hooks for a call that produced `output`.
pub(crate) fn run_post_hooks(
    policy: &Policy,
    extensions: &Extensions,
    isolation_available: bool,
    tool_name: &str,
    detail: &[(&'static str, String)],
    output: &ToolOutput,
) -> Vec<(String, String)> {
    let mut outcomes = Vec::new();
    let exit = output.exit_code.unwrap_or(i32::from(output.is_error)).to_string();
    let mut after =
        vec![("BEAST_HOOK", POST_TOOL), ("BEAST_TOOL", tool_name), ("BEAST_TOOL_EXIT", &exit)];
    after.extend(detail.iter().map(|(name, value)| (*name, value.as_str())));
    for hook in &extensions.post_tool {
        let label = format!("{POST_TOOL}:{}", hook.program);
        match run_tool_hook(policy, hook, isolation_available, &after) {
            Ok(code) => outcomes.push((label, format!("exit {code}"))),
            Err(error) => outcomes.push((label, error)),
        }
    }
    outcomes
}

/// Holds each call a `compose` makes to the hooks and the tool-call budget,
/// as a call the model made itself would be. The hooks see the nested call's
/// own tool name, path, and command, not just `compose`.
pub(crate) struct ComposeGate {
    policy: Policy,
    extensions: std::sync::Arc<Extensions>,
    isolation_available: bool,
    /// How many more nested calls the budget allows.
    left: std::cell::Cell<u32>,
    made: std::cell::Cell<u32>,
    outcomes: std::cell::RefCell<Vec<(String, String)>>,
}

impl ComposeGate {
    pub(crate) fn new(
        policy: Policy,
        extensions: std::sync::Arc<Extensions>,
        isolation_available: bool,
        left: u32,
    ) -> Self {
        Self {
            policy,
            extensions,
            isolation_available,
            left: std::cell::Cell::new(left),
            made: std::cell::Cell::new(0),
            outcomes: std::cell::RefCell::new(Vec::new()),
        }
    }

    /// The hook outcomes of the nested calls, and how many nested calls were
    /// let through to the hooks (each one counts as a tool call).
    pub(crate) fn finish(self) -> (Vec<(String, String)>, u32) {
        (self.outcomes.into_inner(), self.made.get())
    }

    fn note(&self, name: &str, outcomes: Vec<(String, String)>) {
        self.outcomes.borrow_mut().extend(
            outcomes
                .into_iter()
                .map(|(hook, outcome)| (format!("{hook} for {name} in compose"), outcome)),
        );
    }
}

impl beast_tools::NestedGate for ComposeGate {
    fn before(
        &self,
        name: &str,
        arguments: &serde_json::Value,
    ) -> std::result::Result<(), ToolOutput> {
        if self.left.get() == 0 {
            return Err(ToolOutput::error(format!(
                "the tool call limit leaves no room for {name} inside compose; it was not run"
            )));
        }
        self.left.set(self.left.get() - 1);
        self.made.set(self.made.get() + 1);
        let detail = hook_detail(arguments);
        let (refusal, outcomes) =
            run_pre_hooks(&self.policy, &self.extensions, self.isolation_available, name, &detail);
        self.note(name, outcomes);
        refusal.map_or(Ok(()), Err)
    }

    fn after(&self, name: &str, arguments: &serde_json::Value, output: &ToolOutput) {
        let detail = hook_detail(arguments);
        let outcomes = run_post_hooks(
            &self.policy,
            &self.extensions,
            self.isolation_available,
            name,
            &detail,
            output,
        );
        self.note(name, outcomes);
    }
}

fn file_hash(workspace: &Path, relative: &str) -> Option<String> {
    std::fs::read(workspace.join(relative)).ok().map(|bytes| crate::fingerprint(&bytes))
}

fn relative_key(workspace: &Path, path: &str) -> Option<String> {
    let full = resolve_in_workspace(workspace, Path::new(path)).ok()?;
    let root = workspace.canonicalize().ok()?;
    Some(full.strip_prefix(&root).ok()?.to_string_lossy().replace('\\', "/"))
}

/// What happened when a write was claimed ahead of the tool.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PreClaim {
    /// Nothing was claimed: not a file-writing tool, no usable path, or already held.
    NotNeeded,
    /// This call took these claims. They are given back if the tool fails.
    Taken(Vec<String>),
    /// Another session holds a path. The text is the tool error to return.
    Refused(String),
}

/// The workspace-relative files a `write_file` or `apply_patch` call names.
fn write_targets(workspace: &Path, tool: &str, arguments: &serde_json::Value) -> Vec<String> {
    let text = |key: &str| arguments.get(key).and_then(|value| value.as_str());
    let named = match tool {
        "write_file" => text("path").map(|path| vec![path.to_string()]).unwrap_or_default(),
        "apply_patch" => text("diff").map(beast_tools::patch_target_paths).unwrap_or_default(),
        _ => Vec::new(),
    };
    named.iter().filter_map(|path| relative_key(workspace, path)).collect()
}

/// Claim the files a `write_file` or `apply_patch` call names before it runs.
///
/// The tool checks a snapshot of the claims, and the claim used to be recorded
/// only after the write. Two live runs could both pass the check and both
/// write. Claiming first lets the store pick one winner. When any file of a
/// patch is held elsewhere, the claims this call took are given back and the
/// patch is not applied. `shell` names its files only after it runs, so it
/// keeps that window.
pub(crate) fn claim_before_write(
    store: &Store,
    session_id: &str,
    workspace: &Path,
    tool: &str,
    arguments: &serde_json::Value,
    held: &std::collections::HashMap<String, String>,
) -> Result<PreClaim> {
    let mut taken = Vec::new();
    for key in write_targets(workspace, tool, arguments) {
        if held.get(&key).is_some_and(|holder| holder == session_id) || taken.contains(&key) {
            continue;
        }
        match store.claim_file(session_id, &key, "") {
            Ok(()) => taken.push(key),
            Err(beast_kernel::BeastError::Conflict(_)) => {
                for mine in &taken {
                    store.release_claim(session_id, mine)?;
                }
                let holder = store.claim_holder(&key)?.unwrap_or_else(|| "another session".into());
                return Ok(PreClaim::Refused(format!("{key} is claimed by {holder}")));
            }
            Err(error) => {
                // The run is about to fail and will drop all its claims. Give
                // these back now anyway, so this function leaves none behind.
                for mine in &taken {
                    let _ = store.release_claim(session_id, mine);
                }
                return Err(error);
            }
        }
    }
    Ok(if taken.is_empty() { PreClaim::NotNeeded } else { PreClaim::Taken(taken) })
}

/// What one tool call changed in the session's records.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct FileEffects {
    /// Paths another session already held, each with the holder's id.
    pub claim_conflicts: Vec<String>,
    /// Memory ids invalidated because their source file changed.
    pub invalidated: Vec<String>,
    /// Each file the call touched that still exists, with its content hash.
    pub touched: Vec<(String, String)>,
}

/// Record what a finished tool call means for claims and memory.
///
/// Each written file is claimed for the session unless `claim` is false (a
/// run in a private worktree holds no claims). Every live memory derived
/// from a file is re-hashed, so a write, a patch, or a shell command that
/// changed the file invalidates it. A successful `read_file` then records an
/// observation carrying the file's hash.
pub(crate) fn record_file_effects(
    store: &Store,
    session_id: &str,
    workspace: &Path,
    tool: &str,
    arguments: &serde_json::Value,
    output: &ToolOutput,
    claim: bool,
) -> Result<FileEffects> {
    let mut effects = FileEffects::default();
    for path in &output.files_touched {
        let hash = file_hash(workspace, path);
        if let Some(hash) = &hash {
            effects.touched.push((path.clone(), hash.clone()));
        }
        if claim && store.claim_file(session_id, path, &hash.unwrap_or_default()).is_err() {
            let holder = store.claim_holder(path)?.unwrap_or_else(|| "unknown".to_string());
            effects.claim_conflicts.push(format!("{path} (held by {holder})"));
        }
    }
    let mut records = store.memories(session_id, false)?;
    let mut sources: Vec<String> = records
        .iter()
        .filter(|record| record.derived_from_source() && record.source_hash.is_some())
        .map(|record| record.source.clone())
        .collect();
    sources.sort();
    sources.dedup();
    for source in sources {
        let current = file_hash(workspace, &source).unwrap_or_else(|| "missing".to_string());
        if beast_context::mark_stale(&mut records, &source, &current) == 0 {
            continue;
        }
        for record in records.iter().filter(|record| record.invalidated && record.source == source)
        {
            store.put_memory(record)?;
            effects.invalidated.push(record.id.clone());
        }
        records.retain(|record| !record.invalidated);
    }
    if tool == "read_file" && !output.is_error {
        let path = arguments.get("path").and_then(|value| value.as_str()).unwrap_or_default();
        if let Some(relative) = relative_key(workspace, path) {
            if let Some(hash) = file_hash(workspace, &relative) {
                let known = records.iter().any(|record| {
                    record.source == relative && record.source_hash.as_ref() == Some(&hash)
                });
                if !known {
                    store.put_memory(&MemoryRecord {
                        id: Uuid::new_v4().to_string(),
                        session_id: session_id.to_string(),
                        class: MemoryClass::Observation,
                        body: format!("{relative} was read at sha256 {}", &hash[..12]),
                        source: relative,
                        source_hash: Some(hash),
                        scope: "task".into(),
                        confidence: 1.0,
                        verification: VerificationState::Observed,
                        mandatory: false,
                        invalidated: false,
                        invalidation_reason: None,
                        created_at: now_rfc3339(),
                        symbols: vec![],
                    })?;
                }
            }
        }
    }
    Ok(effects)
}

#[cfg(test)]
mod tests {
    use super::{load_extensions, record_file_effects, run_tool_hook};
    use beast_kernel::Policy;
    use beast_store::Store;
    use beast_tools::{Hook, ToolOutput};

    fn written(path: &str) -> ToolOutput {
        ToolOutput {
            content: String::new(),
            is_error: false,
            exit_code: Some(0),
            files_touched: vec![path.to_string()],
        }
    }

    #[test]
    fn a_written_file_is_claimed_and_a_second_session_gets_a_conflict_naming_the_holder() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "x").unwrap();
        let store = Store::open(&dir.path().join("db")).unwrap();
        let none = serde_json::json!({});
        let first = record_file_effects(
            &store,
            "one",
            dir.path(),
            "write_file",
            &none,
            &written("a.txt"),
            true,
        )
        .unwrap();
        assert!(first.claim_conflicts.is_empty());
        assert_eq!(store.claim_holder("a.txt").unwrap().as_deref(), Some("one"));
        let second = record_file_effects(
            &store,
            "two",
            dir.path(),
            "write_file",
            &none,
            &written("a.txt"),
            true,
        )
        .unwrap();
        assert_eq!(second.claim_conflicts, ["a.txt (held by one)"]);
        // "one" holds no lease, so its claim is one a crashed run left.
        assert_eq!(store.release_stale_claims(0).unwrap(), 1);
        assert_eq!(store.claim_holder("a.txt").unwrap(), None);
    }

    #[test]
    fn a_hook_is_refused_when_isolation_is_required_and_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let hook =
            Hook { name: "pre_tool".into(), program: "touch".into(), args: vec!["ran".into()] };
        let error = run_tool_hook(&policy, &hook, false, &[]).unwrap_err();
        assert!(error.contains("fails closed"), "{error}");
        assert!(!dir.path().join("ran").exists());
        // The shell deny-list applies to a hook's command line too.
        let sudo = Hook { name: "pre_tool".into(), program: "sudo".into(), args: vec![] };
        assert!(run_tool_hook(&policy, &sudo, true, &[]).unwrap_err().contains("refused"));
    }

    #[test]
    fn a_workspace_without_extension_files_loads_nothing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_extensions(dir.path(), false).is_empty());
    }

    #[test]
    fn require_signature_skips_unsigned_hooks_and_filter_packs() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join(".beast");
        std::fs::create_dir_all(state.join("filters")).unwrap();
        std::fs::write(
            state.join("hooks.toml"),
            "[[hook]]\nname = \"pre_tool\"\nprogram = \"true\"\nargs = []\n",
        )
        .unwrap();
        std::fs::write(state.join("filters/p.toml"), "this is not a pack").unwrap();
        let open = load_extensions(dir.path(), false);
        assert_eq!(open.pre_tool.len(), 1);
        let closed = load_extensions(dir.path(), true);
        assert!(closed.pre_tool.is_empty());
        assert_eq!(closed.problems.len(), 2);
        assert!(closed.problems.iter().all(|problem| problem.contains("refused: unsigned")));
    }
}
