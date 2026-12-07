//! Native tools.
//!
//! Every call is authorized against the session policy before it runs.
//! Composition calls the same function, so a nested call cannot skip the check.

mod worktree;
pub use worktree::{
    accept_experiment, base_still_matches, create_experiment_worktree, worktree_base, Worktree,
};

mod sandbox;
pub use sandbox::{probe_filesystem_sandbox, run_sandboxed, SandboxProbe};

mod hooks;
pub use hooks::{load_hooks, run_hook, Hook};

mod landlock;
pub use landlock::{landlock_probe, optional_tool_available, LandlockProbe, LANDLOCK_MARKER_NAME};

mod git_status;
pub use git_status::{git_mutation_refused, git_status};

mod secret_paths;
use secret_paths::secret_path;

mod shell_policy;

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use beast_kernel::{
    authorize, redact, resolve_in_workspace, sha256_hex, AuthRequest, Capability, Decision, Policy,
};

#[derive(Clone, Debug)]
pub struct ToolContext {
    pub policy: Policy,
    pub session_id: String,
    pub claims: HashMap<String, String>,
    pub network_isolation: bool,
    /// Run shell commands inside the bubblewrap filesystem sandbox. The call
    /// is refused when the sandbox cannot start.
    pub filesystem_sandbox: bool,
}

/// True for a workspace-relative path under `.beast/`.
///
/// The directory holds the session database, configuration, hooks, and
/// filter packs. A file tool may write there only with `WritePolicy`.
#[must_use]
pub fn harness_state_path(relative: &str) -> bool {
    relative == ".beast" || relative.starts_with(".beast/")
}

const STATE_REFUSED: &str = "harness state under .beast/ is not writable without WritePolicy";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolOutput {
    pub content: String,
    pub is_error: bool,
    pub exit_code: Option<i32>,
    pub files_touched: Vec<String>,
}

impl ToolOutput {
    pub fn error(content: impl Into<String>) -> Self {
        Self { content: content.into(), is_error: true, exit_code: Some(1), files_touched: vec![] }
    }
}

#[must_use]
pub fn network_isolation_available() -> bool {
    static CACHED: OnceLock<bool> = OnceLock::new();
    *CACHED.get_or_init(|| {
        Command::new("unshare")
            .args(["--net", "--map-root-user", "true"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    })
}

pub fn execute_tool(
    context: &ToolContext,
    name: &str,
    arguments: &serde_json::Value,
) -> ToolOutput {
    execute_inner(context, name, arguments, 0)
}

fn execute_inner(
    context: &ToolContext,
    name: &str,
    arguments: &serde_json::Value,
    depth: u8,
) -> ToolOutput {
    if depth > 2 {
        return ToolOutput::error("tool composition depth exceeded");
    }
    match name {
        "read_file" => read_file(context, arguments),
        "write_file" => write_file(context, arguments),
        "list_dir" => list_dir(context, arguments),
        "search" => search(context, arguments),
        "shell" => shell(context, arguments),
        "apply_patch" => apply_patch(context, arguments),
        "git" => git(context, arguments),
        "http_request" => http_request(context, arguments),
        "compose" => compose(context, arguments, depth),
        "spawn_agent" => spawn_agent(context),
        other => ToolOutput::error(format!("unknown tool {other}")),
    }
}

fn authorize_path(
    context: &ToolContext,
    capability: Capability,
    path: &Path,
    detail: &str,
) -> Result<PathBuf, ToolOutput> {
    let resolved =
        resolve_in_workspace(&context.policy.workspace, path).map_err(ToolOutput::error)?;
    match authorize(
        &context.policy,
        &AuthRequest { capability, path: Some(resolved.clone()), detail: detail.to_string() },
    ) {
        Decision::Allow => Ok(resolved),
        Decision::Deny { reason } => Err(ToolOutput::error(reason)),
    }
}

fn read_file(context: &ToolContext, arguments: &serde_json::Value) -> ToolOutput {
    let Some(path) = arg_path(arguments) else {
        return ToolOutput::error("read_file requires path");
    };
    let Ok(full) = authorize_path(context, Capability::ReadFile, &path, "read_file") else {
        return authorize_path(context, Capability::ReadFile, &path, "read_file")
            .err()
            .unwrap_or_else(|| ToolOutput::error("denied"));
    };
    let relative = relative_key(&context.policy.workspace, &full);
    if secret_path(&relative) && !context.policy.allows(&Capability::ReadSecret) {
        return ToolOutput::error("secret path refused");
    }
    match fs::read_to_string(&full) {
        Ok(mut text) => {
            if text.len() > 200_000 {
                text.truncate(200_000);
                text.push_str("\n[truncated]");
            }
            ToolOutput {
                content: redact(&text),
                is_error: false,
                exit_code: Some(0),
                files_touched: vec![],
            }
        }
        Err(error) => ToolOutput::error(format!("read failed: {error}")),
    }
}

fn write_file(context: &ToolContext, arguments: &serde_json::Value) -> ToolOutput {
    let Some(path) = arg_path(arguments) else {
        return ToolOutput::error("write_file requires path");
    };
    let Some(content) = arguments.get("content").and_then(|value| value.as_str()) else {
        return ToolOutput::error("write_file requires content");
    };
    let full = match authorize_path(context, Capability::WriteFile, &path, "write_file") {
        Ok(path) => path,
        Err(output) => return output,
    };
    let relative = relative_key(&context.policy.workspace, &full);
    if secret_path(&relative) {
        return ToolOutput::error("secret path refused");
    }
    if harness_state_path(&relative) && !context.policy.allows(&Capability::WritePolicy) {
        return ToolOutput::error(STATE_REFUSED);
    }
    if let Some(holder) = context.claims.get(&relative) {
        if holder != &context.session_id {
            return ToolOutput::error(format!("{relative} is claimed by {holder}"));
        }
    }
    if let Some(expected) = arguments.get("expected_hash").and_then(|value| value.as_str()) {
        let current = if full.exists() {
            fs::read(&full).map(|bytes| sha256_hex(&bytes)).unwrap_or_default()
        } else {
            String::new()
        };
        if current != expected {
            return ToolOutput {
                content: format!("conflict: expected hash {expected}, found {current}"),
                is_error: true,
                exit_code: Some(1),
                files_touched: vec![],
            };
        }
    }
    if let Some(parent) = full.parent() {
        if let Err(error) = fs::create_dir_all(parent) {
            return ToolOutput::error(format!("create dir: {error}"));
        }
    }
    if let Err(error) = fs::write(&full, content) {
        return ToolOutput::error(format!("write failed: {error}"));
    }
    ToolOutput {
        content: format!("wrote {relative}"),
        is_error: false,
        exit_code: Some(0),
        files_touched: vec![relative],
    }
}

fn list_dir(context: &ToolContext, arguments: &serde_json::Value) -> ToolOutput {
    let path = arg_path(arguments).unwrap_or_else(|| PathBuf::from("."));
    let full = match authorize_path(context, Capability::ReadFile, &path, "list_dir") {
        Ok(path) => path,
        Err(output) => return output,
    };
    let entries = match fs::read_dir(&full) {
        Ok(entries) => entries,
        Err(error) => return ToolOutput::error(error.to_string()),
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        names.push(entry.file_name().to_string_lossy().to_string());
    }
    names.sort();
    ToolOutput {
        content: names.join("\n"),
        is_error: false,
        exit_code: Some(0),
        files_touched: vec![],
    }
}

fn search(context: &ToolContext, arguments: &serde_json::Value) -> ToolOutput {
    let Some(query) = arguments.get("query").and_then(|value| value.as_str()) else {
        return ToolOutput::error("search requires query");
    };
    let root = match authorize_path(context, Capability::ReadFile, Path::new("."), "search") {
        Ok(path) => path,
        Err(output) => return output,
    };
    let needle = query.to_lowercase();
    let mut hits = Vec::new();
    for entry in walkdir::WalkDir::new(&root).follow_links(false).into_iter().filter_map(Result::ok)
    {
        if hits.len() >= 40 {
            break;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.components().any(|component| {
            matches!(
                component.as_os_str().to_str(),
                Some("target" | ".git" | ".beast" | "node_modules")
            )
        }) {
            continue;
        }
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        for (index, line) in text.lines().enumerate() {
            if line.to_lowercase().contains(&needle) {
                let relative = relative_key(&root, path);
                hits.push(format!("{relative}:{}:{}", index + 1, redact(line)));
                if hits.len() >= 40 {
                    break;
                }
            }
        }
    }
    ToolOutput {
        content: hits.join("\n"),
        is_error: false,
        exit_code: Some(0),
        files_touched: vec![],
    }
}

fn shell(context: &ToolContext, arguments: &serde_json::Value) -> ToolOutput {
    let Some(command) = arguments.get("command").and_then(|value| value.as_str()) else {
        return ToolOutput::error("shell requires command");
    };
    if let Some(reason) = shell_policy::shell_refused(command) {
        return ToolOutput::error(reason);
    }
    if authorize(
        &context.policy,
        &AuthRequest {
            capability: Capability::Exec,
            path: Some(context.policy.workspace.clone()),
            detail: "shell".into(),
        },
    ) != Decision::Allow
    {
        return ToolOutput::error("Exec is not granted");
    }
    let network_denied = !context.policy.allows(&Capability::Network);
    let isolate = network_denied && context.policy.require_os_network_isolation;
    if isolate && !context.network_isolation && context.policy.fail_closed {
        return ToolOutput::error(
            "OS network isolation is unavailable; shell refused because the policy fails closed",
        );
    }
    let timeout = Duration::from_secs(
        arguments.get("timeout_secs").and_then(|value| value.as_u64()).unwrap_or(20).min(60),
    );
    let ran = if context.filesystem_sandbox {
        // `timeout` runs inside the sandbox, so the limit holds without a
        // host-side supervisor. The sandbox always unshares the network.
        let quoted = command.replace('\'', "'\\''");
        let wrapped = format!("timeout -k 2 {} sh -c '{quoted}'", timeout.as_secs());
        run_sandboxed("bwrap", &context.policy.workspace, &wrapped)
    } else {
        run_shell(command, &context.policy.workspace, timeout, isolate && context.network_isolation)
    };
    match ran {
        Ok((exit, output)) => ToolOutput {
            content: redact(&output),
            is_error: exit != 0,
            exit_code: Some(exit),
            files_touched: vec![],
        },
        Err(error) => ToolOutput::error(error),
    }
}

fn run_shell(
    command: &str,
    cwd: &Path,
    timeout: Duration,
    isolate_net: bool,
) -> Result<(i32, String), String> {
    let cmd = if isolate_net {
        let mut wrapped = Command::new("unshare");
        wrapped.args(["--net", "--map-root-user", "--", "sh", "-c", command]);
        wrapped
    } else {
        let mut wrapped = Command::new("sh");
        wrapped.arg("-c").arg(command);
        wrapped
    };
    run_command(cmd, cwd, timeout)
}

/// Run `cmd` in `cwd` in its own process group, killing the group at `timeout`.
///
/// Exit code 124 means the limit was reached.
fn run_command(mut cmd: Command, cwd: &Path, timeout: Duration) -> Result<(i32, String), String> {
    cmd.current_dir(cwd).stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|error| format!("spawn failed: {error}"))?;
    let pid = child.id();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_handle = std::thread::spawn(move || read_limited(stdout, 64 * 1024));
    let err_handle = std::thread::spawn(move || read_limited(stderr, 64 * 1024));
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() > timeout => {
                kill_tree(pid);
                let _ = child.wait();
                let stdout = out_handle.join().unwrap_or_default();
                let stderr = err_handle.join().unwrap_or_default();
                return Ok((124, format!("{stdout}\n{stderr}\ncommand timed out")));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(15)),
            Err(error) => return Err(error.to_string()),
        }
    };
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    let mut combined = stdout;
    if !stderr.is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    Ok((status.code().unwrap_or(1), combined))
}

fn read_limited(stream: Option<impl Read>, max: usize) -> String {
    let Some(mut stream) = stream else {
        return String::new();
    };
    let mut kept = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(count) => {
                if kept.len() < max {
                    let room = max - kept.len();
                    kept.extend_from_slice(&buf[..count.min(room)]);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&kept).to_string()
}

fn kill_tree(pid: u32) {
    #[cfg(unix)]
    {
        let _ = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        );
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

fn apply_patch(context: &ToolContext, arguments: &serde_json::Value) -> ToolOutput {
    let Some(diff) = arguments.get("diff").and_then(|value| value.as_str()) else {
        return ToolOutput::error("apply_patch requires diff");
    };
    match apply_unified_diff(&context.policy, &context.session_id, &context.claims, diff) {
        Ok(files) => ToolOutput {
            content: format!("patched {}", files.join(", ")),
            is_error: false,
            exit_code: Some(0),
            files_touched: files,
        },
        Err(error) => ToolOutput::error(error),
    }
}

pub fn apply_unified_diff(
    policy: &Policy,
    session_id: &str,
    claims: &HashMap<String, String>,
    diff: &str,
) -> Result<Vec<String>, String> {
    apply_diff_files(policy, session_id, claims, diff)
}

/// The file a `+++` header names, or `Some(None)` for `/dev/null`. `None`
/// when the line is not a `+++` header.
fn patch_header_target(line: &str) -> Option<Option<String>> {
    let path = line.strip_prefix("+++ ")?.split_whitespace().next().unwrap_or("");
    let path = path.trim_start_matches("b/");
    Some(if path == "/dev/null" { None } else { Some(path.to_string()) })
}

/// The files a unified diff would write, as the patch names them. This reads
/// the same `+++` headers [`apply_unified_diff`] does and touches no file.
#[must_use]
pub fn patch_target_paths(diff: &str) -> Vec<String> {
    let mut paths: Vec<String> =
        diff.split('\n').filter_map(patch_header_target).flatten().collect();
    paths.dedup();
    paths
}

struct PatchHunk {
    old_lines: Vec<String>,
    new_lines: Vec<String>,
}

struct PatchFile {
    path: String,
    hunks: Vec<PatchHunk>,
}

fn apply_diff_files(
    policy: &Policy,
    session_id: &str,
    claims: &HashMap<String, String>,
    diff: &str,
) -> Result<Vec<String>, String> {
    let mut files: Vec<PatchFile> = Vec::new();
    let mut current: Option<String> = None;
    let mut old_lines = Vec::new();
    let mut new_lines = Vec::new();
    let mut in_hunk = false;
    let push_hunk = |current: &Option<String>,
                     files: &mut Vec<PatchFile>,
                     old_lines: &mut Vec<String>,
                     new_lines: &mut Vec<String>| {
        let Some(path) = current.clone() else {
            return;
        };
        if old_lines.is_empty() && new_lines.is_empty() {
            return;
        }
        let hunk = PatchHunk {
            old_lines: std::mem::take(old_lines),
            new_lines: std::mem::take(new_lines),
        };
        if let Some(existing) = files.iter_mut().find(|file| file.path == path) {
            existing.hunks.push(hunk);
        } else {
            files.push(PatchFile { path, hunks: vec![hunk] });
        }
    };
    for line in diff.split('\n') {
        if let Some(target) = patch_header_target(line) {
            push_hunk(&current, &mut files, &mut old_lines, &mut new_lines);
            current = target;
            in_hunk = false;
            continue;
        }
        if line.starts_with("@@") {
            push_hunk(&current, &mut files, &mut old_lines, &mut new_lines);
            in_hunk = true;
            continue;
        }
        if !in_hunk {
            continue;
        }
        if let Some(text) = line.strip_prefix('+') {
            new_lines.push(text.to_string());
        } else if let Some(text) = line.strip_prefix('-') {
            old_lines.push(text.to_string());
        } else if let Some(text) = line.strip_prefix(' ') {
            old_lines.push(text.to_string());
            new_lines.push(text.to_string());
        }
    }
    push_hunk(&current, &mut files, &mut old_lines, &mut new_lines);

    let mut planned = Vec::new();
    for file in files {
        let relative = file.path;
        let full = authorize_path(
            &ToolContext {
                policy: policy.clone(),
                session_id: session_id.to_string(),
                claims: claims.clone(),
                network_isolation: false,
                filesystem_sandbox: false,
            },
            Capability::WriteFile,
            Path::new(&relative),
            "apply_patch",
        )
        .map_err(|output| output.content)?;
        let key = relative_key(&policy.workspace, &full);
        if harness_state_path(&key) && !policy.allows(&Capability::WritePolicy) {
            return Err(STATE_REFUSED.to_string());
        }
        if let Some(holder) = claims.get(&key) {
            if holder != session_id {
                return Err(format!("{key} is claimed by {holder}"));
            }
        }
        let original = if full.exists() {
            fs::read_to_string(&full).map_err(|error| error.to_string())?
        } else {
            String::new()
        };
        let mut lines = split_keep(original.as_str());
        for hunk in file.hunks {
            lines = replace_sequence(&lines, &hunk.old_lines, &hunk.new_lines)
                .ok_or_else(|| format!("hunk context did not match {relative}"))?;
        }
        let mut body = lines.join("\n");
        if !body.is_empty() {
            body.push('\n');
        }
        planned.push((full, body, key));
    }
    if planned.is_empty() {
        return Err("diff contained no applicable files".into());
    }
    // Every file was authorized and every hunk matched before the first write,
    // so a patch that is refused leaves no file changed.
    let mut touched = Vec::new();
    for (full, body, key) in planned {
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        fs::write(&full, body).map_err(|error| error.to_string())?;
        touched.push(key);
    }
    Ok(touched)
}

fn split_keep(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<String> =
        text.split('\n').map(|line| line.trim_end_matches('\r').to_string()).collect();
    if text.ends_with('\n') {
        lines.pop();
    }
    lines
}

fn replace_sequence(lines: &[String], old: &[String], new: &[String]) -> Option<Vec<String>> {
    if old.is_empty() {
        let mut next = new.to_vec();
        next.extend(lines.iter().cloned());
        return Some(next);
    }
    if lines.len() < old.len() {
        return None;
    }
    for start in 0..=lines.len() - old.len() {
        if lines[start..start + old.len()] == *old {
            let mut next = lines[..start].to_vec();
            next.extend(new.iter().cloned());
            next.extend(lines[start + old.len()..].iter().cloned());
            return Some(next);
        }
    }
    None
}

fn git(context: &ToolContext, arguments: &serde_json::Value) -> ToolOutput {
    let sub = arguments.get("subcommand").and_then(|value| value.as_str()).unwrap_or("status");
    let read_only = matches!(sub, "status" | "diff" | "log");
    let capability = if read_only { Capability::ReadFile } else { Capability::GitWrite };
    if authorize(
        &context.policy,
        &AuthRequest {
            capability,
            path: Some(context.policy.workspace.clone()),
            detail: format!("git {sub}"),
        },
    ) != Decision::Allow
    {
        return ToolOutput::error(format!("git {sub} is not permitted"));
    }
    let args: Vec<&str> = match sub {
        "status" => vec!["status", "--porcelain"],
        "diff" => vec!["diff", "--"],
        "log" => vec!["log", "-n", "5", "--oneline"],
        "commit" | "push" | "add" => {
            return ToolOutput::error("mutating git commands are not executed by this tool yet; GitWrite is recorded and the command is refused until an explicit commit path is reviewed");
        }
        other => return ToolOutput::error(format!("unsupported git subcommand {other}")),
    };
    let output = Command::new("git").arg("-C").arg(&context.policy.workspace).args(args).output();
    match output {
        Ok(output) => {
            let text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            ToolOutput {
                content: redact(&text),
                is_error: !output.status.success(),
                exit_code: output.status.code(),
                files_touched: vec![],
            }
        }
        Err(error) => ToolOutput::error(format!("git failed to start: {error}")),
    }
}

fn http_request(context: &ToolContext, arguments: &serde_json::Value) -> ToolOutput {
    if authorize(
        &context.policy,
        &AuthRequest { capability: Capability::Network, path: None, detail: "http_request".into() },
    ) != Decision::Allow
    {
        return ToolOutput::error("network access is denied");
    }
    let Some(url) = arguments.get("url").and_then(|value| value.as_str()) else {
        return ToolOutput::error("http_request requires url");
    };
    if url.starts_with("https://") {
        return ToolOutput::error(
            "HTTPS is unavailable in the std tool client; the capability check already passed",
        );
    }
    match http_get(url) {
        Ok((status, body)) => ToolOutput {
            content: redact(&format!("status: {status}\n{body}")),
            is_error: !(200..300).contains(&status),
            exit_code: Some(i32::from(status)),
            files_touched: vec![],
        },
        Err(error) => ToolOutput::error(error),
    }
}

fn http_get(url: &str) -> Result<(u16, String), String> {
    let rest = url.strip_prefix("http://").ok_or_else(|| format!("unsupported url {url}"))?;
    let (host_port, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = match host_port.split_once(':') {
        Some((host, port)) => {
            (host, port.parse::<u16>().map_err(|_| format!("bad port in {url}"))?)
        }
        None => (host_port, 80),
    };
    let mut stream = std::net::TcpStream::connect_timeout(
        &format!("{host}:{port}")
            .parse()
            .map_err(|error| format!("resolve {host}:{port}: {error}"))?,
        Duration::from_secs(3),
    )
    .map_err(|error| format!("connect failed: {error}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).map_err(|error| error.to_string())?;
    let request = format!("GET /{path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
    std::io::Write::write_all(&mut stream, request.as_bytes())
        .map_err(|error| error.to_string())?;
    let mut buffer = Vec::new();
    stream.take(64_000).read_to_end(&mut buffer).map_err(|error| error.to_string())?;
    let text = String::from_utf8_lossy(&buffer);
    let status = text.split_whitespace().nth(1).and_then(|code| code.parse().ok()).unwrap_or(0);
    Ok((status, text.to_string()))
}

fn compose(context: &ToolContext, arguments: &serde_json::Value, depth: u8) -> ToolOutput {
    let Some(calls) = arguments.get("calls").and_then(|value| value.as_array()) else {
        return ToolOutput::error("compose requires calls");
    };
    if calls.len() > 8 {
        return ToolOutput::error("compose accepts at most 8 calls");
    }
    let mut sections = Vec::new();
    let mut error = false;
    let mut touched = Vec::new();
    for call in calls {
        let name = call.get("name").and_then(|value| value.as_str()).unwrap_or("");
        if name == "compose" {
            return ToolOutput::error("compose cannot call compose");
        }
        let args = call.get("arguments").cloned().unwrap_or_else(|| serde_json::json!({}));
        let output = execute_inner(context, name, &args, depth + 1);
        if output.is_error {
            error = true;
        }
        touched.extend(output.files_touched.iter().cloned());
        sections.push(format!("## {name}\n{}", output.content));
    }
    ToolOutput {
        content: sections.join("\n"),
        is_error: error,
        exit_code: Some(if error { 1 } else { 0 }),
        files_touched: touched,
    }
}

fn spawn_agent(context: &ToolContext) -> ToolOutput {
    match authorize(
        &context.policy,
        &AuthRequest {
            capability: Capability::SpawnAgent,
            path: None,
            detail: "spawn_agent".into(),
        },
    ) {
        Decision::Allow => ToolOutput::error(
            "SpawnAgent is granted, but the scheduler must launch the child; the tool does not fork implicitly",
        ),
        Decision::Deny { reason } => ToolOutput::error(reason),
    }
}

fn arg_path(arguments: &serde_json::Value) -> Option<PathBuf> {
    arguments.get("path").and_then(|value| value.as_str()).map(PathBuf::from)
}

fn relative_key(workspace: &Path, full: &Path) -> String {
    let workspace = workspace.canonicalize().unwrap_or_else(|_| workspace.to_path_buf());
    full.strip_prefix(&workspace).unwrap_or(full).to_string_lossy().replace('\\', "/")
}

#[must_use]
pub fn tool_specs(include_extended: bool) -> Vec<serde_json::Value> {
    let mut specs = vec![
        spec("read_file", "Read a file inside the workspace", r#"{"path":"string"}"#),
        spec(
            "write_file",
            "Write a file inside the workspace",
            r#"{"path":"string","content":"string","expected_hash":"optional"}"#,
        ),
        spec("list_dir", "List one directory", r#"{"path":"string"}"#),
        spec("search", "Substring search", r#"{"query":"string"}"#),
        spec("shell", "Run a shell command in the workspace", r#"{"command":"string"}"#),
        spec("git", "Read-only git inspection", r#"{"subcommand":"status|diff|log"}"#),
    ];
    if include_extended {
        specs.push(spec("apply_patch", "Apply a unified diff", r#"{"diff":"string"}"#));
        specs.push(spec(
            "http_request",
            "HTTP request when network is granted",
            r#"{"url":"string"}"#,
        ));
        specs.push(spec("compose", "Run several tools under the same policy", r#"{"calls":[]}"#));
        specs.push(spec("spawn_agent", "Ask the scheduler to delegate", "{}"));
    }
    specs
}

fn spec(name: &str, description: &str, parameters: &str) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "description": description,
        "parameters": parameters,
    })
}

#[cfg(test)]
mod tests {
    use super::{execute_tool, network_isolation_available, ToolContext};
    use beast_kernel::{sha256_hex, Capability, Policy};
    use std::collections::HashMap;
    use std::fs;

    fn context(root: &std::path::Path, allow_network: bool) -> ToolContext {
        let mut policy = Policy::workspace_default(root.to_path_buf());
        policy.require_os_network_isolation = true;
        policy.fail_closed = true;
        if allow_network {
            policy.deny.retain(|cap| *cap != Capability::Network);
            policy.allow.push(Capability::Network);
        }
        ToolContext {
            policy,
            session_id: "s".into(),
            claims: HashMap::new(),
            network_isolation: network_isolation_available(),
            filesystem_sandbox: false,
        }
    }

    #[test]
    fn outside_write_is_denied_and_file_is_unchanged() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("secret.txt");
        fs::write(&target, "keep").unwrap();
        let output = execute_tool(
            &context(root.path(), false),
            "write_file",
            &serde_json::json!({"path": target, "content": "pwn"}),
        );
        assert!(output.is_error);
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
    }

    #[test]
    fn symlink_write_is_denied() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("link")).unwrap();
        let output = execute_tool(
            &context(root.path(), false),
            "write_file",
            &serde_json::json!({"path": "link/owned.txt", "content": "no"}),
        );
        assert!(output.is_error, "{}", output.content);
        assert!(!outside.path().join("owned.txt").exists());
    }

    #[test]
    fn stale_hash_does_not_overwrite() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("a.txt"), "v1").unwrap();
        let output = execute_tool(
            &context(root.path(), false),
            "write_file",
            &serde_json::json!({"path": "a.txt", "content": "v2", "expected_hash": "deadbeef"}),
        );
        assert!(output.is_error);
        assert!(output.content.contains("conflict"));
        assert_eq!(fs::read_to_string(root.path().join("a.txt")).unwrap(), "v1");
    }

    #[test]
    fn matching_hash_allows_write() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("a.txt"), "v1").unwrap();
        let hash = sha256_hex(b"v1");
        let output = execute_tool(
            &context(root.path(), false),
            "write_file",
            &serde_json::json!({"path": "a.txt", "content": "v2", "expected_hash": hash}),
        );
        assert!(!output.is_error, "{}", output.content);
        assert_eq!(fs::read_to_string(root.path().join("a.txt")).unwrap(), "v2");
    }

    #[test]
    fn claim_from_another_session_blocks_write() {
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), false);
        ctx.claims.insert("a.txt".into(), "other".into());
        let output =
            execute_tool(&ctx, "write_file", &serde_json::json!({"path": "a.txt", "content": "x"}));
        assert!(output.is_error);
        assert!(!root.path().join("a.txt").exists());
    }

    #[test]
    fn compose_cannot_bypass_the_jail() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let output = execute_tool(
            &context(root.path(), false),
            "compose",
            &serde_json::json!({
                "calls": [{
                    "name": "write_file",
                    "arguments": {"path": outside.path().join("x"), "content": "no"}
                }]
            }),
        );
        assert!(output.is_error, "{}", output.content);
        assert!(!outside.path().join("x").exists());
    }

    #[test]
    fn http_is_denied_without_network_capability() {
        let root = tempfile::tempdir().unwrap();
        let output = execute_tool(
            &context(root.path(), false),
            "http_request",
            &serde_json::json!({"url": "http://127.0.0.1:9/"}),
        );
        assert!(output.is_error);
        assert!(output.content.contains("denied"));
    }

    #[test]
    fn patch_updates_a_file() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("demo.py"), "def add(a, b):\n    return a - b\n").unwrap();
        let diff = "\
--- a/demo.py
+++ b/demo.py
@@ -1,2 +1,2 @@
 def add(a, b):
-    return a - b
+    return a + b
";
        let output = execute_tool(
            &context(root.path(), false),
            "apply_patch",
            &serde_json::json!({"diff": diff}),
        );
        assert!(!output.is_error, "{}", output.content);
        let body = fs::read_to_string(root.path().join("demo.py")).unwrap();
        assert!(body.contains("return a + b"));
        assert!(!body.contains("return a - b"));
    }

    #[test]
    fn read_file_refuses_secret_env_without_returning_the_body() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(".env"), "TOKEN=hidden-value\n").unwrap();
        let ctx = context(root.path(), false);
        assert!(!ctx.policy.allows(&Capability::ReadSecret));
        let output = execute_tool(&ctx, "read_file", &serde_json::json!({"path": ".env"}));
        assert!(output.is_error, "{}", output.content);
        assert!(output.content.contains("secret"), "{}", output.content);
        assert!(!output.content.contains("hidden-value"), "{}", output.content);
    }

    #[test]
    fn read_secret_capability_allows_secret_file_read() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(".env"), "visible-body\n").unwrap();
        let mut ctx = context(root.path(), false);
        ctx.policy.deny.retain(|capability| *capability != Capability::ReadSecret);
        ctx.policy.allow.push(Capability::ReadSecret);
        assert!(ctx.policy.allows(&Capability::ReadSecret));
        let output = execute_tool(&ctx, "read_file", &serde_json::json!({"path": ".env"}));
        assert!(!output.is_error, "{}", output.content);
        assert!(output.content.contains("visible-body"), "{}", output.content);
    }

    #[test]
    fn write_file_refuses_secret_path_without_creating_or_modifying_it() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), false);
        assert!(ctx.policy.allows(&Capability::WriteFile));
        let created = execute_tool(
            &ctx,
            "write_file",
            &serde_json::json!({"path": ".env", "content": "TOKEN=hidden-value"}),
        );
        assert!(created.is_error, "{}", created.content);
        assert!(created.content.contains("secret"), "{}", created.content);
        assert!(!created.content.contains("hidden-value"), "{}", created.content);
        assert!(!root.path().join(".env").exists());

        fs::write(root.path().join("key.pem"), "TOKEN=hidden-value\n").unwrap();
        let modified = execute_tool(
            &ctx,
            "write_file",
            &serde_json::json!({"path": "key.pem", "content": "TOKEN=replaced"}),
        );
        assert!(modified.is_error, "{}", modified.content);
        assert!(modified.content.contains("secret"), "{}", modified.content);
        assert!(!modified.content.contains("replaced"), "{}", modified.content);
        assert_eq!(
            fs::read_to_string(root.path().join("key.pem")).unwrap(),
            "TOKEN=hidden-value\n"
        );

        let nested = execute_tool(
            &ctx,
            "write_file",
            &serde_json::json!({"path": ".ssh/config", "content": "Host *\n"}),
        );
        assert!(nested.is_error, "{}", nested.content);
        assert!(nested.content.contains("secret"), "{}", nested.content);
        assert!(!root.path().join(".ssh").exists());
    }

    #[test]
    fn notes_env_is_readable_and_writable() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), false);
        let written = execute_tool(
            &ctx,
            "write_file",
            &serde_json::json!({"path": "notes.env", "content": "TOPIC=public\n"}),
        );
        assert!(!written.is_error, "{}", written.content);
        assert_eq!(fs::read_to_string(root.path().join("notes.env")).unwrap(), "TOPIC=public\n");
        let output = execute_tool(&ctx, "read_file", &serde_json::json!({"path": "notes.env"}));
        assert!(!output.is_error, "{}", output.content);
        assert!(output.content.contains("TOPIC=public"), "{}", output.content);
    }

    #[test]
    fn read_redacts_secrets() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("env.txt"), "api_key=supersecretvalue123\n").unwrap();
        let output = execute_tool(
            &context(root.path(), false),
            "read_file",
            &serde_json::json!({"path": "env.txt"}),
        );
        assert!(!output.is_error);
        assert!(!output.content.contains("supersecretvalue123"));
        assert!(output.content.contains("[REDACTED]"));
    }

    #[test]
    fn shell_failure_keeps_exit_status() {
        let root = tempfile::tempdir().unwrap();
        if !network_isolation_available() {
            let output = execute_tool(
                &context(root.path(), false),
                "shell",
                &serde_json::json!({"command": "exit 3"}),
            );
            assert!(output.is_error);
            assert!(output.content.contains("fails closed") || output.exit_code == Some(3));
            return;
        }
        let output = execute_tool(
            &context(root.path(), false),
            "shell",
            &serde_json::json!({"command": "exit 3"}),
        );
        assert!(output.is_error);
        assert_eq!(output.exit_code, Some(3));
    }

    #[test]
    fn git_commit_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let output = execute_tool(
            &context(root.path(), false),
            "git",
            &serde_json::json!({"subcommand": "commit"}),
        );
        assert!(output.is_error);
    }

    #[test]
    fn a_patch_whose_second_file_does_not_match_changes_no_file() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("a.txt"), "one\n").unwrap();
        std::fs::write(root.path().join("b.txt"), "two\n").unwrap();
        let diff = "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-one\n+ONE\n\
                    --- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-not there\n+TWO\n";
        assert_eq!(super::patch_target_paths(diff), ["a.txt", "b.txt"]);
        assert!(super::patch_target_paths("--- a/x\n+++ /dev/null\n").is_empty());
        let output = execute_tool(
            &context(root.path(), false),
            "apply_patch",
            &serde_json::json!({"diff": diff}),
        );
        assert!(output.is_error, "{}", output.content);
        assert_eq!(std::fs::read_to_string(root.path().join("a.txt")).unwrap(), "one\n");
        assert!(output.files_touched.is_empty());
    }
}
