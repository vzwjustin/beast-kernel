//! Official subscription CLIs.
//!
//! BEAST invokes the vendor command installed on PATH. It does not read
//! credential caches, replay OAuth tokens, or pass permission-bypass flags.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use beast_kernel::{redact, BeastError, Message, Role};
use serde::Serialize;
use serde_json::Value;

use crate::{GenerateRequest, GenerateResponse, ModelProvider, TokenUsage};

const HELP_TIMEOUT: Duration = Duration::from_secs(2);
const STATUS_TIMEOUT: Duration = Duration::from_secs(2);

/// One official subscription CLI. Login and status argument lists are empty
/// when the vendor has no command BEAST can run without reading credentials.
#[derive(Clone, Copy, Debug)]
pub struct SubscriptionSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub binaries: &'static [&'static str],
    pub login_args: &'static [&'static str],
    pub status_args: &'static [&'static str],
    pub env_remove: &'static [&'static str],
    pub docs_url: &'static str,
    pub note: &'static str,
}

/// Result of looking for one subscription CLI on a PATH string.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SubscriptionReport {
    pub id: String,
    pub name: String,
    pub installed: bool,
    pub binary: Option<String>,
    pub signed_in: Option<bool>,
    pub detail: String,
    pub docs_url: String,
    pub login_command: Vec<String>,
    pub reads_token_files: bool,
    pub can_run: bool,
}

const CLAUDE_NOTE: &str = "Claude Code uses the Claude Pro/Max/Team/Enterprise login. An API key in the environment makes Claude Code bill the API instead of the subscription.";
const CODEX_NOTE: &str =
    "codex exec reuses the saved ChatGPT sign-in. BEAST does not read ~/.codex/auth.json.";
const GEMINI_NOTE: &str = "Run `gemini` and choose Sign in with Google for the Google AI Pro or Ultra account. There is no documented login or status command that avoids reading the credential cache, so BEAST will not spawn one.";
const CURSOR_NOTE: &str = "Cursor login is `<binary> login` only when --help documents login. BEAST runs `<binary> -p` only when --help documents print mode and will not guess a private protocol.";

const SPECS: &[SubscriptionSpec] = &[
    SubscriptionSpec {
        id: "claude",
        name: "Claude Code",
        binaries: &["claude"],
        login_args: &["auth", "login"],
        status_args: &["auth", "status"],
        env_remove: &["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"],
        docs_url: "https://code.claude.com/docs/en/headless",
        note: CLAUDE_NOTE,
    },
    SubscriptionSpec {
        id: "codex",
        name: "Codex",
        binaries: &["codex"],
        login_args: &["login"],
        status_args: &["login", "status"],
        env_remove: &["OPENAI_API_KEY", "CODEX_API_KEY"],
        docs_url: "https://developers.openai.com/codex/non-interactive-mode",
        note: CODEX_NOTE,
    },
    SubscriptionSpec {
        id: "gemini",
        name: "Gemini CLI",
        binaries: &["gemini"],
        login_args: &[],
        status_args: &[],
        env_remove: &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        docs_url: "https://geminicli.com/docs/get-started/authentication/",
        note: GEMINI_NOTE,
    },
    SubscriptionSpec {
        id: "cursor",
        name: "Cursor Agent",
        binaries: &["agent", "cursor-agent"],
        login_args: &[],
        status_args: &[],
        env_remove: &[],
        docs_url: "https://cursor.com/docs/cli/headless",
        note: CURSOR_NOTE,
    },
];

#[must_use]
pub fn subscription_spec(id: &str) -> Option<&'static SubscriptionSpec> {
    SPECS.iter().find(|spec| spec.id == id)
}

#[must_use]
pub fn probe_subscriptions(path_env: &str) -> Vec<SubscriptionReport> {
    SPECS.iter().map(|spec| probe_one(spec, path_env)).collect()
}

pub fn parse_subscription_output(
    id: &str,
    stdout: &str,
    stderr: &str,
    exit_code: i32,
) -> Result<String, String> {
    if exit_code != 0 {
        return Err(bounded(&format!("{id} exited {exit_code}: {stderr} {stdout}")));
    }
    let text = match id {
        "claude" => claude_text(stdout),
        "codex" => codex_text(stdout),
        _ => stdout.to_string(),
    };
    Ok(redact(&text))
}

/// Invokes one official subscription CLI. `name()` is the spec id.
pub struct SubscriptionProvider {
    id: String,
    path_env: Option<String>,
    /// The directory the CLI is started in. An official CLI works on the
    /// directory it starts in, so this is the run's workspace.
    workspace: PathBuf,
}

impl SubscriptionProvider {
    #[must_use]
    pub fn new(id: impl Into<String>, workspace: impl Into<PathBuf>) -> Self {
        Self { id: id.into(), path_env: None, workspace: workspace.into() }
    }
}

#[async_trait]
impl ModelProvider for SubscriptionProvider {
    fn name(&self) -> &str {
        &self.id
    }

    async fn generate(&self, request: GenerateRequest) -> Result<GenerateResponse, BeastError> {
        let id = self.id.clone();
        let path_env = self.path_env.clone();
        let workspace = self.workspace.clone();
        // The API key is not moved into the child. Subscription CLIs use their own login.
        let GenerateRequest { messages, timeout, on_delta, .. } = request;
        let text = tokio::task::spawn_blocking(move || {
            execute_subscription(&id, path_env.as_deref(), &workspace, &messages, timeout)
        })
        .await
        .map_err(|error| BeastError::Provider(redact(&error.to_string())))??;
        if let Some(callback) = &on_delta {
            callback(&text);
        }
        Ok(GenerateResponse {
            message: Message::text(Role::Assistant, text),
            usage: TokenUsage::default(),
            events: vec!["message_stop".into()],
        })
    }
}

fn probe_one(spec: &SubscriptionSpec, path_env: &str) -> SubscriptionReport {
    let Some(binary) = find_binary(spec.binaries, path_env) else {
        return SubscriptionReport {
            id: spec.id.into(),
            name: spec.name.into(),
            installed: false,
            binary: None,
            signed_in: None,
            detail: redact(&format!("{} is not installed on PATH. {}", spec.name, spec.note)),
            docs_url: spec.docs_url.into(),
            login_command: Vec::new(),
            reads_token_files: false,
            can_run: false,
        };
    };
    if spec.id == "cursor" {
        return probe_cursor(spec, &binary);
    }
    let signed_in = probe_status(spec, &binary);
    let binary_text = path_text(&binary);
    SubscriptionReport {
        id: spec.id.into(),
        name: spec.name.into(),
        installed: true,
        binary: Some(binary_text.clone()),
        signed_in,
        detail: redact(&installed_detail(spec, signed_in)),
        docs_url: spec.docs_url.into(),
        login_command: command_line(&binary_text, spec.login_args),
        reads_token_files: false,
        can_run: true,
    }
}

fn probe_cursor(spec: &SubscriptionSpec, binary: &Path) -> SubscriptionReport {
    let help = help_text(binary, spec.env_remove).unwrap_or_default();
    let can_run = help_supports_print(&help);
    let binary_text = path_text(binary);
    let login_command = if help_supports_login(&help) {
        vec![binary_text.clone(), "login".into()]
    } else {
        Vec::new()
    };
    let detail = if can_run {
        "Cursor CLI documents print mode. BEAST will run it with -p and will not pass --always-approve or --force.".to_string()
    } else {
        "BEAST will not guess a private protocol.".to_string()
    };
    SubscriptionReport {
        id: spec.id.into(),
        name: spec.name.into(),
        installed: true,
        binary: Some(binary_text),
        signed_in: None,
        detail,
        docs_url: spec.docs_url.into(),
        login_command,
        reads_token_files: false,
        can_run,
    }
}

fn probe_status(spec: &SubscriptionSpec, binary: &Path) -> Option<bool> {
    if spec.status_args.is_empty() {
        return None;
    }
    let args = owned_args(spec.status_args);
    let output = run_command(binary, &args, STATUS_TIMEOUT, spec.env_remove, None).ok()?;
    interpret_sign_in(output.exit_code, &output.stdout, &output.stderr)
}

fn installed_detail(spec: &SubscriptionSpec, signed_in: Option<bool>) -> String {
    if spec.status_args.is_empty() {
        return spec.note.to_string();
    }
    let status = match signed_in {
        Some(true) => "signed in",
        Some(false) => "not signed in",
        None => "sign-in status unknown",
    };
    format!("{} is installed and {status}. {}", spec.name, spec.note)
}

fn execute_subscription(
    id: &str,
    path_env: Option<&str>,
    workspace: &Path,
    messages: &[Message],
    timeout: Duration,
) -> Result<String, BeastError> {
    let spec = subscription_spec(id)
        .ok_or_else(|| BeastError::Unavailable(format!("no official subscription CLI for {id}")))?;
    let path_env = match path_env {
        Some(path) => path.to_string(),
        None => std::env::var("PATH").unwrap_or_default(),
    };
    let prompt = last_user_prompt(messages)?;
    let Some(binary) = find_binary(spec.binaries, &path_env) else {
        return Err(BeastError::Unavailable(format!("{} CLI is not on PATH", spec.name)));
    };
    if spec.id == "cursor" {
        let help = help_text(&binary, spec.env_remove).unwrap_or_default();
        if !help_supports_print(&help) {
            return Err(BeastError::Unavailable("BEAST will not guess a private protocol.".into()));
        }
    }
    let args = run_args(spec.id, &prompt);
    let captured = run_command(&binary, &args, timeout, spec.env_remove, Some(workspace)).map_err(
        |error| {
            let message = match error {
                CaptureError::TimedOut => format!("{} CLI timed out", spec.name),
                CaptureError::Io(message) => message,
            };
            BeastError::Provider(redact(&message))
        },
    )?;
    parse_subscription_output(spec.id, &captured.stdout, &captured.stderr, captured.exit_code)
        .map_err(BeastError::Provider)
}

fn last_user_prompt(messages: &[Message]) -> Result<String, BeastError> {
    messages
        .iter()
        .rev()
        .find(|message| message.role == Role::User)
        .map(Message::plain_text)
        .ok_or_else(|| BeastError::Provider("subscription CLI requires a user message".into()))
}

fn run_args(id: &str, prompt: &str) -> Vec<String> {
    match id {
        "claude" => {
            vec!["-p".into(), prompt.into(), "--output-format".into(), "json".into()]
        }
        "codex" => vec![
            "exec".into(),
            "--json".into(),
            "--sandbox".into(),
            "workspace-write".into(),
            prompt.into(),
        ],
        _ => vec!["-p".into(), prompt.into()],
    }
}

fn claude_text(stdout: &str) -> String {
    serde_json::from_str::<Value>(stdout.trim())
        .ok()
        .and_then(|value| value.get("result").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| stdout.to_string())
}

fn codex_text(stdout: &str) -> String {
    let mut selected = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        absorb_output(&value, &mut selected);
    }
    selected.unwrap_or_else(|| stdout.to_string())
}

fn absorb_output(value: &Value, selected: &mut Option<String>) {
    match value {
        Value::Object(object) => {
            if let Some(text) = preferred_string(object) {
                *selected = Some(text);
            } else {
                for child in object.values() {
                    absorb_output(child, selected);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                absorb_output(item, selected);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

fn preferred_string(object: &serde_json::Map<String, Value>) -> Option<String> {
    for key in ["result", "text", "message"] {
        if let Some(text) = object.get(key).and_then(Value::as_str) {
            return Some(text.to_string());
        }
    }
    None
}

fn interpret_sign_in(exit_code: i32, stdout: &str, stderr: &str) -> Option<bool> {
    if exit_code == 0 {
        return Some(true);
    }
    let text = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    if text.contains("not logged") || text.contains("sign in") || text.contains("login required") {
        Some(false)
    } else {
        None
    }
}

/// Print mode is a documented flag, not a substring of another option such as `--prompt`.
fn help_supports_print(help: &str) -> bool {
    help_tokens(help).any(|token| token == "-p" || token == "--print")
}

fn help_supports_login(help: &str) -> bool {
    help_tokens(help).any(|token| token.eq_ignore_ascii_case("login"))
}

fn help_tokens(help: &str) -> impl Iterator<Item = &str> {
    help.split(|ch: char| {
        ch.is_whitespace()
            || matches!(ch, ',' | '=' | '[' | ']' | '|' | ':' | '(' | ')' | '<' | '>' | '{' | '}')
    })
    .map(|token| token.trim_matches(|ch: char| matches!(ch, '"' | '\'' | '`')))
    .filter(|token| !token.is_empty())
}

fn help_text(binary: &Path, env_remove: &[&str]) -> Option<String> {
    let output = run_command(binary, &["--help".into()], HELP_TIMEOUT, env_remove, None).ok()?;
    Some(format!("{}{}", output.stdout, output.stderr))
}

fn find_binary(names: &[&str], path_env: &str) -> Option<PathBuf> {
    names.iter().find_map(|name| find_on_path(name, path_env))
}

fn find_on_path(binary: &str, path_env: &str) -> Option<PathBuf> {
    if binary.is_empty() || binary.contains('/') || binary.contains('\0') {
        return None;
    }
    for directory in std::env::split_paths(path_env) {
        if directory.as_os_str().is_empty() {
            continue;
        }
        let candidate = directory.join(binary);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn command_line(binary: &str, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return Vec::new();
    }
    let mut command = Vec::with_capacity(args.len() + 1);
    command.push(binary.to_string());
    command.extend(args.iter().copied().map(str::to_string));
    command
}

fn owned_args(args: &[&str]) -> Vec<String> {
    args.iter().copied().map(str::to_string).collect()
}

fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

struct Captured {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

enum CaptureError {
    TimedOut,
    Io(String),
}

fn run_command(
    program: &Path,
    args: &[String],
    timeout: Duration,
    env_remove: &[&str],
    directory: Option<&Path>,
) -> Result<Captured, CaptureError> {
    let mut command = Command::new(program);
    if let Some(directory) = directory {
        command.current_dir(directory);
    }
    command.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    for key in env_remove {
        command.env_remove(key);
    }
    let mut child = command.spawn().map_err(|error| CaptureError::Io(error.to_string()))?;
    let mut stdout_handle = child.stdout.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buffer = Vec::new();
            let _ = pipe.read_to_end(&mut buffer);
            buffer
        })
    });
    let mut stderr_handle = child.stderr.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buffer = Vec::new();
            let _ = pipe.read_to_end(&mut buffer);
            buffer
        })
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = join_output(stdout_handle.take());
                let _ = join_output(stderr_handle.take());
                return Err(CaptureError::TimedOut);
            }
            Ok(None) => thread::sleep(Duration::from_millis(15)),
            Err(error) => {
                let _ = child.kill();
                let _ = join_output(stdout_handle.take());
                let _ = join_output(stderr_handle.take());
                return Err(CaptureError::Io(error.to_string()));
            }
        }
    };
    let stdout = decode(join_output(stdout_handle.take()));
    let stderr = decode(join_output(stderr_handle.take()));
    Ok(Captured { exit_code: status.code().unwrap_or(1), stdout, stderr })
}

fn join_output(handle: Option<thread::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    handle.and_then(|handle| handle.join().ok()).unwrap_or_default()
}

fn decode(bytes: Vec<u8>) -> String {
    String::from_utf8_lossy(&bytes).into_owned()
}

fn bounded(text: &str) -> String {
    const MAX: usize = 4_000;
    let redacted = redact(text);
    if redacted.len() <= MAX {
        return redacted;
    }
    let mut end = MAX;
    while !redacted.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &redacted[..end])
}

#[cfg(test)]
mod tests {
    use super::{
        help_supports_login, help_supports_print, parse_subscription_output, probe_subscriptions,
        subscription_spec, SubscriptionProvider,
    };
    use crate::{GenerateRequest, ModelProvider};
    use beast_kernel::{BeastError, Message, Role};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    fn temp_dir() -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("beast-sub-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_exe(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = fs::metadata(path).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(path, permissions).unwrap();
        }
    }

    fn provider(id: &str, path_env: &str) -> SubscriptionProvider {
        provider_in(id, path_env, std::env::temp_dir())
    }

    fn provider_in(id: &str, path_env: &str, workspace: PathBuf) -> SubscriptionProvider {
        let mut provider = SubscriptionProvider::new(id, workspace);
        provider.path_env = Some(path_env.to_string());
        provider
    }

    #[tokio::test]
    async fn the_cli_is_started_in_the_workspace_and_not_where_beast_was_called() {
        let bin = temp_dir();
        let workspace = temp_dir();
        // The fake CLI answers with its own working directory.
        write_exe(&bin.join("gemini"), "#!/bin/sh\npwd\n");
        let path_env = format!("{}:/usr/bin:/bin", bin.display());
        let response = provider_in("gemini", &path_env, workspace.clone())
            .generate(request(""))
            .await
            .unwrap();
        let started_in = PathBuf::from(response.message.plain_text().trim());
        assert_eq!(started_in.canonicalize().unwrap(), workspace.canonicalize().unwrap());
        assert_ne!(started_in.canonicalize().unwrap(), std::env::current_dir().unwrap());
        let _ = fs::remove_dir_all(&bin);
        let _ = fs::remove_dir_all(&workspace);
    }

    fn request(api_key: &str) -> GenerateRequest {
        GenerateRequest {
            model: "subscription".into(),
            messages: vec![
                Message::text(Role::System, "system"),
                Message::text(Role::User, "say hello"),
            ],
            tools: Vec::new(),
            api_key: api_key.into(),
            timeout: Duration::from_secs(2),
            on_delta: None,
            max_output_tokens: 4096,
        }
    }

    #[test]
    fn specs_cover_the_four_official_clis_and_nothing_else() {
        assert!(subscription_spec("openai").is_none());
        assert!(subscription_spec("mock").is_none());
        let claude = subscription_spec("claude").unwrap();
        assert_eq!(claude.binaries, ["claude"]);
        assert_eq!(claude.login_args, ["auth", "login"]);
        assert_eq!(claude.status_args, ["auth", "status"]);
        assert_eq!(claude.env_remove, ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"]);
        assert_eq!(claude.docs_url, "https://code.claude.com/docs/en/headless");
        let codex = subscription_spec("codex").unwrap();
        assert_eq!(codex.env_remove, ["OPENAI_API_KEY", "CODEX_API_KEY"]);
        assert_eq!(codex.docs_url, "https://developers.openai.com/codex/non-interactive-mode");
        let gemini = subscription_spec("gemini").unwrap();
        assert!(gemini.login_args.is_empty());
        assert!(gemini.status_args.is_empty());
        assert_eq!(gemini.env_remove, ["GEMINI_API_KEY", "GOOGLE_API_KEY"]);
        let cursor = subscription_spec("cursor").unwrap();
        assert_eq!(cursor.binaries, ["agent", "cursor-agent"]);
        assert_eq!(cursor.docs_url, "https://cursor.com/docs/cli/headless");
        let ids: Vec<_> = probe_subscriptions("").into_iter().map(|report| report.id).collect();
        assert_eq!(ids, ["claude", "codex", "gemini", "cursor"]);
        assert!(probe_subscriptions("").iter().all(|report| {
            !report.installed
                && report.binary.is_none()
                && report.signed_in.is_none()
                && report.login_command.is_empty()
                && !report.reads_token_files
                && !report.can_run
        }));
    }

    #[test]
    fn help_parser_accepts_print_and_login_only_as_flags() {
        assert!(help_supports_print("Usage:\n  -p, --print   print the reply\n"));
        assert!(help_supports_print("Options:\n  --print\n"));
        assert!(!help_supports_print("Options:\n  --profile\n  --prompt <text>\n"));
        assert!(!help_supports_print("Usage: agent chat\n"));
        assert!(help_supports_login("Commands:\n  login   Sign in\n"));
        assert!(!help_supports_login("Commands:\n  logout\n  status\n"));
        assert!(!help_supports_login("see the catalog\n"));
    }

    #[test]
    fn parse_subscription_output_rejects_nonzero_exit_and_reads_vendor_shapes() {
        let rejected = parse_subscription_output(
            "claude",
            r#"{"result":"should not succeed"}"#,
            "login required",
            1,
        )
        .unwrap_err();
        assert!(rejected.contains("exited 1"));
        assert!(parse_subscription_output("codex", "{\"result\":\"x\"}\n", "nope", 1).is_err());
        assert!(parse_subscription_output("gemini", "ok", "nope", 1).is_err());
        assert!(parse_subscription_output("cursor", "ok", "", 2).is_err());
        let secret =
            parse_subscription_output("gemini", "token: abc.def\n", "failed", 1).unwrap_err();
        assert!(!secret.contains("abc.def"));
        assert!(secret.contains("[REDACTED]"));

        assert_eq!(
            parse_subscription_output("claude", " {\"result\":\"hello\"}\n", "", 0).unwrap(),
            "hello"
        );
        assert_eq!(parse_subscription_output("claude", "not-json", "", 0).unwrap(), "not-json");
        assert_eq!(
            parse_subscription_output(
                "codex",
                "{\"text\":\"working\"}\n{\"result\":\"final answer\"}\n{\"type\":\"turn.completed\"}\n",
                "",
                0
            )
            .unwrap(),
            "final answer"
        );
        assert_eq!(
            parse_subscription_output(
                "codex",
                "{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"nested hi\"}}\n",
                "",
                0
            )
            .unwrap(),
            "nested hi"
        );
        assert_eq!(
            parse_subscription_output("codex", "{\"text\":\"nope\",\"result\":\"yes\"}\n", "", 0)
                .unwrap(),
            "yes"
        );
        assert_eq!(
            parse_subscription_output(
                "codex",
                "{\"result\":\"first\"}\n{\"message\":\"second\"}\n",
                "",
                0
            )
            .unwrap(),
            "second"
        );
        let redacted = parse_subscription_output("cursor", "token: abc.def\n", "", 0).unwrap();
        assert!(!redacted.contains("abc.def"));
        assert!(redacted.contains("[REDACTED]"));
        assert_eq!(
            parse_subscription_output("gemini", "plain output\n", "noise", 0).unwrap(),
            "plain output\n"
        );
    }

    #[test]
    fn status_text_decides_signed_in_without_treating_unknown_errors_as_logged_out() {
        let cases = [
            ("echo 'Not logged in' >&2\nexit 1", Some(false)),
            ("echo 'login required' >&2\nexit 1", Some(false)),
            ("echo 'Please sign in' >&2\nexit 1", Some(false)),
            ("echo 'usage error' >&2\nexit 2", None),
            ("echo ok\nexit 0", Some(true)),
        ];
        for (body, expected) in cases {
            let dir = temp_dir();
            let script = format!(
                "#!/bin/sh\nif [ \"$1\" = \"auth\" ] && [ \"$2\" = \"status\" ]; then\n{body}\nfi\nexit 0\n"
            );
            write_exe(&dir.join("claude"), &script);
            let report = probe_subscriptions(&dir.display().to_string())
                .into_iter()
                .find(|item| item.id == "claude")
                .unwrap();
            assert_eq!(report.signed_in, expected, "{body}");
            assert!(report.installed);
            assert!(report.can_run);
            assert!(!report.reads_token_files);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn fake_clis_probe_and_run_without_token_files_or_bypass_flags() {
        let dir = temp_dir();
        write_exe(
            &dir.join("claude"),
            r#"#!/bin/sh
if [ "$1" = "auth" ] && [ "$2" = "login" ]; then
  touch "$(dirname "$0")/claude-login-was-called"
  exit 0
fi
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  echo "logged in"
  exit 0
fi
if [ "$1" = "-p" ] && [ "$2" = "say hello" ] && [ "$3" = "--output-format" ] && [ "$4" = "json" ] && [ "$#" -eq 4 ]; then
  if [ -z "$PATH" ]; then
    echo "PATH cleared" >&2
    exit 8
  fi
  if [ "$ANTHROPIC_API_KEY" = "sk-should-not-leak" ] || [ "$ANTHROPIC_AUTH_TOKEN" = "sk-should-not-leak" ]; then
    echo "api key leaked" >&2
    exit 3
  fi
  for arg in "$@"; do
    case "$arg" in
      --dangerously-skip-permissions|--always-approve|bypassPermissions|danger-full-access|--force)
        echo "forbidden $arg" >&2
        exit 9
        ;;
    esac
  done
  printf '%s\n' '{"result":"claude says hi"}'
  exit 0
fi
echo "unexpected claude $*" >&2
exit 1
"#,
        );
        write_exe(
            &dir.join("codex"),
            r#"#!/bin/sh
if [ "$1" = "login" ] && [ "$2" = "status" ]; then
  echo "logged in"
  exit 0
fi
if [ "$1" = "login" ]; then
  touch "$(dirname "$0")/codex-login-was-called"
  exit 0
fi
if [ "$1" = "exec" ] && [ "$2" = "--json" ] && [ "$3" = "--sandbox" ] && [ "$4" = "workspace-write" ] && [ "$5" = "say hello" ] && [ "$#" -eq 5 ]; then
  if [ "$OPENAI_API_KEY" = "sk-should-not-leak" ] || [ "$CODEX_API_KEY" = "sk-should-not-leak" ]; then
    echo "api key leaked" >&2
    exit 3
  fi
  printf '%s\n' '{"text":"working"}'
  printf '%s\n' '{"type":"item.completed","item":{"text":"codex says hi"}}'
  exit 0
fi
echo "unexpected codex $*" >&2
exit 1
"#,
        );
        write_exe(
            &dir.join("gemini"),
            r#"#!/bin/sh
touch "$(dirname "$0")/gemini-was-called"
if [ "$1" = "-p" ] && [ "$2" = "say hello" ] && [ "$#" -eq 2 ]; then
  if [ "$GEMINI_API_KEY" = "sk-should-not-leak" ] || [ "$GOOGLE_API_KEY" = "sk-should-not-leak" ]; then
    echo "api key leaked" >&2
    exit 3
  fi
  printf '%s\n' 'gemini says hi'
  exit 0
fi
echo "unexpected gemini $*" >&2
exit 1
"#,
        );
        write_exe(
            &dir.join("agent"),
            r#"#!/bin/sh
if [ "$1" = "--help" ]; then
  echo "Usage: agent chat"
  exit 0
fi
if [ "$1" = "-p" ]; then
  touch "$(dirname "$0")/cursor-ran"
  exit 0
fi
echo "unexpected agent $*" >&2
exit 1
"#,
        );
        write_exe(
            &dir.join("cursor-agent"),
            r#"#!/bin/sh
if [ "$1" = "--help" ]; then
  echo "Usage: cursor-agent -p PROMPT"
  echo "login"
  exit 0
fi
echo "cursor-agent should not be selected while agent exists" >&2
exit 1
"#,
        );

        let path_env = dir.display().to_string();
        let reports = probe_subscriptions(&path_env);
        assert!(reports.iter().all(|report| !report.reads_token_files));
        assert!(!dir.join("claude-login-was-called").exists());
        assert!(!dir.join("codex-login-was-called").exists());
        assert!(!dir.join("gemini-was-called").exists());
        assert!(!dir.join("cursor-ran").exists());

        let claude = reports.iter().find(|report| report.id == "claude").unwrap();
        assert!(claude.installed);
        assert_eq!(claude.signed_in, Some(true));
        assert!(claude.can_run);
        assert_eq!(
            claude.login_command,
            vec![claude.binary.clone().unwrap(), "auth".into(), "login".into()]
        );
        let codex = reports.iter().find(|report| report.id == "codex").unwrap();
        assert_eq!(codex.signed_in, Some(true));
        assert!(codex.can_run);
        assert_eq!(codex.login_command.last().map(String::as_str), Some("login"));
        let gemini = reports.iter().find(|report| report.id == "gemini").unwrap();
        assert!(gemini.installed);
        assert_eq!(gemini.signed_in, None);
        assert!(gemini.login_command.is_empty());
        assert!(gemini.can_run);
        assert!(gemini.detail.contains("Sign in with Google"));
        let cursor = reports.iter().find(|report| report.id == "cursor").unwrap();
        assert!(cursor.installed);
        assert!(cursor.binary.as_deref().unwrap().ends_with("/agent"));
        assert!(!cursor.can_run);
        assert!(cursor.login_command.is_empty());
        assert_eq!(cursor.signed_in, None);
        assert_eq!(cursor.detail, "BEAST will not guess a private protocol.");

        let claude_response =
            provider("claude", &path_env).generate(request("sk-should-not-leak")).await.unwrap();
        assert_eq!(claude_response.message.plain_text(), "claude says hi");
        assert!(claude_response.message.tool_calls().is_empty());
        assert_eq!(provider("claude", &path_env).name(), "claude");
        let codex_response =
            provider("codex", &path_env).generate(request("sk-should-not-leak")).await.unwrap();
        assert_eq!(codex_response.message.plain_text(), "codex says hi");
        let gemini_response =
            provider("gemini", &path_env).generate(request("sk-should-not-leak")).await.unwrap();
        assert_eq!(gemini_response.message.plain_text(), "gemini says hi\n");
        assert!(dir.join("gemini-was-called").exists());
        let cursor_error = provider("cursor", &path_env)
            .generate(request("sk-should-not-leak"))
            .await
            .unwrap_err();
        assert!(matches!(cursor_error, BeastError::Unavailable(_)));
        assert_eq!(cursor_error.exit_code(), 7);
        assert!(cursor_error.to_string().contains("will not guess a private protocol"));
        assert!(!dir.join("cursor-ran").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cursor_agent_with_documented_print_and_login_can_run() {
        let dir = temp_dir();
        write_exe(
            &dir.join("cursor-agent"),
            r#"#!/bin/sh
if [ "$1" = "--help" ]; then
  echo "Usage: cursor-agent -p PROMPT"
  echo "  --print"
  echo "  login"
  exit 0
fi
if [ "$1" = "-p" ] && [ "$2" = "say hello" ] && [ "$#" -eq 2 ]; then
  for arg in "$@"; do
    case "$arg" in
      --always-approve|--force|--dangerously-skip-permissions|bypassPermissions|danger-full-access)
        echo "forbidden $arg" >&2
        exit 9
        ;;
    esac
  done
  printf '%s\n' 'cursor says hi'
  exit 0
fi
echo "unexpected cursor-agent $*" >&2
exit 1
"#,
        );
        let path_env = dir.display().to_string();
        let cursor = probe_subscriptions(&path_env)
            .into_iter()
            .find(|report| report.id == "cursor")
            .unwrap();
        assert!(cursor.installed);
        assert!(cursor.can_run);
        assert!(!cursor.reads_token_files);
        assert_eq!(cursor.signed_in, None);
        assert!(cursor.binary.as_deref().unwrap().ends_with("/cursor-agent"));
        assert_eq!(cursor.login_command, vec![cursor.binary.clone().unwrap(), "login".into()]);
        let response =
            provider("cursor", &path_env).generate(request("sk-should-not-leak")).await.unwrap();
        assert_eq!(response.message.plain_text(), "cursor says hi\n");
        assert!(response.message.tool_calls().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn missing_binary_is_unavailable_and_timeout_is_a_provider_error() {
        let missing = provider("claude", "/nonexistent-beast-subscription-path")
            .generate(request(""))
            .await
            .unwrap_err();
        assert!(matches!(missing, BeastError::Unavailable(_)));
        assert_eq!(missing.exit_code(), 7);

        let dir = temp_dir();
        write_exe(&dir.join("gemini"), "#!/bin/sh\nexec sleep 5\n");
        let mut request = request("");
        request.timeout = Duration::from_millis(200);
        let started = std::time::Instant::now();
        let error =
            provider("gemini", &dir.display().to_string()).generate(request).await.unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(3), "timeout was not honored");
        assert!(matches!(error, BeastError::Provider(_)));
        assert!(error.to_string().to_ascii_lowercase().contains("timed out"));
        let _ = fs::remove_dir_all(&dir);
    }
}
