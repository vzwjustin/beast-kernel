//! Official subscription CLIs.
//!
//! BEAST invokes the vendor command installed on PATH. It does not read
//! credential caches, replay OAuth tokens, or pass permission-bypass flags.

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use beast_kernel::{redact, BeastError, ContentBlock, Message, Role};
use serde::Serialize;
use serde_json::Value;

use crate::{
    Activity, ActivityHandler, DeltaHandler, GenerateRequest, GenerateResponse, ModelProvider,
    TokenUsage, ToolSpec,
};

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
    subscription_reply(id, stdout, stderr, exit_code).map(|text| redact(&text))
}

/// The reply as the CLI wrote it, not redacted: a tool call's arguments must
/// reach the tool as the model wrote them, so `token: String` in code being
/// written is not rewritten. Whoever shows or stores the text redacts it.
fn subscription_reply(
    id: &str,
    stdout: &str,
    stderr: &str,
    exit_code: i32,
) -> Result<String, String> {
    if exit_code != 0 {
        // Claude's stdout is a stream of events; the reason is in the last result.
        let detail = if id == "claude" { claude_failure(stdout) } else { stdout.to_string() };
        return Err(bounded(&format!("{id} exited {exit_code}: {stderr} {detail}")));
    }
    let text = match id {
        "claude" => claude_text(stdout),
        "codex" => codex_text(stdout),
        _ => stdout.to_string(),
    };
    Ok(text)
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
        // A CLI is driven through a text prompt. What it cannot carry is refused,
        // not dropped.
        if !request.images.is_empty() {
            return Err(BeastError::Provider(format!(
                "the {id} subscription CLI is driven through text only and cannot take the request's {} image(s)",
                request.images.len()
            )));
        }
        let request = if request.response_schema.is_none() {
            request
        } else if id == "claude" {
            // Claude's call protocol carries the system text, so the schema is asked for there.
            let plan = crate::Negotiated {
                structured: Some(crate::StructuredMode::TextInstruction),
                ..crate::Negotiated::default()
            };
            crate::with_plan(request, &plan)
        } else {
            return Err(BeastError::Provider(format!(
                "the {id} subscription CLI is given the last user prompt only, so it cannot carry a response schema"
            )));
        };
        // The API key is not moved into the child. Subscription CLIs use their own login.
        let GenerateRequest {
            messages,
            tools,
            timeout,
            on_delta,
            on_activity,
            cancel,
            session_id,
            continues,
            permission_mode,
            ..
        } = request;
        // Claude is driven by BEAST's loop: it gets BEAST's tools as a call
        // protocol, no tools of its own, and only what it has not seen yet.
        let controlled = id == "claude";
        let (prompt, system_prompt, history) = if controlled {
            (
                controlled_prompt(&messages)?,
                Some(controlled_system_prompt(&messages, &tools)),
                Some(controlled_history(&messages)),
            )
        } else {
            (last_user_prompt(&messages)?, None, None)
        };
        let turn = Turn { session_id, continues, permission_mode, cancel, system_prompt, history };
        let live = if controlled { claude_watcher(on_delta.clone(), on_activity) } else { None };
        let text = tokio::task::spawn_blocking(move || {
            execute_subscription(
                &id,
                path_env.as_deref(),
                &workspace,
                &prompt,
                timeout,
                live,
                &turn,
            )
        })
        .await
        .map_err(|error| BeastError::Provider(redact(&error.to_string())))??;
        if let Some(callback) = on_delta.as_ref().filter(|_| !controlled) {
            callback(&redact(&text));
        }
        // Calls are parsed from the raw reply; only the prose is redacted.
        let message = if controlled {
            let mut message = parse_controlled_reply(&text, &tools);
            for block in &mut message.blocks {
                if let ContentBlock::Text { text } = block {
                    *text = redact(text);
                }
            }
            message
        } else {
            Message::text(Role::Assistant, redact(&text))
        };
        Ok(GenerateResponse {
            message,
            usage: TokenUsage::default(),
            events: vec!["message_stop".into()],
        })
    }
}

/// What BEAST tells Claude before its own context: Claude has no hands, and
/// this is how it asks BEAST to act.
const CONTROL_PROTOCOL: &str = "\
You are the model inside BEAST, a local engineering runtime. You have no tools of your own. \
BEAST runs tools for you: it checks every call against its policy, runs the ones it allows, \
and records what happened.

To use a tool, write a call block with the tool's name and its arguments as one JSON object. \
The body is JSON only: no <parameter> tags, no comments.

<tool_call name=\"read_file\">
{\"path\": \"src/lib.rs\"}
</tool_call>

You may write several call blocks in one reply; BEAST runs them in order and answers with \
<tool_result> blocks. Never write a <tool_result> block yourself and never guess what a tool \
returned: wait for the result. A call can be refused by policy; the result says why.

When the task is done, or you need the user, reply without any call block. That reply ends \
the run, so say what you did and what is left.

The tools BEAST offers:";

fn controlled_system_prompt(messages: &[Message], tools: &[ToolSpec]) -> String {
    let mut text = CONTROL_PROTOCOL.to_string();
    for tool in tools {
        text.push_str(&format!(
            "\n\n{}: {}\nArguments (JSON schema): {}",
            tool.name, tool.description, tool.parameters
        ));
    }
    let context: Vec<String> = messages
        .iter()
        .filter(|message| message.role == Role::System)
        .map(Message::plain_text)
        .collect();
    if !context.is_empty() {
        text.push_str("\n\nBEAST's context for this task:\n\n");
        text.push_str(&context.join("\n\n"));
    }
    text
}

/// What Claude has not seen: every message after its last reply, which on
/// a first turn is the user's request. Tool results go back as
/// `<tool_result>` blocks.
fn controlled_prompt(messages: &[Message]) -> Result<String, BeastError> {
    let start =
        messages.iter().rposition(|message| message.role == Role::Assistant).map_or(0, |at| at + 1);
    let parts: Vec<String> = messages[start..]
        .iter()
        .filter(|message| message.role != Role::System)
        .map(render_message)
        .filter(|part| !part.trim().is_empty())
        .collect();
    if parts.is_empty() {
        return Err(BeastError::Provider(
            "there is nothing new to send to the subscription CLI".into(),
        ));
    }
    Ok(parts.join("\n\n"))
}

/// The whole conversation as one message, for a fresh Claude conversation
/// that must carry on a session whose own conversation is gone.
fn controlled_history(messages: &[Message]) -> String {
    let mut parts = vec![
        "This session's conversation so far. It could not be resumed, so it is repeated here:"
            .to_string(),
    ];
    for message in messages {
        let label = match message.role {
            Role::System => continue,
            Role::User => "[user]",
            Role::Assistant => "[you]",
            Role::Tool => "[beast]",
        };
        parts.push(format!("{label}\n{}", render_message(message)));
    }
    parts.join("\n\n")
}

/// A message in the call protocol's own words.
fn render_message(message: &Message) -> String {
    message
        .blocks
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.clone()),
            ContentBlock::ToolCall { name, arguments, .. } => {
                Some(format!("<tool_call name=\"{name}\">\n{arguments}\n</tool_call>"))
            }
            ContentBlock::ToolResult { id, name, output, is_error } => Some(format!(
                "<tool_result id=\"{id}\" name=\"{name}\" error=\"{is_error}\">\n{output}\n</tool_result>"
            )),
            // A CLI has its own reasoning; another model's is not replayed to it.
            ContentBlock::Thinking { .. } | ContentBlock::RedactedThinking { .. } => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The tags a call can come in. `<tool_call>` is the protocol; the others
/// are shapes Claude drifts into from its own tool format, so they run too.
const CALL_TAGS: [&str; 4] = ["tool_call", "invoke_tool", "function_call", "invoke"];

/// Where the next call block in `text` starts, and its tag. A tag must end at
/// whitespace or `>`, so `<invoke` does not match `<invoke_tool`.
fn next_call(text: &str) -> Option<(usize, &'static str)> {
    CALL_TAGS
        .iter()
        .filter_map(|tag| {
            let open = format!("<{tag}");
            let mut from = 0;
            while let Some(found) = text[from..].find(&open) {
                let at = from + found;
                let after = &text[at + open.len()..];
                if after.starts_with(|ch: char| ch.is_whitespace() || ch == '>') {
                    return Some((at, *tag));
                }
                from = at + open.len();
            }
            None
        })
        .min_by_key(|(at, _)| *at)
}

/// Split a controlled reply into its prose and the call blocks in it.
/// Arguments that are neither JSON nor `<parameter>` tags are passed as a
/// string, so the tool's own error tells the model what was wrong. `tools`
/// gives each parameter's type, so a string stays a string.
fn parse_controlled_reply(text: &str, tools: &[ToolSpec]) -> Message {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    // A `<function_calls>` wrapper around calls carries nothing.
    let unwrap = |part: &str| part.replace("<function_calls>", "").replace("</function_calls>", "");
    let mut prose = Vec::new();
    let mut calls = Vec::new();
    let mut rest = text;
    while let Some((start, tag)) = next_call(rest) {
        let block = &rest[start..];
        let close = format!("</{tag}>");
        // A JSON body can hold the closing tag as text, so the tag is looked
        // for after the JSON value ends.
        let parsed = block.find('>').and_then(|head_end| {
            let after = &block[head_end + 1..];
            let from = json_end(after).unwrap_or(0);
            let body = after[from..].find(&close)? + from;
            Some((head_end, head_end + 1 + body))
        });
        let Some((head_end, body_end)) = parsed else { break };
        prose.push(unwrap(&rest[..start]));
        let name = attribute(&block[..head_end], "name");
        let body = block[head_end + 1..body_end].trim();
        let body = body
            .trim_start_matches("```json")
            .trim_start_matches("```")
            .trim_end_matches("```")
            .trim();
        let schema = tools.iter().find(|tool| tool.name == name).map(|tool| &tool.parameters);
        let arguments = if body.is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(body)
                .ok()
                .or_else(|| parameter_tags(body, schema))
                .unwrap_or_else(|| Value::String(body.to_string()))
        };
        calls.push(ContentBlock::ToolCall {
            id: format!("call_{stamp}_{}", calls.len() + 1),
            name,
            arguments,
        });
        rest = &block[body_end + close.len()..];
    }
    prose.push(unwrap(rest));
    let prose: Vec<&str> =
        prose.iter().map(|part| part.trim()).filter(|part| !part.is_empty()).collect();
    let mut blocks = Vec::new();
    if !prose.is_empty() {
        blocks.push(ContentBlock::Text { text: prose.join("\n") });
    }
    blocks.extend(calls);
    Message { role: Role::Assistant, blocks }
}

/// Where the JSON object at the start of `text` ends, after any whitespace and
/// an opening code fence. `None` when it does not start with one.
fn json_end(text: &str) -> Option<usize> {
    let start = text.len() - text.trim_start().len();
    let mut rest = &text[start..];
    let mut offset = start;
    for fence in ["```json", "```"] {
        if let Some(after) = rest.strip_prefix(fence) {
            offset += fence.len();
            rest = after;
            break;
        }
    }
    let skipped = rest.len() - rest.trim_start().len();
    let rest = &rest[skipped..];
    if !rest.starts_with('{') {
        return None;
    }
    let mut values = serde_json::Deserializer::from_str(rest).into_iter::<Value>();
    values.next()?.ok()?;
    Some(offset + skipped + values.byte_offset())
}

/// Arguments written as `<parameter name="key">value</parameter>` tags, the
/// shape Claude uses for its own tools. A parameter the schema declares a
/// string stays the text as written; another value that parses as JSON keeps
/// its type. `None` when there is no such tag.
fn parameter_tags(body: &str, schema: Option<&Value>) -> Option<Value> {
    const CLOSE: &str = "</parameter>";
    let mut arguments = serde_json::Map::new();
    let mut rest = body;
    while let Some(start) = rest.find("<parameter") {
        let tag = &rest[start..];
        let head_end = tag.find('>')?;
        let value_end = tag[head_end + 1..].find(CLOSE)? + head_end + 1;
        let raw = &tag[head_end + 1..value_end];
        let key = attribute(&tag[..head_end], "name");
        let declared = schema.and_then(|schema| schema.pointer(&format!("/properties/{key}/type")));
        let value = serde_json::from_str(raw.trim())
            .ok()
            .filter(|value: &Value| !value.is_string() && declared != Some(&Value::from("string")))
            .unwrap_or_else(|| Value::String(raw.to_string()));
        arguments.insert(key, value);
        rest = &tag[value_end + CLOSE.len()..];
    }
    (!arguments.is_empty()).then_some(Value::Object(arguments))
}

fn attribute(head: &str, key: &str) -> String {
    let marker = format!("{key}=\"");
    head.find(&marker)
        .and_then(|at| {
            let value = &head[at + marker.len()..];
            value.find('"').map(|end| value[..end].to_string())
        })
        .unwrap_or_default()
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
    let missing = if spec.id == "claude" {
        missing_control_flags(&help_text(&binary, spec.env_remove).unwrap_or_default())
    } else {
        Vec::new()
    };
    let mut detail = installed_detail(spec, signed_in);
    if !missing.is_empty() {
        detail.push_str(&format!(
            " This Claude Code CLI lacks {}, which BEAST needs to drive it; update Claude Code.",
            missing.join(", ")
        ));
    }
    SubscriptionReport {
        id: spec.id.into(),
        name: spec.name.into(),
        installed: true,
        binary: Some(binary_text.clone()),
        signed_in,
        detail: redact(&detail),
        docs_url: spec.docs_url.into(),
        login_command: command_line(&binary_text, spec.login_args),
        reads_token_files: false,
        can_run: missing.is_empty(),
    }
}

/// The flags BEAST drives Claude with that this CLI's `--help` does not list.
/// `--system-prompt-file` is left out: the CLI accepts it without listing it.
fn missing_control_flags(help: &str) -> Vec<&'static str> {
    const NEEDED: [&str; 5] = [
        "--tools",
        "--strict-mcp-config",
        "--disable-slash-commands",
        "--safe-mode",
        "--include-partial-messages",
    ];
    NEEDED.into_iter().filter(|flag| !help_tokens(help).any(|token| token == *flag)).collect()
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
    let output =
        run_command(binary, &args, STATUS_TIMEOUT, spec.env_remove, Extras::default()).ok()?;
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
    prompt: &str,
    timeout: Duration,
    on_line: Option<DeltaHandler>,
    turn: &Turn,
) -> Result<String, BeastError> {
    let spec = subscription_spec(id)
        .ok_or_else(|| BeastError::Unavailable(format!("no official subscription CLI for {id}")))?;
    let path_env = match path_env {
        Some(path) => path.to_string(),
        None => std::env::var("PATH").unwrap_or_default(),
    };
    let Some(binary) = find_binary(spec.binaries, &path_env) else {
        return Err(BeastError::Unavailable(format!("{} CLI is not on PATH", spec.name)));
    };
    if spec.id == "cursor" {
        let help = help_text(&binary, spec.env_remove).unwrap_or_default();
        if !help_supports_print(&help) {
            return Err(BeastError::Unavailable("BEAST will not guess a private protocol.".into()));
        }
    }
    // Claude reads the prompt on stdin and the system prompt from a private
    // file, so neither is limited by argv nor visible in `ps`.
    let system_file = turn.system_prompt.as_deref().map(SystemPromptFile::write).transpose()?;
    let run = |turn: &Turn, input: &str| -> Result<Captured, BeastError> {
        let claude = spec.id == "claude";
        let stdin = claude.then_some(input);
        let args =
            run_args(spec.id, input, turn, system_file.as_ref().map(|file| file.path.as_path()));
        // Claude says at start which tools and MCP servers it loaded. BEAST
        // does not take that on trust: any at all stops the turn before the
        // model can use them, and no report means the reply is not used.
        let guard = claude.then(|| Arc::new(ToolGuard::default()));
        let lines = match &guard {
            Some(guard) => Some(guard_lines(Arc::clone(guard), on_line.clone())),
            None => on_line.clone(),
        };
        let extras = Extras {
            directory: Some(workspace),
            on_line: lines,
            cancel: turn.cancel.clone(),
            abort: guard.as_ref().map(|guard| Arc::clone(&guard.refused)),
            input: stdin,
        };
        let refused =
            |guard: &Option<Arc<ToolGuard>>| guard.as_ref().and_then(|guard| guard.refusal());
        let captured =
            run_command(&binary, &args, timeout, spec.env_remove, extras).map_err(|error| {
                match error {
                    CaptureError::Cancelled => {
                        refused(&guard).map_or(BeastError::Interrupted, BeastError::Provider)
                    }
                    CaptureError::TimedOut => {
                        BeastError::Provider(format!("{} CLI timed out", spec.name))
                    }
                    CaptureError::Io(message) => BeastError::Provider(redact(&message)),
                }
            })?;
        if let Some(reason) = refused(&guard) {
            return Err(BeastError::Provider(reason));
        }
        if guard.as_ref().is_some_and(|guard| !guard.clean.load(Ordering::Relaxed))
            && captured.exit_code == 0
        {
            return Err(BeastError::Provider(
                "Claude Code did not report which tools it started with, so BEAST does not use its reply".into(),
            ));
        }
        Ok(captured)
    };
    // Without a usable id there is no conversation to resume, so a turn that
    // continues the session carries the whole session instead.
    let keeps_conversation = turn.session_id.as_deref().is_some_and(is_uuid);
    let first = if spec.id == "claude" && turn.continues && !keeps_conversation {
        turn.history.as_deref().unwrap_or(prompt)
    } else {
        prompt
    };
    let mut captured = run(turn, first)?;
    // The conversation can already exist (an earlier turn was cut off after
    // Claude saved it) or be missing (a session older than this id scheme, or
    // one whose conversation was deleted). Either way the other flag is the
    // right one, so the turn is tried once more. A fresh conversation gets the
    // whole session, since it has seen none of it.
    // The CLI's wording can change, so a failure before any result counts too.
    if spec.id == "claude" && captured.exit_code != 0 && turn.session_id.is_some() {
        let said = format!("{} {}", captured.stdout, captured.stderr).to_ascii_lowercase();
        let no_result = !captured.stdout.lines().any(|line| {
            serde_json::from_str::<Value>(line.trim())
                .is_ok_and(|value| value.get("type").and_then(Value::as_str) == Some("result"))
        });
        if no_result || said.contains("already in use") || said.contains("no conversation found") {
            let flipped = Turn { continues: !turn.continues, ..turn.clone() };
            let input =
                if turn.continues { turn.history.as_deref().unwrap_or(prompt) } else { prompt };
            captured = run(&flipped, input)?;
        }
    }
    subscription_reply(spec.id, &captured.stdout, &captured.stderr, captured.exit_code)
        .map_err(BeastError::Provider)
}

/// A system prompt written to a file only this user can read. The file is
/// removed when this value is dropped.
struct SystemPromptFile {
    path: PathBuf,
}

impl SystemPromptFile {
    fn write(text: &str) -> Result<Self, BeastError> {
        // The clock alone can repeat across concurrent turns, so a counter makes the name unique.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let count = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let name = format!("beast-system-{}-{stamp}-{count}.txt", std::process::id());
        let path = std::env::temp_dir().join(name);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&path)
            .map_err(|error| BeastError::Provider(format!("system prompt file: {error}")))?;
        std::io::Write::write_all(&mut file, text.as_bytes())
            .map_err(|error| BeastError::Provider(format!("system prompt file: {error}")))?;
        Ok(Self { path })
    }
}

impl Drop for SystemPromptFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// What Claude's start-up report said about what it loaded.
#[derive(Default)]
struct ToolGuard {
    /// The report came and listed no tools and no MCP servers.
    clean: AtomicBool,
    /// The report listed some, or listed none of the two: the run is stopped.
    refused: Arc<AtomicBool>,
    loaded: std::sync::Mutex<Vec<String>>,
}

impl ToolGuard {
    fn refusal(&self) -> Option<String> {
        if !self.refused.load(Ordering::Relaxed) {
            return None;
        }
        let loaded = self.loaded.lock().map(|names| names.join(", ")).unwrap_or_default();
        Some(if loaded.is_empty() {
            "Claude Code did not list the tools it started with, so BEAST stopped it".into()
        } else {
            format!("Claude Code started with its own tools or MCP servers ({loaded}), so BEAST stopped it before the model could use them")
        })
    }
}

/// A line handler that checks the start-up report, then passes the line on.
fn guard_lines(guard: Arc<ToolGuard>, next: Option<DeltaHandler>) -> DeltaHandler {
    Arc::new(move |line: &str| {
        if let Ok(value) = serde_json::from_str::<Value>(line.trim()) {
            let kind = |key: &str| value.get(key).and_then(Value::as_str);
            if kind("type") == Some("system") && kind("subtype") == Some("init") {
                let names = |key: &str| {
                    value.get(key).and_then(Value::as_array).map(|items| {
                        items
                            .iter()
                            .map(|item| {
                                item.as_str()
                                    .or_else(|| item.get("name")?.as_str())
                                    .unwrap_or("?")
                                    .to_string()
                            })
                            .collect::<Vec<_>>()
                    })
                };
                match (names("tools"), names("mcp_servers")) {
                    (Some(tools), Some(servers)) if tools.is_empty() && servers.is_empty() => {
                        guard.clean.store(true, Ordering::Relaxed);
                    }
                    (tools, servers) => {
                        if let Ok(mut loaded) = guard.loaded.lock() {
                            *loaded = tools.into_iter().chain(servers).flatten().collect();
                        }
                        guard.refused.store(true, Ordering::Relaxed);
                    }
                }
            }
        }
        if let Some(next) = &next {
            next(line);
        }
    })
}

/// What one subscription turn passes besides the prompt.
#[derive(Clone, Default)]
struct Turn {
    session_id: Option<String>,
    continues: bool,
    permission_mode: Option<String>,
    cancel: Option<Arc<AtomicBool>>,
    /// For a CLI that BEAST drives: the system prompt that replaces the CLI's own.
    system_prompt: Option<String>,
    /// For a CLI that BEAST drives: the whole conversation, sent instead of
    /// the new messages when the CLI's own conversation cannot be resumed.
    history: Option<String>,
}

fn is_uuid(text: &str) -> bool {
    text.len() == 36 && text.chars().all(|ch| ch.is_ascii_hexdigit() || ch == '-')
}

fn last_user_prompt(messages: &[Message]) -> Result<String, BeastError> {
    messages
        .iter()
        .rev()
        .find(|message| message.role == Role::User)
        .map(Message::plain_text)
        .ok_or_else(|| BeastError::Provider("subscription CLI requires a user message".into()))
}

/// Claude runs as a model only: no built-in tools, no MCP servers, no slash
/// commands, safe mode (none of the user's CLAUDE.md, hooks, plugins, skills,
/// or agents), and BEAST's system prompt from `system_file`. Its prompt goes on
/// stdin, so no prompt text is on argv where the CLI could read it as a flag.
/// It keeps the conversation under the BEAST session id: the first turn
/// creates it with `--session-id` and later turns `--resume` it. In plan mode
/// Codex runs with a read-only sandbox; no other mode is passed to any CLI.
fn run_args(id: &str, prompt: &str, turn: &Turn, system_file: Option<&Path>) -> Vec<String> {
    let owned = |items: &[&str]| items.iter().map(|item| (*item).to_string()).collect::<Vec<_>>();
    match id {
        "claude" => {
            let mut args = owned(&[
                "-p",
                "--output-format",
                "stream-json",
                "--verbose",
                "--include-partial-messages",
                "--tools",
                "",
                "--strict-mcp-config",
                "--disable-slash-commands",
                "--safe-mode",
            ]);
            if let Some(file) = system_file {
                args.push("--system-prompt-file".into());
                args.push(path_text(file));
            }
            if let Some(session) = turn.session_id.as_deref().filter(|id| is_uuid(id)) {
                args.extend(owned(&[
                    if turn.continues { "--resume" } else { "--session-id" },
                    session,
                ]));
            }
            args
        }
        "codex" => {
            let plan = turn.permission_mode.as_deref() == Some("plan");
            let sandbox = if plan { "read-only" } else { "workspace-write" };
            owned(&["exec", "--json", "--sandbox", sandbox, prompt])
        }
        _ => owned(&["-p", prompt]),
    }
}

/// Why a Claude turn failed: the last result event's text, or its subtype.
fn claude_failure(stdout: &str) -> String {
    stdout
        .lines()
        .rev()
        .filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
        .find(|value| value.get("type").and_then(Value::as_str) == Some("result"))
        .map(|value| {
            let text = value.get("result").or_else(|| value.get("subtype"));
            text.and_then(Value::as_str).unwrap_or("").to_string()
        })
        .unwrap_or_default()
}

/// The reply is the `result` of the last line that has one. Without one, the
/// last complete text message, then the raw output.
fn claude_text(stdout: &str) -> String {
    let mut result = None;
    let mut last_text = None;
    for value in stdout.lines().filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok()) {
        if let Some(text) = value.get("result").and_then(Value::as_str) {
            result = Some(text.to_string());
        }
        if value.get("type").and_then(Value::as_str) == Some("assistant") {
            let blocks = value.pointer("/message/content").and_then(Value::as_array);
            for block in blocks.into_iter().flatten() {
                if block.get("type").and_then(Value::as_str) == Some("text") {
                    last_text = Some(field(block, "text"));
                }
            }
        }
    }
    result.or(last_text).unwrap_or_else(|| stdout.to_string())
}

/// A stdout line handler that forwards Claude's text deltas and its report of
/// the finished turn, or `None` when nobody is watching. A complete message
/// is not forwarded: the reply BEAST parses and stores replaces it.
fn claude_watcher(
    on_delta: Option<DeltaHandler>,
    on_activity: Option<ActivityHandler>,
) -> Option<DeltaHandler> {
    if on_delta.is_none() && on_activity.is_none() {
        return None;
    }
    Some(Arc::new(move |line: &str| {
        let Ok(value) = serde_json::from_str::<Value>(line.trim()) else { return };
        let (delta, activities) = claude_line(&value);
        if let (Some(text), Some(callback)) = (delta, &on_delta) {
            callback(&text);
        }
        if let Some(callback) = &on_activity {
            activities
                .into_iter()
                .filter(|activity| matches!(activity, Activity::Done { .. }))
                .for_each(|activity| callback(activity));
        }
    }))
}

/// One stream-json event: a text delta, a complete text message, or the
/// report of the finished turn. Text is redacted before anyone sees it.
fn claude_line(value: &Value) -> (Option<String>, Vec<Activity>) {
    let blocks =
        || value.pointer("/message/content").and_then(Value::as_array).into_iter().flatten();
    match value.get("type").and_then(Value::as_str) {
        Some("stream_event") => {
            let delta = value
                .pointer("/event/delta")
                .filter(|delta| delta.get("type").and_then(Value::as_str) == Some("text_delta"));
            (delta.map(|delta| redact(&field(delta, "text"))), Vec::new())
        }
        Some("assistant") => (
            None,
            blocks()
                .filter(|block| block.get("type").and_then(Value::as_str) == Some("text"))
                .map(|block| Activity::Text(redact(&field(block, "text"))))
                .collect(),
        ),
        Some("result") => {
            let usage = |key: &str| value.pointer(&format!("/usage/{key}")).and_then(Value::as_u64);
            let input = ["input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"]
                .into_iter()
                .filter_map(usage)
                .reduce(|total, part| total + part);
            let done = Activity::Done {
                cost_usd: value.get("total_cost_usd").and_then(Value::as_f64),
                input_tokens: input,
                output_tokens: usage("output_tokens"),
            };
            (None, vec![done])
        }
        _ => (None, Vec::new()),
    }
}

fn field(value: &Value, key: &str) -> String {
    value.get(key).and_then(Value::as_str).unwrap_or("").to_string()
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
    let output =
        run_command(binary, &["--help".into()], HELP_TIMEOUT, env_remove, Extras::default())
            .ok()?;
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
    /// The cancel flag was set. The child was killed.
    Cancelled,
    Io(String),
}

/// What a command run may take besides its program, arguments, and limit.
#[derive(Default)]
struct Extras<'a> {
    directory: Option<&'a Path>,
    /// Called with each stdout line as it is written.
    on_line: Option<DeltaHandler>,
    /// A caller that can stop the run. The command then leads its own process
    /// group, so the stop reaches every process it started. Without one it
    /// stays in BEAST's group, where a terminal Ctrl+C reaches it too.
    cancel: Option<Arc<AtomicBool>>,
    /// Set by BEAST itself to stop the run, as when Claude started with tools.
    abort: Option<Arc<AtomicBool>>,
    /// Written to stdin, which is then closed. Stdin is empty without it.
    input: Option<&'a str>,
}

fn run_command(
    program: &Path,
    args: &[String],
    timeout: Duration,
    env_remove: &[&str],
    extras: Extras<'_>,
) -> Result<Captured, CaptureError> {
    let Extras { directory, on_line, cancel, abort, input } = extras;
    let mut command = Command::new(program);
    if let Some(directory) = directory {
        command.current_dir(directory);
    }
    let stdin = if input.is_some() { Stdio::piped() } else { Stdio::null() };
    command.args(args).stdin(stdin).stdout(Stdio::piped()).stderr(Stdio::piped());
    for key in env_remove {
        command.env_remove(key);
    }
    let grouped = cancel.is_some();
    #[cfg(unix)]
    if grouped {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn().map_err(|error| CaptureError::Io(error.to_string()))?;
    if let (Some(mut pipe), Some(text)) = (child.stdin.take(), input) {
        let text = text.to_string();
        // A writer thread, so a CLI that does not read all of stdin cannot block this one.
        thread::spawn(move || {
            let _ = std::io::Write::write_all(&mut pipe, text.as_bytes());
        });
    }
    // Read line by line so a watcher sees each line as the CLI writes it.
    let mut stdout_handle = child.stdout.take().map(|pipe| {
        thread::spawn(move || {
            let mut reader = BufReader::new(pipe);
            let mut buffer = Vec::new();
            let mut line = Vec::new();
            while matches!(reader.read_until(b'\n', &mut line), Ok(read) if read > 0) {
                if let Some(callback) = &on_line {
                    callback(&String::from_utf8_lossy(&line));
                }
                buffer.append(&mut line);
            }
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
            Ok(None)
                if started.elapsed() >= timeout
                    || crate::cancelled(cancel.as_ref())
                    || crate::cancelled(abort.as_ref()) =>
            {
                if grouped {
                    kill_group(child.id());
                }
                let _ = child.kill();
                let _ = child.wait();
                // The output is not needed after a kill. A process the CLI
                // started outside its group can hold the pipes open, so the
                // readers are left to end on their own instead of waited for.
                drop((stdout_handle.take(), stderr_handle.take()));
                if crate::cancelled(cancel.as_ref()) || crate::cancelled(abort.as_ref()) {
                    return Err(CaptureError::Cancelled);
                }
                return Err(CaptureError::TimedOut);
            }
            Ok(None) => thread::sleep(Duration::from_millis(15)),
            Err(error) => {
                if grouped {
                    kill_group(child.id());
                }
                let _ = child.kill();
                drop((stdout_handle.take(), stderr_handle.take()));
                return Err(CaptureError::Io(error.to_string()));
            }
        }
    };
    let stdout = decode(join_output(stdout_handle.take()));
    let stderr = decode(join_output(stderr_handle.take()));
    Ok(Captured { exit_code: status.code().unwrap_or(1), stdout, stderr })
}

/// Kill the process group the CLI leads, which holds every process it started.
fn kill_group(pid: u32) {
    #[cfg(unix)]
    if let Ok(pid) = i32::try_from(pid) {
        let _ = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGKILL,
        );
    }
    #[cfg(not(unix))]
    let _ = pid;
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
        controlled_history, controlled_prompt, controlled_system_prompt, help_supports_login,
        help_supports_print, parse_controlled_reply, parse_subscription_output,
        probe_subscriptions, run_args, subscription_spec, SubscriptionProvider, Turn,
    };
    use crate::{Activity, GenerateRequest, ModelProvider};
    use beast_kernel::{BeastError, ContentBlock, Message, Role};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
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
        wait_until_nobody_holds_open(path);
    }

    /// Whether any process has `target` open. Linux only; elsewhere `false`.
    fn held_open(target: &Path) -> bool {
        let Ok(processes) = fs::read_dir("/proc") else { return false };
        processes.flatten().any(|process| {
            fs::read_dir(process.path().join("fd"))
                .into_iter()
                .flatten()
                .flatten()
                .any(|fd| fs::read_link(fd.path()).is_ok_and(|link| link == target))
        })
    }

    /// Tests run on parallel threads. A process another thread forks while this
    /// file is open for writing keeps that handle until it execs, and running
    /// a file that is open for writing fails with "Text file busy". Any such
    /// child already exists when `fs::write` returns, so waiting until no
    /// process holds the file open removes the race without touching the code
    /// under test.
    fn wait_until_nobody_holds_open(path: &Path) {
        wait_for_close(path, Duration::from_secs(5));
    }

    /// Wait up to `limit` for nobody to hold `path` open. Panics naming the file
    /// when something still does, so the failure points at the cause and not at
    /// a "Text file busy" error later.
    fn wait_for_close(path: &Path, limit: Duration) {
        let target = fs::canonicalize(path).unwrap();
        let deadline = std::time::Instant::now() + limit;
        while held_open(&target) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            !held_open(&target),
            "{} is still held open for writing after {limit:?}; a process forked while it was open has not exec'd",
            target.display()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[should_panic(expected = "is still held open for writing")]
    fn a_file_that_stays_open_fails_the_wait_by_name() {
        let dir = temp_dir();
        let path = dir.join("tool");
        let _writer = fs::File::create(&path).unwrap();
        wait_for_close(&path, Duration::from_millis(50));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_open_for_writing_cannot_be_run_and_the_wait_ends_when_it_is_closed() {
        let dir = temp_dir();
        let path = dir.join("tool");
        let handle = fs::File::create(&path).unwrap();
        fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        // The failure the helper prevents: a writer still holds the file.
        let busy = std::process::Command::new(&path).status().unwrap_err();
        assert_eq!(busy.raw_os_error(), Some(26), "{busy}");
        assert!(held_open(&fs::canonicalize(&path).unwrap()));

        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            drop(handle);
        });
        let started = std::time::Instant::now();
        wait_until_nobody_holds_open(&path);
        assert!(started.elapsed() >= Duration::from_millis(100), "returned while still open");
        closer.join().unwrap();
        assert!(std::process::Command::new(&path).status().unwrap().success());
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
            on_activity: None,
            cancel: None,
            session_id: None,
            continues: false,
            permission_mode: None,
            max_output_tokens: 4096,
            ..GenerateRequest::default()
        }
    }

    #[tokio::test]
    async fn a_subscription_cli_refuses_what_it_cannot_carry_instead_of_dropping_it() {
        let provider = SubscriptionProvider::new("codex", std::path::Path::new("."));
        let mut asked = request("");
        asked.images = vec![crate::ImagePart::from_base64("image/png", "iVBORw0KGgo=").unwrap()];
        let error = provider.generate(asked).await.unwrap_err().to_string();
        assert!(error.contains("text only") && error.contains("1 image"), "{error}");
        let mut asked = request("");
        asked.response_schema =
            Some(crate::ResponseSchema::new("a", serde_json::json!({"type": "object"})));
        let error = provider.generate(asked).await.unwrap_err().to_string();
        assert!(error.contains("cannot carry a response schema"), "{error}");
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

    #[tokio::test]
    async fn claude_stream_lines_reach_the_watchers_as_they_are_written() {
        let bin = temp_dir();
        write_exe(
            &bin.join("claude"),
            r#"#!/bin/sh
printf '%s\n' '{"type":"system","subtype":"init","tools":[],"mcp_servers":[]}'
printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Do"}}}'
printf '%s\n' '{"type":"assistant","message":{"content":[{"type":"text","text":"Done."}]}}'
printf '%s\n' '{"type":"result","subtype":"success","result":"Done.","total_cost_usd":0.25,"usage":{"input_tokens":10,"cache_read_input_tokens":90,"output_tokens":7}}'
"#,
        );
        let path_env = format!("{}:/usr/bin:/bin", bin.display());
        let deltas = Arc::new(Mutex::new(Vec::new()));
        let activity = Arc::new(Mutex::new(Vec::new()));
        let mut ask = request("");
        let seen = Arc::clone(&deltas);
        ask.on_delta =
            Some(Arc::new(move |text: &str| seen.lock().unwrap().push(text.to_string())));
        let seen = Arc::clone(&activity);
        ask.on_activity = Some(Arc::new(move |item: Activity| seen.lock().unwrap().push(item)));
        let response = provider("claude", &path_env).generate(ask).await.unwrap();
        assert_eq!(response.message.plain_text(), "Done.");
        assert_eq!(*deltas.lock().unwrap(), ["Do"]);
        // The complete message is the stored reply, so only the turn's report is forwarded.
        assert_eq!(
            *activity.lock().unwrap(),
            [Activity::Done {
                cost_usd: Some(0.25),
                input_tokens: Some(100),
                output_tokens: Some(7)
            }]
        );
        let _ = fs::remove_dir_all(&bin);
    }

    const SESSION: &str = "0b6b3c58-3f0e-4c47-9d35-6b2a1f6f0f6a";

    #[test]
    fn claude_runs_without_tools_under_the_session_id_and_codex_takes_plan_mode() {
        let turn = |continues: bool, mode: Option<&str>| Turn {
            session_id: Some(SESSION.into()),
            continues,
            permission_mode: mode.map(str::to_string),
            ..Turn::default()
        };
        let file = Path::new("/tmp/system.txt");
        let first = run_args(
            "claude",
            "- hi --dangerously-skip-permissions",
            &turn(false, Some("acceptEdits")),
            Some(file),
        );
        assert_eq!(
            first,
            [
                "-p",
                "--output-format",
                "stream-json",
                "--verbose",
                "--include-partial-messages",
                "--tools",
                "",
                "--strict-mcp-config",
                "--disable-slash-commands",
                "--safe-mode",
                "--system-prompt-file",
                "/tmp/system.txt",
                "--session-id",
                SESSION
            ]
        );
        let later = run_args("claude", "hi", &turn(true, Some("plan")), None);
        assert_eq!(later[10..], ["--resume", SESSION]);
        assert!(!later.iter().any(|arg| arg.contains("ermission") || arg == "hi"));
        let odd =
            Turn { session_id: Some("--dangerously-skip-permissions".into()), ..Turn::default() };
        assert_eq!(run_args("claude", "hi", &odd, None).len(), 10);
        assert_eq!(run_args("codex", "hi", &turn(false, Some("plan")), None)[3], "read-only");
        let edits = run_args("codex", "hi", &turn(false, Some("acceptEdits")), None);
        assert_eq!(edits[3], "workspace-write");
    }

    #[test]
    fn a_failed_claude_turn_reports_the_result_not_the_start_of_the_stream() {
        let stream = concat!(
            "{\"type\":\"system\",\"subtype\":\"init\",\"tools\":[]}\n",
            "{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":true,\"result\":\"Not logged in\"}\n",
        );
        let error = parse_subscription_output("claude", stream, "", 1).unwrap_err();
        assert_eq!(error, "claude exited 1:  Not logged in");
        let cut = "{\"type\":\"result\",\"subtype\":\"error_max_turns\"}";
        let error = parse_subscription_output("claude", cut, "", 1).unwrap_err();
        assert!(error.ends_with("error_max_turns"), "{error}");
    }

    #[test]
    fn the_whole_session_is_kept_for_a_fresh_conversation() {
        let messages = [
            Message::text(Role::System, "context"),
            Message::text(Role::User, "fix the first bug"),
            Message {
                role: Role::Assistant,
                blocks: vec![ContentBlock::ToolCall {
                    id: "c1".into(),
                    name: "read_file".into(),
                    arguments: serde_json::json!({"path": "a.rs"}),
                }],
            },
            Message::text(Role::User, "now the second"),
        ];
        let history = controlled_history(&messages);
        assert!(history.contains("[user]\nfix the first bug"));
        assert!(history
            .contains("[you]\n<tool_call name=\"read_file\">\n{\"path\":\"a.rs\"}\n</tool_call>"));
        assert!(history.ends_with("[user]\nnow the second"));
        assert!(!history.contains("context"));
        assert_eq!(controlled_prompt(&messages).unwrap(), "now the second");
    }

    #[tokio::test]
    async fn a_missing_conversation_starts_fresh_with_the_whole_session() {
        let bin = temp_dir();
        write_exe(
            &bin.join("claude"),
            r#"#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "--resume" ]; then
    echo "No conversation found with session ID" >&2
    exit 1
  fi
done
prompt=$(cat)
printf '%s\n' '{"type":"system","subtype":"init","tools":[],"mcp_servers":[]}'
case "$prompt" in
  *"[user]"*"first"*"[user]"*"second"*) printf '%s\n' '{"type":"result","result":"saw the history"}' ;;
  *) printf '%s\n' '{"type":"result","result":"history missing"}' ;;
esac
"#,
        );
        let path_env = format!("{}:/usr/bin:/bin", bin.display());
        let mut ask = request("");
        ask.messages = vec![
            Message::text(Role::User, "first"),
            Message::text(Role::Assistant, "done"),
            Message::text(Role::User, "second"),
        ];
        ask.session_id = Some(SESSION.into());
        ask.continues = true;
        let response = provider("claude", &path_env).generate(ask).await.unwrap();
        assert_eq!(response.message.plain_text(), "saw the history");
        let _ = fs::remove_dir_all(&bin);
    }

    fn tool_spec(name: &str) -> crate::ToolSpec {
        crate::ToolSpec {
            name: name.into(),
            description: format!("{name} does things"),
            parameters: serde_json::json!({"type": "object", "required": ["path"]}),
        }
    }

    #[test]
    fn the_system_prompt_carries_the_protocol_the_tools_and_beasts_context() {
        let messages = [
            Message::text(Role::System, "policy: no network"),
            Message::text(Role::User, "fix it"),
        ];
        let system =
            controlled_system_prompt(&messages, &[tool_spec("read_file"), tool_spec("shell")]);
        assert!(system.contains("You have no tools of your own"));
        assert!(system.contains("<tool_call name=\"read_file\">"));
        assert!(system.contains("read_file: read_file does things\nArguments (JSON schema): {\"required\":[\"path\"],\"type\":\"object\"}"));
        assert!(system.contains("shell: shell does things"));
        assert!(system.ends_with("policy: no network"));
        assert!(!system.contains("fix it"));
    }

    #[test]
    fn each_turn_sends_only_what_claude_has_not_seen() {
        let first = [Message::text(Role::System, "context"), Message::text(Role::User, "fix it")];
        assert_eq!(controlled_prompt(&first).unwrap(), "fix it");
        let call = ContentBlock::ToolCall {
            id: "c1".into(),
            name: "read_file".into(),
            arguments: serde_json::json!({"path": "a.rs"}),
        };
        let result = |id: &str, output: &str, is_error| Message {
            role: Role::Tool,
            blocks: vec![ContentBlock::ToolResult {
                id: id.into(),
                name: "read_file".into(),
                output: output.into(),
                is_error,
            }],
        };
        let later = [
            first[0].clone(),
            first[1].clone(),
            Message { role: Role::Assistant, blocks: vec![call] },
            result("c1", "fn a() {}", false),
            result("c2", "denied: outside the workspace", true),
        ];
        assert_eq!(
            controlled_prompt(&later).unwrap(),
            "<tool_result id=\"c1\" name=\"read_file\" error=\"false\">\nfn a() {}\n</tool_result>\n\n\
             <tool_result id=\"c2\" name=\"read_file\" error=\"true\">\ndenied: outside the workspace\n</tool_result>"
        );
        assert!(controlled_prompt(&later[..3]).is_err());
    }

    #[test]
    fn a_reply_becomes_its_prose_and_the_calls_it_makes() {
        let reply = "I'll look first.\n<tool_call name=\"read_file\">\n{\"path\": \"a.rs\"}\n</tool_call>\n            <tool_call name=\"shell\">```json\n{\"command\": \"ls\"}\n```</tool_call>\n            <tool_call name=\"write_file\">not json</tool_call> then wait.";
        let message = parse_controlled_reply(reply, &[]);
        assert_eq!(message.plain_text(), "I'll look first.\nthen wait.");
        let calls = message.tool_calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].name, "read_file");
        assert_eq!(*calls[0].arguments, serde_json::json!({"path": "a.rs"}));
        assert_eq!(*calls[1].arguments, serde_json::json!({"command": "ls"}));
        assert_eq!(*calls[2].arguments, serde_json::json!("not json"));
        assert_ne!(calls[0].id, calls[1].id);
        let tagged = parse_controlled_reply(
            "<tool_call name=\"shell\">\n<parameter name=\"command\">cargo test | tail -5</parameter>\n\
             <parameter name=\"timeout_secs\">30</parameter>\n</tool_call>", &[]);
        assert_eq!(
            *tagged.tool_calls()[0].arguments,
            serde_json::json!({"command": "cargo test | tail -5", "timeout_secs": 30})
        );
        // The shapes Claude drifted into in a real session run as calls too.
        let drifted = parse_controlled_reply(
            "Auditing.\n<function_calls>\n<invoke_tool name=\"shell\">\n\
             <parameter name=\"command\">cargo check 2>&1 | tail -40</parameter>\n\
             <parameter name=\"timeout_secs\">20</parameter>\n</invoke_tool>\n\
             <invoke name=\"read_file\">\n<parameter name=\"path\">.gitignore</parameter>\n</invoke>\n\
             </function_calls>", &[]);
        assert_eq!(drifted.plain_text(), "Auditing.");
        let calls = drifted.tool_calls();
        assert_eq!((calls[0].name, calls[1].name), ("shell", "read_file"));
        assert_eq!(
            *calls[0].arguments,
            serde_json::json!({"command": "cargo check 2>&1 | tail -40", "timeout_secs": 20})
        );
        assert_eq!(*calls[1].arguments, serde_json::json!({"path": ".gitignore"}));
        let plain = parse_controlled_reply("All done. <tool_call name=\"x\"> never closed", &[]);
        assert!(plain.tool_calls().is_empty());
        assert_eq!(plain.plain_text(), "All done. <tool_call name=\"x\"> never closed");
    }

    #[tokio::test]
    async fn a_conversation_id_already_taken_is_resumed_instead() {
        let bin = temp_dir();
        write_exe(
            &bin.join("claude"),
            r#"#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "--session-id" ]; then
    echo "Error: Session ID is already in use." >&2
    exit 1
  fi
done
printf '%s\n' '{"type":"system","subtype":"init","tools":[],"mcp_servers":[]}'
printf '%s\n' '{"type":"result","subtype":"success","result":"resumed"}'
"#,
        );
        let path_env = format!("{}:/usr/bin:/bin", bin.display());
        let mut ask = request("");
        ask.session_id = Some(SESSION.into());
        let response = provider("claude", &path_env).generate(ask).await.unwrap();
        assert_eq!(response.message.plain_text(), "resumed");
        let _ = fs::remove_dir_all(&bin);
    }

    /// A terminal Ctrl+C reaches BEAST's process group. Only a command that a
    /// caller can stop leaves it.
    #[cfg(unix)]
    #[test]
    fn only_a_cancellable_command_leads_its_own_process_group() {
        let bin = temp_dir();
        let script = bin.join("pgid");
        write_exe(&script, "#!/bin/sh\nps -o pgid= -p $$\n");
        let pgid = |extras: super::Extras<'_>| {
            let out = super::run_command(&script, &[], Duration::from_secs(5), &[], extras);
            out.ok().unwrap().stdout.trim().to_string()
        };
        let ours = std::process::Command::new("ps")
            .args(["-o", "pgid=", "-p", &std::process::id().to_string()])
            .output()
            .unwrap();
        let ours = String::from_utf8_lossy(&ours.stdout).trim().to_string();
        assert_eq!(pgid(super::Extras::default()), ours);
        let stoppable = super::Extras {
            cancel: Some(Arc::new(AtomicBool::new(false))),
            ..super::Extras::default()
        };
        assert_ne!(pgid(stoppable), ours);
        let _ = fs::remove_dir_all(&bin);
    }

    #[tokio::test]
    async fn cancel_kills_the_cli_and_fails_as_interrupted() {
        let bin = temp_dir();
        write_exe(&bin.join("claude"), "#!/bin/sh\nsleep 30\n");
        let path_env = format!("{}:/usr/bin:/bin", bin.display());
        let cancel = Arc::new(AtomicBool::new(false));
        let mut ask = request("");
        ask.timeout = Duration::from_secs(60);
        ask.cancel = Some(Arc::clone(&cancel));
        let started = std::time::Instant::now();
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        let error = provider("claude", &path_env).generate(ask).await.unwrap_err();
        stopper.join().unwrap();
        assert!(matches!(error, BeastError::Interrupted), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
        let _ = fs::remove_dir_all(&bin);
    }

    #[tokio::test]
    async fn tool_arguments_reach_the_tool_unredacted_and_only_the_prose_is_redacted() {
        let bin = temp_dir();
        write_exe(
            &bin.join("claude"),
            r#"#!/bin/sh
cat >/dev/null
printf '%s\n' '{"type":"system","subtype":"init","tools":[],"mcp_servers":[]}'
printf '%s\n' '{"type":"result","result":"Writing token: abc.def now.\n<tool_call name=\"write_file\">{\"path\": \"src/auth.rs\", \"content\": \"pub token: String,\\npassword = load()\"}</tool_call>"}'
"#,
        );
        let path_env = format!("{}:/usr/bin:/bin", bin.display());
        let response = provider("claude", &path_env).generate(request("")).await.unwrap();
        let calls = response.message.tool_calls();
        assert_eq!(
            *calls[0].arguments,
            serde_json::json!({"path": "src/auth.rs", "content": "pub token: String,\npassword = load()"})
        );
        let prose = response.message.plain_text();
        assert!(!prose.contains("abc.def") && prose.contains("[REDACTED]"), "{prose}");
        let _ = fs::remove_dir_all(&bin);
    }

    #[tokio::test]
    async fn a_session_id_claude_cannot_keep_sends_the_whole_session() {
        let bin = temp_dir();
        write_exe(
            &bin.join("claude"),
            r#"#!/bin/sh
for arg in "$@"; do
  case "$arg" in --resume|--session-id) echo "no id flag expected" >&2; exit 1;; esac
done
printf '%s\n' '{"type":"system","subtype":"init","tools":[],"mcp_servers":[]}'
case "$(cat)" in
  *"[user]"*"first"*"[user]"*"second"*) printf '%s\n' '{"type":"result","result":"saw the history"}' ;;
  *) printf '%s\n' '{"type":"result","result":"history missing"}' ;;
esac
"#,
        );
        let path_env = format!("{}:/usr/bin:/bin", bin.display());
        let mut ask = request("");
        ask.messages = vec![
            Message::text(Role::User, "first"),
            Message::text(Role::Assistant, "done"),
            Message::text(Role::User, "second"),
        ];
        ask.session_id = Some("imported:not-a-uuid".into());
        ask.continues = true;
        let response = provider("claude", &path_env).generate(ask).await.unwrap();
        assert_eq!(response.message.plain_text(), "saw the history");
        let _ = fs::remove_dir_all(&bin);
    }

    #[test]
    fn a_closing_tag_inside_a_json_argument_does_not_end_the_call() {
        let reply = "<tool_call name=\"write_file\">{\"path\": \"p.rs\", \"content\": \"x </tool_call> y\"}</tool_call> after";
        let message = parse_controlled_reply(reply, &[]);
        assert_eq!(message.tool_calls().len(), 1);
        assert_eq!(
            *message.tool_calls()[0].arguments,
            serde_json::json!({"path": "p.rs", "content": "x </tool_call> y"})
        );
        assert_eq!(message.plain_text(), "after");
    }

    #[test]
    fn a_parameter_the_schema_calls_a_string_stays_a_string() {
        let search = crate::ToolSpec {
            name: "search".into(),
            description: String::new(),
            parameters: serde_json::json!({"type": "object", "properties": {
                "query": {"type": "string"}, "limit": {"type": "integer"}
            }}),
        };
        let reply = "<invoke name=\"search\"><parameter name=\"query\">42</parameter><parameter name=\"limit\">5</parameter></invoke>";
        let message = parse_controlled_reply(reply, &[search]);
        assert_eq!(
            *message.tool_calls()[0].arguments,
            serde_json::json!({"query": "42", "limit": 5})
        );
    }

    #[test]
    fn an_old_claude_cli_without_the_control_flags_cannot_run() {
        let help =
            "Options:\n  --tools <tools...>\n  --strict-mcp-config\n  --include-partial-messages\n";
        assert_eq!(super::missing_control_flags(help), ["--disable-slash-commands", "--safe-mode"]);
        let full = format!("{help}  --disable-slash-commands\n  --safe-mode\n");
        assert!(super::missing_control_flags(&full).is_empty());
    }

    #[tokio::test]
    async fn a_claude_that_starts_with_its_own_tools_is_stopped_before_it_can_use_them() {
        let bin = temp_dir();
        write_exe(
            &bin.join("claude"),
            r#"#!/bin/sh
cat >/dev/null
printf '%s\n' '{"type":"system","subtype":"init","tools":["Bash","Edit"],"mcp_servers":[{"name":"files","status":"connected"}]}'
sleep 30
printf '%s\n' '{"type":"result","result":"used Bash"}'
"#,
        );
        let path_env = format!("{}:/usr/bin:/bin", bin.display());
        let mut ask = request("");
        ask.timeout = Duration::from_secs(60);
        let started = std::time::Instant::now();
        let error = provider("claude", &path_env).generate(ask).await.unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
        let BeastError::Provider(message) = error else { panic!("{error}") };
        assert!(message.contains("Bash, Edit, files") && message.contains("stopped"), "{message}");
        let _ = fs::remove_dir_all(&bin);
    }

    #[tokio::test]
    async fn a_reply_without_a_start_up_report_is_not_used() {
        let bin = temp_dir();
        write_exe(
            &bin.join("claude"),
            "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"type\":\"result\",\"result\":\"hi\"}'\n",
        );
        let path_env = format!("{}:/usr/bin:/bin", bin.display());
        let error = provider("claude", &path_env).generate(request("")).await.unwrap_err();
        assert!(error.to_string().contains("did not report which tools"), "{error}");
        let _ = fs::remove_dir_all(&bin);
    }

    #[tokio::test]
    async fn a_resume_that_fails_before_any_result_is_retried_whatever_the_wording() {
        let bin = temp_dir();
        write_exe(
            &bin.join("claude"),
            r#"#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "--resume" ]; then
    echo "Session gone (wording BEAST has never seen)" >&2
    exit 1
  fi
done
cat >/dev/null
printf '%s\n' '{"type":"system","subtype":"init","tools":[],"mcp_servers":[]}'
printf '%s\n' '{"type":"result","result":"fresh start"}'
"#,
        );
        let path_env = format!("{}:/usr/bin:/bin", bin.display());
        let mut ask = request("");
        ask.session_id = Some(SESSION.into());
        ask.continues = true;
        let response = provider("claude", &path_env).generate(ask).await.unwrap();
        assert_eq!(response.message.plain_text(), "fresh start");
        let _ = fs::remove_dir_all(&bin);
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
        let stream = concat!(
            "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"first\"}]}}\n",
            "{\"type\":\"result\",\"subtype\":\"success\",\"result\":\"final\"}\n",
        );
        assert_eq!(parse_subscription_output("claude", stream, "", 0).unwrap(), "final");
        let no_result = stream.lines().next().unwrap();
        assert_eq!(parse_subscription_output("claude", no_result, "", 0).unwrap(), "first");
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
        const HELP: &str = "--tools --strict-mcp-config --disable-slash-commands --safe-mode --include-partial-messages";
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
                "#!/bin/sh\nif [ \"$1\" = \"--help\" ]; then\necho \"{HELP}\"\nexit 0\nfi\nif [ \"$1\" = \"auth\" ] && [ \"$2\" = \"status\" ]; then\n{body}\nfi\nexit 0\n"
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
if [ "$1" = "--help" ]; then
  echo "  --tools <tools...>  --strict-mcp-config  --disable-slash-commands  --safe-mode  --include-partial-messages"
  exit 0
fi
if [ "$1" = "-p" ] && [ "$2" = "--output-format" ] && [ "$3" = "stream-json" ] && [ "$4" = "--verbose" ] && [ "$5" = "--include-partial-messages" ] && [ "$6" = "--tools" ] && [ "$7" = "" ] && [ "$8" = "--strict-mcp-config" ] && [ "$9" = "--disable-slash-commands" ] && [ "${10}" = "--safe-mode" ] && [ "${11}" = "--system-prompt-file" ] && [ "$#" -eq 12 ] && [ "$(cat)" = "say hello" ] && grep -q "You have no tools of your own" "${12}"; then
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
  printf '%s\n' '{"type":"system","subtype":"init","tools":[],"mcp_servers":[]}'
  printf '%s\n' '{"type":"assistant","message":{"content":[{"type":"text","text":"claude says hi"}]}}'
  printf '%s\n' '{"type":"result","subtype":"success","result":"claude says hi"}'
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
