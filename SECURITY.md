# Security

Threats this build actually addresses, and the limits of that address.

## Enforced outside the model

- Every tool call, including a nested `compose` step, calls `authorize`. Compose cannot call itself, and depth is capped at 2 with at most 8 steps.
- Paths are canonicalized. `..` and symlinks that leave the workspace are denied.
- Writes can require the previous content hash and a session claim. A different session's claim blocks the write.
- `http_request` (GET and HEAD, http and https) runs only when `Network` is allowed and the exact hostname is listed in `[policy] network_hosts`. The default policy denies it before a socket opens. A redirect to a host that is not listed is refused, no credential or environment variable is sent, and the body is capped and redacted.
- Shell, when network is denied and isolation is required, runs with no network: under `unshare --net --map-root-user` on Linux, and on macOS under `/usr/bin/sandbox-exec` with the Seatbelt profile `(version 1)(allow default)(deny network*)(deny appleevent-send)(deny lsopen)`. It denies loopback and local sockets too, and it blocks the known ways a command starts a process outside the sandbox (an Apple event, or `open -a` through LaunchServices). Other mach services stay reachable, so on macOS the isolation is weaker than a Linux network namespace. Hooks run under the same isolation. If the probe fails and the policy fails closed, the shell is refused.
- Git `commit`, `add`, and `push` are refused. `status`, `diff`, and `log` are allowed.
- API keys are stripped from provider errors. File reads and event payloads pass through the redactor for common key and token shapes.
- MCP `tools/list` does not grant capabilities. Names that look like policy, evaluation, or secret tools map to denied capabilities.
- `apply_improvement` rejects paths under `security/`, `eval/holdout`, and `contracts/protected`.

## Not a sandbox

The path jail is a userspace check. A shell that is allowed to run can still read files the process can read, except for the network, which `unshare` or the macOS Seatbelt profile cuts off. The Seatbelt profile denies the network only; it does not confine files. There is no Landlock or seccomp profile, and bubblewrap confines files only on Linux when `bwrap` is installed. File tools are not OS-isolated. If a task requires an OS sandbox this build does not provide, the call fails closed only for the network-isolation flag, not for every other isolation claim.

When a subscription command runs an official CLI, that program enforces its own permissions. Those checks are outside this path jail.

## Official subscription CLIs

`beast subscriptions` and `beast connect <id>` spend a Claude, Codex, Gemini, or Cursor subscription by executing the official CLI. The ids are `claude`, `codex`, `gemini`, and `cursor`. BEAST does not read `~/.claude`, `~/.codex/auth.json`, Gemini credential caches, or Cursor tokens, and it does not impersonate those clients.

For the child process only, BEAST removes the variables that switch the official CLI onto API billing and off the subscription:

- Claude: `ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN`
- Codex: `OPENAI_API_KEY` and `CODEX_API_KEY`
- Gemini: `GEMINI_API_KEY` and `GOOGLE_API_KEY`

Sign-in stays with the official CLI. Claude uses `claude auth login`. Codex uses `codex login`. Gemini sign-in is an interactive `gemini` session with the Google account that holds Google AI Pro or Ultra, and BEAST does not spawn a login. Cursor login is `<binary> login` only when that binary's help lists `login`.

Codex is invoked as `codex exec --json --sandbox workspace-write`. BEAST does not pass `danger-full-access`. Claude is invoked as `claude -p --output-format stream-json --verbose --include-partial-messages --tools "" --strict-mcp-config --disable-slash-commands --safe-mode --system-prompt-file <file>`, with the prompt on stdin, so no prompt text is on argv or in `ps`. The system prompt file is created with mode 0600 in the temp directory and removed after the turn. The call also takes `--session-id` or `--resume` and the BEAST session id, which must be a UUID. `--tools ""` turns off every built-in tool, `--strict-mcp-config` loads no MCP server, and `--safe-mode` loads none of the user's CLAUDE.md, hooks, plugins, skills, or agents, so Claude cannot act on its own and BEAST's prompt is its only instruction. BEAST does not take the flags on trust: it reads the CLI's start-up report on every turn and stops the turn if any tool or MCP server was loaded, and it does not use a reply from a CLI that gave no such report: it asks for BEAST tools in `<tool_call>` blocks, and BEAST runs each one through the same policy, path jail, hooks, and event log as any other provider's tool call. Text in Claude's reply is model text and cannot grant a capability. No permission mode is passed to Claude. When the user picks one in `beast tui`, Codex in plan mode gets `--sandbox read-only`; no bypass mode or flag is ever passed. A stopped run kills the CLI's whole process group. Gemini is invoked as `gemini -p`. Cursor is invoked as `agent` or `cursor-agent` only when that binary's `--help` documents `-p` or `--print`.

Codex, Gemini, and Cursor run their own agents: those CLIs enforce their own permissions, outside BEAST's path jail. The contract and the vendor pages are in `docs/adr/0005-official-subscription-clis.md`.

## Trust of inputs

Repository files, tool output, web pages, and model text are untrusted. They are not passed to `authorize`. Prompt text cannot add a capability.

## Reporting

Do not send secrets in an issue. Session databases under `.beast/` can contain redacted-but-still-sensitive project text. Delete that directory to drop local session state.
