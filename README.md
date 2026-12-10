# BEAST

BEAST is a local engineering runtime for coding agents. A model proposes the next step. The runtime decides whether a tool may run, records what happened, and refuses to call the work verified unless a contract check actually passed.

The first slice is a Rust workspace you can run without a database server or a paid model. A scripted provider drives the same loop the HTTP providers use. When the official CLI is installed and the user has signed in, BEAST spends that Claude, Codex, Cursor, or Gemini subscription by running the CLI.

## What you can do

```bash
cargo build --release
./target/release/beast init --workspace .
./target/release/beast doctor
./target/release/beast run --task "fix the typo in the comment" \
  --script examples/noop.json --json
./target/release/beast tui --provider claude
./target/release/beast mission --session <id>
./target/release/beast serve --bind 127.0.0.1:47321
./target/release/beast subscriptions
./target/release/beast connect <id>
```

`beast run` without `--script` calls an OpenAI-compatible or Anthropic Messages endpoint. Set `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`, or pass `--provider`, `--model`, and `--base-url`. The key is read from the environment and is not written into the session log.

`beast resume <session-id>` continues a stored session in place. It rebuilds the conversation from the event log and calls the model again. The contract the session started with is used again, and a different `--contract` is refused. A session that another run still holds is refused. A tool call that was cut off is reported to the model as unknown and is not run a second time. A verified session is refused. A follow-up message (`--message`, or a prompt in `beast tui`) starts a fresh budget for that run, so a session that spent its budget can be continued; the session's totals keep counting everything, and a resume without a message keeps counting against the old budget. `beast session show <id>` prints a session without running it.

`beast tui` is the same loop in a terminal chat view: a transcript with Markdown replies and tool-call cards, a prompt box with history, multi-line paste, and `@` file completion, slash commands (`/help`, `/clear`, `/sessions`, `/resume`, `/model`, `/quit`), and a status line with the branch and the provider's reported cost. Reply text streams in as it is written. A prompt typed during a run is queued. Esc stops a run: the request in flight fails as interrupted, a subscription CLI's process group is killed, and the session can be continued.

With `--provider claude`, BEAST drives the model. Claude Code runs with its built-in tools, MCP servers, and slash commands turned off, in safe mode so none of the user's CLAUDE.md, hooks, plugins, or skills reach it, and with BEAST's system prompt: the compiled context, BEAST's tools with their argument schemas, and a call protocol. Claude asks for a tool in a `<tool_call name="...">{json}</tool_call>` block; BEAST parses it into a tool call, runs it with its own tools under its policy, path jail, hooks, and budgets, records it, and sends back only the `<tool_result>` blocks on the next turn. A reply with no call block ends the run. Claude keeps the conversation under the BEAST session id, so each step and each follow-up continue it. The view shows those calls as tool-call cards, a write as its new content. With Codex, which BEAST does not drive, Shift+Tab turns plan mode on: Codex runs with a read-only sandbox. The view has no approval prompts yet: the policy allows or denies each call.

`beast chat` reads one message per line and keeps one session going. `beast resume <id> --message "..."` sends one follow-up. `beast plan --task "..."` shows the profile, tools, budget, and contract a task would run under, without calling a model.

`beast tokens`, `inspect`, `compare`, `memory`, `tasks`, `compact`, and `skills` read stored state and change nothing.

`beast index`, `impact`, `callers <name>` and `tests-for [files]` read the symbol index. Calls are matched by name, so a method call matches on any type, and `tests-for` ranks a test reached only by a method call as inferred; it runs nothing and is no substitute for the full suite. `beast genome snapshot` and `genome drift` baseline the Cargo workspace's crate dependency graph in `.beast/genome.json` and report what changed; a contract gates on it with a `command` requirement that runs `beast genome drift`. `beast mutate FILE --test-command CMD` changes one tracked file in small ways and reports which changes the tests miss; it restores the file after each. `beast compete --test-command CMD a.diff b.diff` tries each candidate diff in its own git worktree and ranks them by the test command and change size, without applying anything. `beast conflicts a.diff b.diff ...` applies diffs in order to a scratch copy of HEAD and reports which collide, with no tests run. `beast fingerprint <spec>` compares what two commands do on the same cases (exit code, stdout, stderr; timing is advisory), or a command against a recorded reference. `beast sbom [--licenses]` prints a CycloneDX 1.5 bill of materials from `Cargo.lock`. `beast debug <session>` explains how a stored session ended without asking a model. `beast intent <session>` lists the task and each follow-up as a numbered requirement and flags files the run changed that no instruction names. `beast lessons list --candidates` shows what a run recorded without an invariant, and `lessons promote` makes one reach later prompts.

`beast bench run <suite.toml>` runs a suite of local tasks in fresh temporary workspaces through the normal run path and records verified pass or fail, turns, tool calls and estimated cost as JSON; `beast bench compare a.json b.json` diffs two results of one suite, and `--ablate key=value` changes an allow-listed setting such as a budget limit. Suites in `bench/` are small and scripted: they are not SWE-bench or Terminal-Bench and produce no external score. `beast package` writes a reproducible tar.gz with the binary, an SBOM and `SHA256SUMS`, and `beast package --verify DIR` rechecks the hashes; nothing is signed. In a run, a model can call the `debug` tool to start an ELF program under `gdb -i dap`, set breakpoints, step, and read the stack and variables; it needs the exec capability, runs under the same confinement as `shell`, and has only been tried with gdb on Linux.

`beast code-search "<task>"` ranks indexed definitions against a task description by lexical word match, and prints why each one ranked where it did. It is not semantic search.

`beast tasks plan|run|status FILE` runs a TOML or JSON task graph (dependencies, priorities, a bounded queue) through the sub-agent machinery; it works only when the policy grants `spawn_agent` and `max_delegations` covers the tasks. `beast merge BASE OURS THEIRS [--verify --test-command CMD]` three-way merges two changes in a scratch worktree, using definition extents so edits to different functions merge and edits to the same one are reported as conflicts; with `--verify` it runs your command on the merged tree and calls it clean only if that passes. `beast watch [SESSION] [--plain|--json-lines]` follows a running session live from a read-only connection. `beast ask PROMPT [--image PATH] [--schema FILE]` sends one request, with workspace images and a JSON schema that is validated and repaired once (`beast run` takes the same two flags); `beast model route --needs-vision` lists the cards a request needs. `beast workers serve|register|list|remove|submit|jobs|cancel|apply` runs jobs on workers over TCP with a shared secret and no TLS (loopback by default; use an SSH or WireGuard tunnel across a network), and `beast compete --worker NAME` tests candidates on one. `beast ext keygen|sign|verify|trust|untrust|revoke|list|import` signs extension manifests and imports a `.mcp.json`; `[extensions] require_signature = true` makes the loaders refuse an unsigned manifest. `beast intent diff SESSION` compares two intent versions, `beast verify --session ID` judges a contract against a stored session's change, and a contract requirement `type = "intent"` rejects a run whose changes leave the paths the task names. A model can also call `pty` (a terminal session under the shell tool's exec rules) and `http_request` (GET and HEAD, refused unless `network` is allowed and the host is in `[policy] network_hosts`). Everything above was tested on one Linux machine, and provider adapters only against local servers.

`allow_mock = false` in `.beast/config.toml` turns the scripted mock provider off: a run whose provider is `mock` or that is scripted is refused, and the router never picks a mock card. The default is on, and a new workspace still names the `mock` provider until you set a real one. `beast init --provider openai --model <id> --disable-mock` writes a real provider and turns the mock off in one step.

`beast doctor` lists what this build can and cannot do. Unavailable items stay unavailable.

## Subscriptions

`beast subscriptions` lists the official CLIs. `beast connect <id>` connects one of them. The ids are `claude`, `codex`, `gemini`, and `cursor`.

BEAST spends the subscription by executing the official CLI:

| Id | Command | Sign-in |
| --- | --- | --- |
| `claude` | `claude -p --output-format stream-json --verbose --include-partial-messages --tools "" --strict-mcp-config --disable-slash-commands --safe-mode --system-prompt-file <file>`, prompt on stdin | `claude auth login` |
| `codex` | `codex exec --json --sandbox workspace-write` | `codex login` |
| `gemini` | `gemini -p` | Interactive `gemini`, with the Google account that holds Google AI Pro or Ultra. BEAST does not spawn a login. |
| `cursor` | `agent` or `cursor-agent`, only when that binary's `--help` documents `-p` or `--print` | `<binary> login`, only when help lists `login` |

Codex is started with `--sandbox workspace-write`. BEAST does not pass `danger-full-access`.

BEAST does not read `~/.claude`, `~/.codex/auth.json`, Gemini credential caches, or Cursor tokens, and it does not impersonate those clients. For the child process only, it removes the variables that switch the official CLI onto API billing and off the subscription: `ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN` for Claude, `OPENAI_API_KEY` and `CODEX_API_KEY` for Codex, and `GEMINI_API_KEY` and `GOOGLE_API_KEY` for Gemini.

Claude is driven by BEAST's loop and has no tools of its own, so every action it takes is a BEAST tool call under BEAST's policy. Codex, Gemini, and Cursor still run their own agents: those CLIs enforce their own permissions, outside BEAST's path jail. See `SECURITY.md` and `docs/adr/0005-official-subscription-clis.md`.

The OpenAI-compatible and Anthropic Messages calls above stay on the HTTP path. Those requests still read `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` from this process.

## Two ways in: terminal or desktop

Both drive the same engine and the same `.beast/` state in your workspace.

```bash
cargo build --release -p beast-cli -p beast-gui
scripts/install.sh            # beast and beast-gui into ~/.local/bin, plus an app-menu entry
beast run "fix the failing test"   # the terminal
beast app                          # the desktop window, on this folder
```

`beast app` starts `beast-gui` (found beside `beast`, then on `PATH`) and the window runs this same `beast`. With no display it exits 1 and tells you to use the terminal commands. The app lists every feature as a tool in its sidebar, and the terminal has the same ones through `beast --help`.

## macOS app

`apps/macos` is a native SwiftUI app. It does not use a web view. On a Mac, `apps/macos/build-app.sh` builds it. Linux cannot compile it. The checks recorded for this tree have not compiled or launched it, and they have not produced a `.app`.

## Linux app

A native Linux window (egui, no web view) for the local `beast` CLI is in `crates/gui`. Build: `cargo build --release -p beast-gui -p beast-cli`, then `BEAST_BIN=target/release/beast target/release/beast-gui [WORKSPACE]`. It lists subscriptions, runs `beast connect` and `beast run`, and lists and follows sessions read-only; it reads no tokens and does not use the network. It needs an OpenGL driver and, on X11, `libxkbcommon-x11`. It was run only under Xvfb with software GL; `apps/linux/README.md` lists what is untested.

## Layout

| Crate | Role |
| --- | --- |
| `beast-kernel` | Types, permissions, budgets, redaction, evidence |
| `beast-store` | SQLite sessions, hash-chained events, checkpoints |
| `beast-provider` | Scripted provider, OpenAI chat SSE, Anthropic Messages SSE, router |
| `beast-tools` | Files, shell, patch, search, git read, HTTP, compose |
| `beast-context` | Context compiler, compaction, invalidation |
| `beast-filters` | Output filters that keep failures and the exit status |
| `beast-verify` | Contracts, baselines, test-weakening checks, verdicts |
| `beast-index` | Regex symbol index and crate-boundary check |
| `beast-runtime` | One-agent loop, workers, doctor, benchmark |
| `beast-tui` | Mission-control text and one Ratatui frame |
| `beast-cli` | `beast` binary |

## Verification

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
```

A green test run is evidence about this workspace. It is not a formal proof and it is not a claim of parity with another harness.

## Workspace extensions

The run loop reads these files from `.beast/` once at the start of each run. File tools cannot write under `.beast/`, and a shell command that changes these files has the change undone.

| File | Effect |
| --- | --- |
| `hooks.toml` | `[[hook]]` entries named `pre_tool` run before each tool call and refuse it on a non-zero exit. `post_tool` entries run after it. `program` is one file name on `PATH`, with `args` as a list. The hook sees `BEAST_TOOL`, `BEAST_TOOL_PATH`, and a redacted `BEAST_TOOL_COMMAND`, and never file contents |
| `filters/*.toml` | Filter packs applied to shell output. They shorten text and never change the exit code |
| `models.toml` | `[[models]]` cards that replace or add to the built-in registry for `plan`, `model route`, and the run loop's cost estimate, transcript budget, and reply cap (`max_output_tokens`, see the example below) |
| `config.toml` | `filesystem_sandbox = true` runs shell calls in bubblewrap with `.beast/` read-only. `max_escalations = N` (with `model = "auto"`) continues a run the contract rejected on the next stronger model, up to N times, within the original budget. `model = "auto"` lets the router pick the run's model from the configured provider's cards and move to the next one on a provider error. `[policy]` with `allow = [...]` and `deny = [...]` adds or removes capabilities such as `network` for runs in this workspace. Sub-agents need `allow = ["spawn_agent"]` and `[budget] max_delegations` above 0 (the most sub-agents a whole run may start, counted again from its events on `beast resume`); `[agents] max_parallel` (default 2) bounds how many children of one turn run at once; `[agents.roles.reviewer]` sets a role's `model`, `max_requests`, and `max_tokens`; a child otherwise gets the model its parent was routed to, so it escalates after a rejected contract only if its role has `model = "auto"`. `beast agents` shows the roles and what ran |

```toml
# .beast/hooks.toml
[[hook]]
name = "pre_tool"
program = "git"
args = ["diff", "--quiet", "--", "Cargo.lock"]
```

A `models.toml` card for a Claude model, with the limits and prices the vendor's [models overview](https://platform.claude.com/docs/en/models/overview) lists for `claude-sonnet-5-5` (read 2026-12-08; BEAST has not probed them, so `verified_limits` stays false). Prices are micros of a dollar per million tokens: $2 is `2000000`.

```toml
# .beast/models.toml
[[models]]
id = "claude-sonnet-5-5"
provider = "anthropic"
context_window = 1000000
max_output_tokens = 128000
input_cost_per_mtok_micros = 2000000
output_cost_per_mtok_micros = 10000000
supports_tools = true
supports_streaming = true
local = false
tier = "standard"
verified_limits = false
```

The same page lists `claude-opus-5-5` ($4 in, $20 out), `claude-fable-5-2` ($8 in, $40 out) and `claude-haiku-5-5` (from $0.10 in, from $0.50 out), each with a 1M-token window and 128K max output. `max_output_tokens` only lowers the configured `max_output_tokens`; it never raises it.

## License

MIT OR Apache-2.0. See `LICENSE`.
