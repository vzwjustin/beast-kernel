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
./target/release/beast mission --session <id>
./target/release/beast serve --bind 127.0.0.1:47321
./target/release/beast subscriptions
./target/release/beast connect <id>
```

`beast run` without `--script` calls an OpenAI-compatible or Anthropic Messages endpoint. Set `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`, or pass `--provider`, `--model`, and `--base-url`. The key is read from the environment and is not written into the session log.

`beast resume <session-id>` continues a stored session in place. It rebuilds the conversation from the event log and calls the model again. The contract the session started with is used again, and a different `--contract` is refused. A session that another run still holds is refused. A tool call that was cut off is reported to the model as unknown and is not run a second time. A verified session is refused. `beast session show <id>` prints a session without running it.

`beast chat` reads one message per line and keeps one session going. `beast resume <id> --message "..."` sends one follow-up. `beast plan --task "..."` shows the profile, tools, budget, and contract a task would run under, without calling a model.

`beast tokens`, `inspect`, `compare`, `memory`, `tasks`, `compact`, and `skills` read stored state and change nothing.

`beast doctor` lists what this build can and cannot do. Unavailable items stay unavailable.

## Subscriptions

`beast subscriptions` lists the official CLIs. `beast connect <id>` connects one of them. The ids are `claude`, `codex`, `gemini`, and `cursor`.

BEAST spends the subscription by executing the official CLI:

| Id | Command | Sign-in |
| --- | --- | --- |
| `claude` | `claude -p --output-format json` | `claude auth login` |
| `codex` | `codex exec --json --sandbox workspace-write` | `codex login` |
| `gemini` | `gemini -p` | Interactive `gemini`, with the Google account that holds Google AI Pro or Ultra. BEAST does not spawn a login. |
| `cursor` | `agent` or `cursor-agent`, only when that binary's `--help` documents `-p` or `--print` | `<binary> login`, only when help lists `login` |

Codex is started with `--sandbox workspace-write`. BEAST does not pass `danger-full-access`.

BEAST does not read `~/.claude`, `~/.codex/auth.json`, Gemini credential caches, or Cursor tokens, and it does not impersonate those clients. For the child process only, it removes the variables that switch the official CLI onto API billing and off the subscription: `ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN` for Claude, `OPENAI_API_KEY` and `CODEX_API_KEY` for Codex, and `GEMINI_API_KEY` and `GOOGLE_API_KEY` for Gemini.

The official CLI enforces its own permissions. That enforcement is outside BEAST's path jail. See `SECURITY.md` and `docs/adr/0005-official-subscription-clis.md`.

The OpenAI-compatible and Anthropic Messages calls above stay on the HTTP path. Those requests still read `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` from this process.

## macOS app

`apps/macos` is a native SwiftUI app. It does not use a web view. On a Mac, `apps/macos/build-app.sh` builds it. Linux cannot compile it. The checks recorded for this tree have not compiled or launched it, and they have not produced a `.app`.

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

The run loop reads these files from `.beast/` once at the start of each run. File tools cannot write under `.beast/`.

| File | Effect |
| --- | --- |
| `hooks.toml` | `[[hook]]` entries named `pre_tool` run before each tool call and refuse it on a non-zero exit. `post_tool` entries run after it. `program` is one file name on `PATH`, with `args` as a list. The hook sees `BEAST_TOOL`, `BEAST_TOOL_PATH`, and a redacted `BEAST_TOOL_COMMAND`, and never file contents |
| `filters/*.toml` | Filter packs applied to shell output. They shorten text and never change the exit code |
| `models.toml` | `[[models]]` cards that replace or add to the built-in registry for `plan`, `model route`, and the run loop's cost estimate and transcript budget |
| `config.toml` | `filesystem_sandbox = true` runs shell calls in bubblewrap with `.beast/` read-only |

```toml
# .beast/hooks.toml
[[hook]]
name = "pre_tool"
program = "git"
args = ["diff", "--quiet", "--", "Cargo.lock"]
```

## License

MIT OR Apache-2.0. See `LICENSE`.
