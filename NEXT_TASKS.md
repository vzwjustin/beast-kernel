# Next tasks

1. Run the CLI test and the full workspace suite after any doc-only change only if code also changed. Code changes need `cargo test` and clippy.
2. `beast mission --keys` replays the TUI loop. Next is a live terminal session; `--interactive` already refuses when stdin is not a terminal.
3. `handle_mcp_request` is the MCP server handler. Next is a stdio process command that uses it, still with the same permission check.
4. `run_sandboxed` fails closed when `bwrap` is missing. Next is a successful bubblewrap run on a machine where `bwrap` exists, including a check that the workspace parent is not writable.
5. Rust Tree-sitter is in. Next is Tree-sitter for Python, then TypeScript and Go. Keep line-parser hits labeled `ParserKind::Line`.
6. OpenAI and Anthropic fixtures parse. Do not set `verified_limits` on remote cards until a live probe records the window and price.
7. `accept_experiment` refuses a moved base. Next is calling it from the runtime before a result can be stored.
8. `apply_improvement` uses `self_improvement_block_reason`, including scorer paths. `verify` also rejects those diffs.
9. Leave the subscription adapters at Implemented until a machine with the official CLIs, already signed in, has exercised `beast subscriptions` and `beast connect <id>`. A missing binary is not a pass, and the row stays short of Verified until that run exists.
10. Leave the macOS app at Implemented until `apps/macos/build-app.sh` has been run on a Mac and the app has been launched. Linux cannot compile the SwiftUI sources. Do not record a `.app` from a Linux tree.

Do not start a swarm, a vector database, or a Kubernetes runner for these tasks.
