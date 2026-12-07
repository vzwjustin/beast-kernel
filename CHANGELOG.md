# Changelog

## Unreleased

- Subscription spend through the official CLIs, under the contract in `docs/adr/0005-official-subscription-clis.md`. Commands: `beast subscriptions` and `beast connect <id>` for `claude`, `codex`, `gemini`, and `cursor`.
- Child-only removal of the API-key variables that move Claude, Codex, and Gemini onto API billing: `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `OPENAI_API_KEY`, `CODEX_API_KEY`, `GEMINI_API_KEY`, and `GOOGLE_API_KEY`.
- SwiftUI source for a native macOS app at `apps/macos`, built on a Mac with `apps/macos/build-app.sh`. It has not been compiled or launched in this environment. Linux cannot compile it. No `.app` is claimed.

## 0.1.0

First working slice.

- Cargo workspace, edition 2021, stable toolchain.
- Permission checks, path jail, budgets, secret redaction.
- SQLite event chain, checkpoints, session fork and export.
- Scripted provider plus OpenAI chat and Anthropic Messages streaming.
- Router with a single-model choice per profile. Parallel premium models are not launched.
- Filesystem, shell, patch, search, git read, HTTP, and compose tools.
- Context compiler, compaction, invalidation, and a linter for contradictions.
- Declarative token filters and built-in packs.
- Contracts, baseline versus new failures, test-weakening detection, evidence certificates.
- One-agent runtime, local worker subprocess, stagnation detector, architecture boundary check.
- CLI, one-shot mission-control view, and a local status page.
- Acceptance tests for the behaviors listed in `TESTING.md`.

Also in this tree:

- MCP `tools/call` is refused before it is written when policy denies the tool. A tool result cannot change the policy.
- The TUI has a key loop: q, j/k, tab. Tests drive it without a terminal.
- Experiment checkouts use `git worktree add --detach` under `.beast/worktrees`.
- Filter packs for docker, journalctl, and go test. A filter still cannot hide `panic` or `FAILED`, or change the exit code.

Also in this tree, from the twelve-agent pass:

- `beast mission --keys` replays the mission-control keys and draws a frame. `--interactive` stops when stdin is not a terminal.
- `handle_mcp_request` answers initialize, tools/list, and tools/call. A denied call does not run the tool.
- `run_sandboxed` does not fall back to a plain shell when the filesystem sandbox binary is missing.
- `accept_experiment` refuses a result when the primary checkout has moved.
- Rust symbols are parsed with Tree-sitter. Other languages stay on the line parser.
- OpenAI and Anthropic stream fixtures parse. Remote model cards stay unverified.
- Self-improvement cannot write holdout, security, protected contracts, or scorer paths. Verification rejects a diff that touches them.
- Hypothesis ledger, exact lesson lookup, an event timeline, and terraform, kubectl, and gradle filter packs.

Not in this version: a live `bwrap` confinement run, full-text search, LSP, ACP, remote workers, SWE-bench, and a formal verifier.
