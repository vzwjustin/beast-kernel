# Next tasks

1. Run the CLI test and the full workspace suite after any doc-only change only if code also changed. Code changes need `cargo test` and clippy.
2. Add an interactive Ratatui loop that reads `Cockpit` and does not invent progress.
3. Implement MCP `tools/call` by mapping each remote tool through `authorize` before it runs. Discovery stays non-granting.
4. Replace the `unshare` probe with a real filesystem and network sandbox where the OS provides one, and keep fail-closed when it does not.
5. Add Tree-sitter for Rust first, and keep regex hits labeled separately.
6. Record a provider fixture from the public protocol docs for any preset before marking `verified_limits`.
7. Point isolated experiments at `git worktree` and recheck the base revision before a result can be accepted.
8. Add a holdout directory that `apply_improvement` already rejects, plus a test that a candidate change cannot edit the scorer.
9. Leave the subscription adapters at Implemented until a machine with the official CLIs, already signed in, has exercised `beast subscriptions` and `beast connect <id>`. A missing binary is not a pass, and the row stays short of Verified until that run exists.
10. Leave the macOS app at Implemented until `apps/macos/build-app.sh` has been run on a Mac and the app has been launched. Linux cannot compile the SwiftUI sources. Do not record a `.app` from a Linux tree.

Do not start a swarm, a vector database, or a Kubernetes runner for these tasks.
