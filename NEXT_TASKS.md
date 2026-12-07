# Next tasks

1. Run the CLI test and the full workspace suite after any doc-only change only if code also changed. Code changes need `cargo test` and clippy.
2. Wire `beast mission` to the interactive `draw_mission` loop on a real terminal. The key handler is tested; a tty session is not.
3. MCP `tools/call` is in `crates/runtime/src/mcp.rs`. Next is an MCP server, still with the same permission check.
4. Replace the `unshare` probe with a real filesystem and network sandbox where the OS provides one, and keep fail-closed when it does not.
5. Add Tree-sitter for Rust first, and keep regex hits labeled separately.
6. Record a provider fixture from the public protocol docs for any preset before marking `verified_limits`.
7. Experiment worktrees exist. Next is refusing to accept a result when `base_still_matches` is false.
8. Add a holdout directory that `apply_improvement` already rejects, plus a test that a candidate change cannot edit the scorer.
9. Leave the subscription adapters at Implemented until a machine with the official CLIs, already signed in, has exercised `beast subscriptions` and `beast connect <id>`. A missing binary is not a pass, and the row stays short of Verified until that run exists.
10. Leave the macOS app at Implemented until `apps/macos/build-app.sh` has been run on a Mac and the app has been launched. Linux cannot compile the SwiftUI sources. Do not record a `.app` from a Linux tree.

Do not start a swarm, a vector database, or a Kubernetes runner for these tasks.
