# Next tasks

1. Run the CLI test and the full workspace suite after any doc-only change only if code also changed. Code changes need `cargo test` and clippy.
2. The mission loop is tested with injected events. A person at a terminal has not used `--interactive`.
3. `beast mcp` serves JSON-RPC on stdin. Next would be resources and prompts, still denied unless the policy allows them.
4. Bubblewrap 0.9.0 ran `run_sandboxed` and left the host parent untouched. Landlock is still absent; do not add it if the only API is `unsafe`.
5. Tree-sitter covers Rust, Python, TypeScript, TSX, and Go. Full-text search is still absent. Do not add Tantivy unless a test shows a query the symbol index cannot answer.
6. Gemini, Bedrock, and Hugging Face fixtures parse. Do not set `implemented` or `verified_limits` until a live probe records the window and price.
7. `commit_experiment_result` stores a summary only after `accept_experiment` accepts the revision. The normal `run` loop does not create a worktree by itself.
8. `apply_improvement` uses `self_improvement_block_reason`, including scorer paths. `verify` also rejects those diffs. Specification mining does not turn a failing contract into a pass.
9. Leave the subscription adapters at Implemented until a machine with the official CLIs, already signed in, has exercised `beast subscriptions` and `beast connect <id>`. A missing binary is not a pass, and the row stays short of Verified until that run exists.
10. Leave the macOS app at Implemented until `apps/macos/build-app.sh` has been run on a Mac and the app has been launched. Linux cannot compile the SwiftUI sources. Do not record a `.app` from a Linux tree.

Do not start a swarm, a vector database, or a Kubernetes runner for these tasks.
