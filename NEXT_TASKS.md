# Next tasks

1. Run the CLI test and the full workspace suite after any doc-only change only if code also changed. Code changes need `cargo test` and clippy.
2. `beast mission --interactive` exited 0 on a pseudoterminal after `q`. A person has not sat at that session.
3. MCP resources and prompts are served and do not grant tools. A resource URI with `..` or `file://` is denied.
4. Bubblewrap confines a command, and `beast-landlock-probe` enforced a write ruleset in a child. `doctor` does not call `restrict_self`.
5. `search_content` finds lines the symbol index misses. Do not add Tantivy unless a test shows a query that scan cannot answer.
6. Localhost fetches parse Gemini, Bedrock, and Hugging Face fixtures. Do not set `implemented` or `verified_limits` until a live probe records the window and price. `parse_limit_snapshot` cannot mark a row live.
7. `beast experiment commit` and `run_checked_experiment` store a summary only after the base revision still matches. The normal `run` loop does not create a worktree by itself.
8. `apply_improvement` uses `self_improvement_block_reason`. A counterfactual class of `not_a_fix` does not verify the contract. `eval_gate` does not emit a SWE-bench or Terminal-Bench score.
9. `beast run --provider claude` answered one live prompt on 2026-12-07 in a cloud container, and could not write a file because `claude -p` refused the unapproved write. The owner decided subscription runs stay read-only; do not pass Claude Code a permission mode without a new decision. Leave the subscription adapters at Implemented until a machine with the official CLIs, already signed in, has exercised `beast subscriptions` and `beast connect <id>`. A missing binary is not a pass, and the row stays short of Verified until that run exists.
10. Leave the macOS app at Implemented until `apps/macos/build-app.sh` has been run on a Mac and the app has been launched. Linux cannot compile the SwiftUI sources. Do not record a `.app` from a Linux tree.
11. The Anthropic adapter drops thinking blocks. `max_tokens` now comes from `max_output_tokens` in the config. Read the current Messages API documentation, then keep thinking blocks in the transcript and add an output limit to the model card. Loopback fixtures cannot show whether the live API accepts a request.
12. Tests need `bwrap` on PATH. On Ubuntu that is `apt-get install bubblewrap`.
13. `IMPLEMENTATION_STATUS.md` has a coverage table for the original brief. Pick the next item from it. The router now picks the model and fails over within one provider when `model = "auto"` is set, which is the opt-in. Still open: escalating to a stronger model when a contract check fails, and routing across providers. Next after that: the `compose` tool hides nested calls from hooks and file claims. Sub-agents of one turn run in parallel up to `max_parallel`, at depth one; next for them is a task graph with dependencies, and a test for losing the lease in the middle of a batch.
14. The `hypothesis` tool was driven by the scripted provider only. Run it against a real model and record whether the model uses it. This needs an API key and permission to spend on it.
15. Decide whether a model card may carry a `base_url`. It would let `.beast/models.toml` select the endpoint, and it would also let a shell call that edits that file redirect where the API key is sent. `.beast/config.toml` has the same exposure today unless `filesystem_sandbox = true`. Do not add it without that decision.
16. Each tool now has a real JSON schema. Send one request to a live provider to confirm the schemas are accepted. This needs an API key and permission to spend on it.
17. Without the filesystem sandbox a shell write to a file another session holds is only recorded afterwards. Decide whether the sandbox becomes the default; `bwrap` would then be required for every shell call.

Do not start a swarm, a vector database, or a Kubernetes runner for these tasks.
