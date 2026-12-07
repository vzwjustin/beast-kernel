# Next tasks

1. Run the CLI test and the full workspace suite after any doc-only change only if code also changed. Code changes need `cargo test` and clippy.
2. `beast mission --interactive` exited 0 on a pseudoterminal after `q`. A person has not sat at that session.
3. MCP resources and prompts are served and do not grant tools. A resource URI with `..` or `file://` is denied.
4. Bubblewrap confines a command, and `beast-landlock-probe` enforced a write ruleset in a child. `doctor` does not call `restrict_self`.
5. `search_content` finds lines the symbol index misses. Do not add Tantivy unless a test shows a query that scan cannot answer.
6. Localhost fetches parse Gemini, Bedrock, and Hugging Face fixtures. Do not set `implemented` or `verified_limits` until a live probe records the window and price. `parse_limit_snapshot` cannot mark a row live.
7. `beast experiment commit` and `run_checked_experiment` store a summary only after the base revision still matches. The normal `run` loop does not create a worktree by itself.
8. `apply_improvement` uses `self_improvement_block_reason`. A counterfactual class of `not_a_fix` does not verify the contract. `eval_gate` does not emit a SWE-bench or Terminal-Bench score.
9. Leave the subscription adapters at Implemented until a machine with the official CLIs, already signed in, has exercised `beast subscriptions` and `beast connect <id>`. A missing binary is not a pass, and the row stays short of Verified until that run exists.
10. Leave the macOS app at Implemented until `apps/macos/build-app.sh` has been run on a Mac and the app has been launched. Linux cannot compile the SwiftUI sources. Do not record a `.app` from a Linux tree.
11. `beast resume` has no lock. Add a session lease with a heartbeat so a session that is live in another process is refused, and test it with two processes.
12. Store the contract with the session so `beast resume` verifies without `--contract`. A resumed session must not be able to swap in a weaker contract. Compare the stored hash.
13. Resume was exercised with the scripted provider only. Run it against the local OpenAI and Anthropic SSE fixtures to confirm both wire formats accept the rebuilt tool-call history.
14. Tests need `bwrap` on PATH. On Ubuntu that is `apt-get install bubblewrap`.

Do not start a swarm, a vector database, or a Kubernetes runner for these tasks.
