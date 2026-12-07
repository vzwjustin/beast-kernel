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
11. The session lease was tested with two connections in one process. Race two `beast` processes on one session and record the result.
12. `baseline_failures`, `current_failures`, and `diff` are not stored with the session. A resume verifies the contract without them unless the caller passes them again.
13. The Anthropic adapter drops thinking blocks and sends `max_tokens` 1024. Read the current Messages API documentation, then keep thinking blocks in the transcript and take `max_tokens` from the model card. Loopback fixtures cannot show whether the live API accepts a request.
14. Tests need `bwrap` on PATH. On Ubuntu that is `apt-get install bubblewrap`.
15. `IMPLEMENTATION_STATUS.md` has a coverage table for the original brief. Pick the next item from it. The cheapest real gains are: use the hypothesis ledger and router escalation in the run loop, derive the transcript budget from the model card, and add `beast test` and `beast review` on top of `verify`.
16. Ten public functions still have no caller. `KNOWN_ISSUES.md` names them. Delete the one-line helpers if nothing needs them. The `hypothesis` tool was driven by the scripted provider only: run it against a real model and record whether the model uses it.
17. Hooks see the tool name and not its arguments. Decide how a hook can see a path or a command without receiving file contents, then add it.
18. Make the run loop read `.beast/models.toml` for cost and context window, and derive `transcript_token_budget` from the card.
19. Race two live runs in one workspace on one file and record whether the claim refuses the second write.

Do not start a swarm, a vector database, or a Kubernetes runner for these tasks.
