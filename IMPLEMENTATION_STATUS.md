# Implementation status

Updated after the workspace tests and `cargo clippy --all-targets -- -D warnings` passed on this tree. "Verified" means a test in this repository exercises the behavior. It does not mean the behavior is proven for every input. The subscription CLI row and the macOS app are Implemented from the contract and the source. Neither is Verified: this environment has not run a logged-in official CLI, and it has not compiled or launched the app.

| Capability | State | Evidence |
| --- | --- | --- |
| Kernel types, budgets, redaction | Verified | `beast-kernel` tests |
| Path jail and default deny list | Verified | kernel and tools tests |
| SQLite event hash chain | Verified | `chain_roundtrip_and_tamper_detection` |
| Checkpoints of file bytes | Verified | store and acceptance tests |
| Scripted provider | Verified | provider and acceptance tests |
| OpenAI chat SSE tool calls | Verified | local TCP fixture, not api.openai.com |
| Anthropic Messages SSE | Verified | local TCP fixture |
| OpenAI-compatible presets | Implemented | presets share the OpenAI parser; limits unverified |
| Gemini, Bedrock, Hugging Face native adapters | Unimplemented | native HTTP; `doctor` reports them unavailable. Subscription `gemini -p` is a separate row |
| Claude, Codex, Gemini, and Cursor subscription CLIs | Implemented | contract in `docs/adr/0005-official-subscription-clis.md`. Not run against a logged-in CLI in this tree |
| macOS SwiftUI app | Implemented | source at `apps/macos`, built on a Mac with `apps/macos/build-app.sh`. Not compiled or launched. Linux cannot compile it. No `.app` is claimed |
| Router, no parallel premium | Verified | route tests; `parallel_premium` stays false |
| Files, patch, search, git read | Verified | tools tests |
| Shell with unshare or fail-closed | Verified | tools and acceptance tests accept either outcome |
| HTTP deny without Network | Verified | tools and acceptance tests |
| Compose cannot escape the jail | Verified | tools and acceptance tests |
| Context compiler and compaction | Verified | context tests and model-switch acceptance test |
| Stale memory invalidation | Verified | context tests |
| Token filters | Verified | filter tests; benchmark preserves exit 101 |
| Contracts and verdicts | Verified | verify tests |
| Baseline versus new failures | Verified | verify tests |
| Test weakening detection | Verified | verify tests |
| Evidence certificates | Verified | acceptance path saves a certificate whose hash matches the body |
| One-agent fast path | Verified | lightweight delegation ceiling and CLI test |
| Stagnation detector | Verified | acceptance test; stress signatures get a higher threshold |
| Local worker subprocess | Verified | failure does not mark the session verified |
| Concurrent claims | Verified | acceptance test |
| MCP tools/list without grants | Verified | acceptance test |
| MCP tools/call | Verified | `mcp.rs` tests. A denied call is not written. Tool text cannot change the policy. Fake server only |
| Self-improvement path lock | Verified | `self_improvement_block_reason` plus acceptance. `security/`, `eval/holdout`, `contracts/protected`, and `scorer` paths are refused |
| Architecture boundary check | Implemented | `beast contracts` reads `.beast/architecture.toml` |
| CLI command set in `main.rs` | Implemented | CLI integration test covers doctor, init, run. `subscriptions` and `connect` are the subscription row |
| Mission-control text and one Ratatui frame | Verified | TUI tests |
| Interactive TUI key loop | Verified | `handle_key` and `draw_mission` against TestBackend. No live terminal was attached |
| `beast mission --keys` | Verified | CLI replay through `handle_key` and `draw_mission`. `--interactive` exits when stdin is not a terminal |
| Event timeline pane | Verified | `draw_timeline` against TestBackend. It renders recorded events only |
| Experiment git worktrees | Verified | `worktree.rs`. Detached worktree under `.beast/worktrees`. Name jail tested |
| Experiment base gate | Verified | `accept_experiment` returns `base revision moved` and does not return the summary |
| Docker, journalctl, go test, terraform, kubectl, and gradle filters | Verified | filter tests. A drop-all rule cannot erase `panic` or `FAILED` or change the exit code |
| Local status page | Implemented | `beast serve`; no browser test in CI |
| Rust Tree-sitter index | Verified | Rust symbols are `ParserKind::TreeSitter`. Python, TypeScript, and Go stay on the line parser. Imports stay inferred. Full-text search is unimplemented |
| LSP, DAP, rr, perf, eBPF | Unimplemented | |
| ACP | Unimplemented | |
| MCP server handler | Verified | `handle_mcp_request`. A denied `tools/call` does not run the handler. No TCP listener |
| Remote workers | Unimplemented | local supervise only |
| SWE-bench and harness-versus-harness eval | Unimplemented | filter microbenchmark only |
| Formal verification | Unimplemented | certificates say they are empirical |
| Filesystem sandbox fail-closed | Verified | `run_sandboxed` returns `filesystem sandbox unavailable` when the named binary is missing and does not run the command. `bwrap` is not installed here, so a real confinement run is not recorded |
| Hypothesis ledger | Verified | in-memory ledger. Rejected hypotheses are omitted from `for_prompt` |
| Lessons by signature | Verified | exact `signature` column match. Loose `relevant_lessons` is unchanged |
| Provider protocol fixtures | Verified | OpenAI and Anthropic SSE fixtures parse `Hello`. Remote builtin cards keep `verified_limits` false |
| Protected diff gate | Verified | `verify` rejects a diff that touches holdout, protected contracts, security, or scorer paths |
