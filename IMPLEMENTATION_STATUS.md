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
| Mission event loop | Verified | The loop takes the next event from the caller. `q` ends it. A non-key event does not. A human terminal was not attached |
| Event timeline pane | Verified | `draw_timeline` against TestBackend. It renders recorded events only |
| Experiment git worktrees | Verified | `worktree.rs`. Detached worktree under `.beast/worktrees`. Name jail tested |
| Experiment base gate | Verified | `commit_experiment_result` stores an `experiment_result` event only when `accept_experiment` accepts the revision. A moved base leaves no summary in the session |
| Docker, journalctl, go test, terraform, kubectl, gradle, pip, maven, and cmake filters | Verified | filter tests. A drop-all rule cannot erase `panic` or `FAILED` or change the exit code |
| Local status page | Verified | `status_body` for `/api/doctor` contains `sqlite`. No browser was opened and the test does not bind a port |
| Tree-sitter index | Verified | Rust, Python, TypeScript, TSX, and Go symbols are `ParserKind::TreeSitter` when a tree is returned. A missing tree stays `ParserKind::Line`. Imports stay inferred. Full-text search is unimplemented |
| LSP, DAP, rr, perf, eBPF | Unimplemented | |
| ACP session handler | Implemented | `handle_acp_request` covers initialize, session/new, session/prompt, and session/cancel. A prompt cannot change the policy. This is not a full ACP client |
| MCP server handler | Verified | `beast mcp` speaks JSON-RPC on stdin. A denied `tools/call` does not run the handler. No TCP listener |
| SSH worker lease | Verified | `plan_ssh_worker` refuses a moved revision and does not spawn. A later revision mismatch classifies as `rejected`. No remote fleet |
| SWE-bench and harness-versus-harness eval | Unimplemented | filter microbenchmark only |
| Formal verification | Unimplemented | certificates say they are empirical |
| Filesystem sandbox | Verified | Missing `bwrap` still refuses to run the command. With bubblewrap 0.9.0, `run_sandboxed` created `inside.txt` in the work directory and the host parent sibling was absent |
| Hypothesis ledger | Verified | in-memory ledger. Rejected hypotheses are omitted from `for_prompt` |
| Skill loader | Verified | TOML skills. `write_policy` is rejected. Default policy grants `read_file` and not `network`. Instructions are not executed |
| Semantic watchpoints | Verified | A changed `path@hash` drops that hypothesis from `for_prompt`. A different path stays |
| Lessons by signature | Verified | exact `signature` column match. Loose `relevant_lessons` is unchanged |
| Imported lessons | Verified | `import_lessons` copies rows and does not change session status |
| Provider protocol fixtures | Verified | OpenAI, Anthropic, Gemini, Bedrock, and Hugging Face fixtures parse `Hello`. Gemini, Bedrock, and Hugging Face stay `implemented == false`. Remote builtin cards keep `verified_limits` false |
| Protected diff gate | Verified | `verify` rejects a diff that touches holdout, protected contracts, security, or scorer paths |
| Specification mining | Verified | `mine_assertions` finds `assert_eq!` and `assert!`. A mined line does not make a failing contract verified |
| Policy-checked hooks | Verified | A hook without Exec is not spawned. `sh`, `bash`, and `bwrap` are refused |
