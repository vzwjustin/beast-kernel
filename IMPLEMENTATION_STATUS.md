# Implementation status

Updated after the workspace tests and `cargo clippy --all-targets -- -D warnings` passed on this tree. "Verified" means a test in this repository exercises the behavior. It does not mean the behavior is proven for every input. The subscription CLI row and the macOS app are Implemented from the contract and the source. Neither is Verified: this environment has not run a logged-in official CLI, and it has not compiled or launched the app.

| Capability | State | Evidence |
| --- | --- | --- |
| Kernel types, budgets, redaction | Verified | `beast-kernel` tests |
| Path jail and default deny list | Verified | kernel and tools tests |
| SQLite event hash chain | Verified | `chain_roundtrip_and_tamper_detection` |
| Checkpoints of file bytes | Verified | store and acceptance tests |
| Session resume | Verified | `beast resume <id>` and `App::resume` rebuild the transcript from recorded events and call the model again in the same session. A tool call with no recorded result is answered as unknown and is not run again. Request and tool-call counts carry over. A verified session, another workspace, a broken hash chain, and a session recorded without its transcript are refused. A session recorded by the mock provider was resumed against loopback OpenAI and Anthropic fixtures, and the captured request bodies held the recorded call and result. No live API was called |
| Session lease | Verified | A run or resume holds a 60 second lease and extends it every 20 seconds while it waits on the model or a tool. A second SQLite connection is refused while the lease is live and takes over at the deadline. A refused resume writes no event. Tested with two connections in one process, not two processes |
| Contract bound to a session | Verified | `contract_bound` stores the contract and its SHA-256 in the hash chain. Resume reuses it. A contract with a different hash is refused. A session started without a contract is bound to the first one supplied |
| Scripted provider | Verified | provider and acceptance tests |
| OpenAI chat SSE tool calls | Verified | local TCP fixture, not api.openai.com |
| Anthropic Messages SSE | Verified | local TCP fixture, not api.anthropic.com. Request history carries `tool_use` and `tool_result` blocks, and the results of one assistant turn share one user turn |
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
| Architecture boundary check | Verified | acceptance test: `app` depending on `kernel` is reported; a serde dependency is not |
| CLI command set in `main.rs` | Implemented | CLI integration test covers doctor, init, run. `subscriptions` and `connect` are the subscription row |
| Mission-control text and one Ratatui frame | Verified | TUI tests |
| Interactive TUI key loop | Verified | `handle_key` and `draw_mission` against TestBackend. `/` filters recorded events. No live terminal was attached |
| `beast mission --keys` | Verified | CLI replay through `handle_key` and `draw_mission`. `--interactive` exits when stdin is not a terminal |
| Mission event loop | Verified | Injected events, and a pseudoterminal session where `q` made `beast mission --interactive` exit 0. A person has not used that session |
| Event timeline pane | Verified | `draw_timeline` against TestBackend. It renders recorded events only |
| Experiment git worktrees | Verified | `worktree.rs`. Detached worktree under `.beast/worktrees`. Name jail tested |
| Experiment base gate | Verified | `commit_experiment_result` stores an `experiment_result` event only when `accept_experiment` accepts the revision. A moved base leaves no summary in the session |
| Docker, journalctl, go test, terraform, kubectl, gradle, pip, maven, and cmake filters | Verified | filter tests. A drop-all rule cannot erase `panic` or `FAILED` or change the exit code |
| Local status page | Verified | `status_body` for `/api/doctor` contains `sqlite`. No browser was opened and the test does not bind a port |
| Tree-sitter index | Verified | Rust, Python, TypeScript, TSX, and Go symbols are `ParserKind::TreeSitter` when a tree is returned. A missing tree stays `ParserKind::Line`. Imports stay inferred |
| Content search | Verified | `search_content` finds a comment line the symbol index does not. Symlinked directories outside the root are not read. Not Tantivy |
| LSP document symbols | Verified | `handle_lsp_request` and `beast lsp` return indexed symbols, a definition location, file-level inferred references, and `workspace/symbol` hits from the index. Hover returns the indexed name and kind on that line and does not invent documentation. Completion and diagnostics are refused. No editor was attached |
| DAP | Verified | `beast dap` and `handle_dap_request`. Breakpoints, exception breakpoints, breakpoint locations, launch, attach, threads, stack, scopes, next, continue, evaluate, variables, stepIn, stepOut, pause, terminate, disconnect, and restart are unsupported and do not spawn |
| perf and rr | Unimplemented | `optional_tool_available` is false here. No profile or recording was captured |
| eBPF | Unimplemented | no probe is wired |
| ACP session handler | Verified | initialize, session/new, session/prompt, and session/cancel. `authenticate` does not echo a secret. `fs/readTextFile` does not read the file. Network permission is denied. This is not a full ACP client |
| MCP server handler | Verified | `beast mcp` speaks JSON-RPC on stdin. Resources and prompts do not call the tool handler. A denied `tools/call` does not run. No TCP listener |
| SSH worker lease | Verified | `supervise_ssh_workers` spawns at most four commands. A moved revision is not spawned. No fleet |
| SWE-bench and Terminal-Bench | Unimplemented | `eval_gate` returns `dataset license and version are not recorded` and does not produce a score. A local `true` command is not an official score |
| Formal verification | Unimplemented | certificates say they are empirical |
| Filesystem sandbox | Verified | Missing `bwrap` still refuses to run the command. With bubblewrap 0.9.0, `run_sandboxed` created `inside.txt` in the work directory and the host parent sibling was absent |
| Landlock | Verified | `beast-landlock-probe` enforced a write ruleset in a child process. The forbidden file was unchanged. `doctor` does not restrict itself |
| Hypothesis ledger | Verified | in-memory ledger. Rejected hypotheses are omitted from `for_prompt` |
| Skill loader | Verified | TOML skills. `write_policy` is rejected. Default policy grants `read_file` and not `network`. Instructions are not executed |
| Semantic watchpoints | Verified | A changed `path@hash` drops that hypothesis from `for_prompt`. A different path stays |
| Lessons by signature | Verified | exact `signature` column match. Loose `relevant_lessons` is unchanged |
| Imported lessons | Verified | `import_lessons` copies rows and does not change session status |
| Lessons in the prompt | Verified | `compile_context` adds an invariant when a task token matches the lesson signature, and omits it for an unrelated task |
| Provider protocol fixtures | Verified | OpenAI, Anthropic, Gemini, Bedrock, and Hugging Face fixtures parse `Hello`. Localhost fetch works. Any other host returns `live API is not enabled`. Presets stay `implemented == false`. Remote cards keep `verified_limits` false |
| Limit snapshots | Verified | `parse_limit_snapshot` and `unprobed_limit` keep `live` false, including when the JSON says true |
| Protected diff gate | Verified | `verify` rejects a diff that touches holdout, protected contracts, security, or scorer paths |
| Specification mining | Verified | `mine_assertions` finds `assert_eq!` and `assert!`. A mined line does not make a failing contract verified |
| Counterfactual class | Verified | A disappeared failure whose diff only edits tests is `not_a_fix`. A source-only diff is `possible_fix`. Neither class verifies the contract |
| Policy-checked hooks | Verified | A hook without Exec is not spawned. `sh`, `bash`, and `bwrap` are refused |
