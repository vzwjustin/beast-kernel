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
| Context compiler | Verified | context tests and model-switch acceptance test. Two memories of one class no longer displace each other |
| Transcript compaction in the run loop | Verified | The loop drops the oldest turns when the transcript is over `transcript_token_budget`. A kept tool result keeps its call. Mandatory memories are repeated verbatim. Acceptance test with five large reads. The dropped turns are not summarized |
| Follow-up messages | Verified | `beast resume --message` and `beast chat` add a mandatory user instruction and reopen a verified session, which is verified again. Scripted provider only |
| Report commands | Verified | `tokens`, `inspect`, `compare`, `memory`, `tasks`, `compact`, `plan`, `skills`. CLI tests. They write no event and call no model |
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

## Coverage of the original brief

The brief has 46 sections. This table is the honest state of each build section. "Partial" means some of it runs and is tested, and the rest does not exist.

| Section | State | What exists | What does not |
| --- | --- | --- | --- |
| 6 Providers | Partial | OpenAI-compatible and Anthropic adapters, tested on loopback | Any live call, multimodal input, structured output, capability negotiation, native Gemini, Bedrock, Hugging Face |
| 7 Router | Partial | Profile and record based choice of one model | Escalation in the run loop, cross-provider review, Pareto optimizer |
| 8 Virtual memory | Partial | Typed memories, invalidation, compaction | Paging levels, prefetch, symbol-level retrieval |
| 9 Context compiler | Integrated | Trust order, budget, provenance, lint | Cacheable prefix tracking |
| 10 Token filters | Partial | Filter packs for about fifteen tools, exit code kept | Tokenizer-measured savings, stored raw output with retention |
| 11 Code intelligence | Partial | Tree-sitter symbols for five languages, content search, callers | Call graph, data flow, LSP client, incremental index, impact analysis |
| 12 Architecture genome | Partial | Declared crate boundary check | Drift detection, inferred rules, archaeology |
| 13 Agents | Unimplemented | One agent. `spawn_agent` is denied | Scheduler, roles, lifecycle, queues |
| 14 Collaboration modes | Unimplemented | | All of it |
| 15 Scientific debugging | Partial | Hypothesis ledger, delta reduction | Neither is used by the run loop. No bisection |
| 16 Stagnation | Partial | Repeated identical tool call | Every other signal and every intervention except stopping |
| 17 Native debugging | Unimplemented | DAP and perf are refused | All adapters |
| 18 Contracts | Partial | `command` and `file_contains` requirements, bound to the session | Scopes, precedence, performance budgets |
| 19 Verification | Partial | Contract checks, baseline split, test-weakening scan | Mutation, fuzzing, flaky detection, browser checks |
| 20 Evidence | Integrated | Hash-chained events and a hashed certificate | Signatures, an evidence graph |
| 21 Anti-cheating | Partial | Protected paths, weakened-test scan | Stub and hardcoded-output detection |
| 22 Digital twin | Partial | Git worktree experiments with a base check | Containers, VMs, competing patches |
| 23 Time travel | Partial | Replay, fork, checkpoint, resume, compare | Bisect, re-execution |
| 24 Failure immunity | Partial | Lessons by signature in the prompt | Similarity warnings, regression test selection |
| 25 Behavioral fingerprinting | Unimplemented | | All of it |
| 26 Tools | Partial | Files, patch, search, shell, git read, compose | PTY sessions, browser, databases, HTTPS |
| 27 Intent tracking | Partial | Follow-up messages become mandatory instructions | Drift detection, requirement versions |
| 28 Extensibility | Partial | MCP on stdio, skills, hooks, plugin manifest check | WASM runtime, signed manifests, importers |
| 29 Security | Partial | Path jail, policy, bubblewrap, redaction | Secret store, tenant isolation |
| 30 Distributed | Partial | Local worker, SSH supervision of four commands | Worker registration, artifact transfer |
| 31 Self-improvement | Unimplemented | A path lock on protected files | Any optimizer or experiment |
| 32 Optimization compiler | Partial | Profile inference, `beast plan` | Profile transitions, measured feature value |
| 33 Semantic merge | Partial | File claims | Symbol-level conflicts |
| 34 Benchmark lab | Unimplemented | A filter timing fixture | SWE-bench, Terminal-Bench, ablations |
| 35 Resource governor | Partial | Per-session request, tool, token, cost, and wall limits | CPU, memory, disk, daily and per-project budgets |
| 36 Mission control | Partial | One Ratatui view and a status page | Live streaming, the macOS app is unbuilt |
| 37 CLI | Partial | 43 commands | `debug`, `test`, `review`, `plugins` |
| 38 Research features | Unimplemented | Specification mining, counterfactual class | The rest |
| 43 Release | Unimplemented | | Packaging, SBOM, signatures, migrations |
