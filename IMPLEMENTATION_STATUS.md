# Implementation status

Updated after the workspace tests and `cargo clippy --all-targets -- -D warnings` passed on this tree. "Verified" means a test in this repository exercises the behavior. It does not mean the behavior is proven for every input. The subscription CLI row and the macOS app are Implemented from the contract and the source. Neither is Verified: one logged-in CLI answered one prompt, which is not a test in this repository, and this environment has not compiled or launched the app.

| Capability | State | Evidence |
| --- | --- | --- |
| Kernel types, budgets, redaction | Verified | `beast-kernel` tests |
| Path jail and default deny list | Verified | kernel and tools tests |
| SQLite event hash chain | Verified | `chain_roundtrip_and_tamper_detection` |
| Checkpoints of file bytes | Verified | store and acceptance tests |
| Session resume | Verified | `beast resume <id>` and `App::resume` rebuild the transcript from recorded events and call the model again in the same session. A tool call with no recorded result is answered as unknown and is not run again. Request and tool-call counts carry over. A verified session, another workspace, a broken hash chain, and a session recorded without its transcript are refused. A session recorded by the mock provider was resumed against loopback OpenAI and Anthropic fixtures, and the captured request bodies held the recorded call and result. No live API was called |
| Session lease | Verified | A run or resume holds a 60 second lease and extends it every 20 seconds while it waits on the model or a tool. A second SQLite connection is refused while the lease is live and takes over at the deadline. A refused resume writes no event. A new run takes the lease before its session row exists. Tested with two connections in one process and with two `beast` processes: the second process's `resume` is refused while the first runs and accepted after it ends |
| Contract bound to a session | Verified | `contract_bound` stores the contract and its SHA-256 in the hash chain. Resume reuses it. A contract with a different hash is refused. A session started without a contract is bound to the first one supplied |
| Scripted provider | Verified | provider and acceptance tests |
| OpenAI chat SSE tool calls | Verified | local TCP fixture, not api.openai.com |
| Anthropic Messages SSE | Verified | local TCP fixture, not api.anthropic.com. Request history carries `tool_use` and `tool_result` blocks, and the results of one assistant turn share one user turn. `thinking` and `redacted_thinking` blocks are parsed in stream order, recorded, and sent back unchanged; they are dropped when a session resumes on another model after a finished turn |
| OpenAI-compatible presets | Implemented | presets share the OpenAI parser; limits unverified |
| Gemini, Bedrock, Hugging Face native adapters | Unimplemented | native HTTP; `doctor` reports them unavailable. Subscription `gemini -p` is a separate row |
| Claude, Codex, Gemini, and Cursor subscription CLIs | Implemented | contract in `docs/adr/0005-official-subscription-clis.md`. One live run on 2026-12-07: `beast run --provider claude` with a one-word prompt, through a signed-in Claude Code in a cloud container, returned the reply and recorded an intact session. A second task that had to create a file ended `rejected`, because the CLI refused the write. `connect`, a run that uses the CLI's tools, and the Codex, Gemini, and Cursor CLIs were not run |
| macOS SwiftUI app | Implemented | source at `apps/macos`, built on a Mac with `apps/macos/build-app.sh`. Not compiled or launched. Linux cannot compile it. No `.app` is claimed |
| Router, no parallel premium | Verified | route tests; `parallel_premium` stays false |
| Router in the run loop | Verified | `with_model_auto_the_router_picks_the_model_and_a_failure_moves_to_the_next`. Same provider only. Scripted provider only |
| Escalation after a rejected contract | Verified | `max_escalations = N` with `model = "auto"` continues a rejected run on the next stronger card of the provider (higher tier, then price). Tests: `a_rejected_run_continues_on_the_next_stronger_model_and_can_then_verify`, `escalation_is_off_by_default_and_never_overrides_a_named_model`, `an_escalation_buys_no_new_budget` (fails with a fresh allowance), `escalation_stops_when_no_stronger_model_is_left`, and `next_stronger` unit tests. Scripted provider only; no live run |
| Code index as a run tool | Verified | `the_model_can_ask_the_code_index_during_a_run`. Bare-name callers only, full re-index per call |
| Policy from config | Verified | `the_policy_section_of_the_config_grants_and_denies_capabilities_for_a_run` |
| Sub-agents in the run loop | Verified | Sixteen acceptance tests in `crates/runtime/src/acceptance.rs`, from `an_implementer_child_writes_in_a_worktree_and_its_change_lands_in_the_parent` on. Twelve more cover batches: children of one turn running at the same time, the `max_parallel` bound, the budget split, clashing diffs, repeats, cancel, and a breach in a batch. Thirteen more cover the task graph: chains, a diamond, failed and unapplied dependencies, bad graphs, cancel, and a breach between waves. Depth one. A real model drove `spawn_agent` in three live runs on 2026-12-08 through `--provider claude` (a batch of two read-only children, and one implementer whose change was applied); everything else is the scripted provider |
| `beast agents` | Verified | `agents_reports_roles_and_is_disabled_by_default`, `agents_report_lists_roles_marks_orphans_crashed_and_tracks_enablement` |
| Shell cannot keep protected changes | Verified | `a_shell_command_cannot_keep_a_change_to_harness_config_or_acceptance_criteria`. Limits in `KNOWN_ISSUES.md` |
| Files, patch, search, git read | Verified | tools tests |
| Shell with unshare or fail-closed | Verified | tools and acceptance tests accept either outcome |
| Shell network isolation on macOS | Verified | `sandbox-exec` with a deny-network Seatbelt profile. `the_macos_sandbox_cuts_a_shell_off_from_the_network` reaches a local listener without it and fails to with it, using `/usr/bin/nc` from stock macOS |
| HTTP deny without Network | Verified | tools and acceptance tests |
| Compose cannot escape the jail | Verified | tools and acceptance tests |
| Compose nested calls pass hooks and the tool-call budget | Verified | `a_pre_tool_hook_sees_and_can_refuse_each_call_inside_a_compose`, `a_post_tool_hook_runs_after_each_call_inside_a_compose_and_then_after_the_compose`, `every_call_inside_a_compose_counts_against_the_tool_call_budget`, and the nested-compose refusal in `a_compose_cannot_reach_a_tool_only_the_run_loop_answers_or_start_an_agent`; with the gate disabled the hook, post-hook, and budget tests fail. Limits under `compose_nested_calls` in `beast doctor` |
| A sub-agent cannot plant a git config or hook the harness runs | Verified | `a_child_cannot_plant_a_git_config_or_hook_that_the_harness_would_run` (acceptance, fails without the wave guard) and `a_config_or_hook_planted_in_the_repository_is_not_run_by_git_in` (tools; a plain git runs the same plant). Without `filesystem_sandbox`, a program the child starts can change `.git` while the wave runs; with it on, `a_child_in_the_filesystem_sandbox_cannot_reach_the_parent_checkout_or_its_git_dir` shows the same attempt contained (it fails with the sandbox off). Git cannot run inside a sandboxed child |
| Context compiler | Verified | context tests and model-switch acceptance test. Two memories of one class no longer displace each other |
| Transcript compaction in the run loop | Verified | The loop drops the oldest turns when the transcript is over `transcript_token_budget`. A kept tool result keeps its call. Mandatory memories are repeated verbatim. Acceptance test with five large reads. The dropped turns' results are not summarized; the note lists their tool calls (name, main argument, ok or error; unit-tested) |
| Follow-up messages | Verified | `beast resume --message` and `beast chat` add a mandatory user instruction and reopen a verified session, which is verified again. Scripted provider only |
| Report commands | Verified | `tokens`, `inspect`, `compare`, `memory`, `tasks`, `compact`, `plan`, `skills`. CLI tests. They write no event and call no model |
| Stale memory invalidation | Verified | context tests. In the run loop a successful `read_file` records an observation with the file's SHA-256, and after every tool call each observed file is hashed again. A write, a patch, or a shell command that changed the file invalidates the observation and writes `memory_invalidated`. Acceptance test |
| File claims between sessions | Verified | A written file is claimed for the session until the run ends. A claim whose session holds no live lease, left by a run that crashed, is dropped before the next tool call of any run. A write to a file another session holds is refused and the file is unchanged. `write_file` and `apply_patch` claim their files before writing, one SQL statement per file. Tested with a claim placed by hand, two live runs, two `beast` processes, and two connections racing for 200 paths. In a git workspace the files a `shell` call created, changed, or deleted are claimed after it ran, found by comparing `git status` before and after. Tested with a live run whose shell write blocks another run's `write_file`. With `filesystem_sandbox = true` a shell call cannot change an existing file another live run holds; tested through the run loop. Without the sandbox a shell write cannot be refused ahead, and outside git it is not claimed |
| Model request statistics | Verified | Each model request records success and latency per model id. `beast plan` and `beast model route` pass them to the router. Scripted provider only |
| Workspace filter packs | Verified | `.beast/filters/*.toml` packs are applied to shell output in the run loop. A pack that does not parse is skipped and named in `extensions_loaded`. The exit code is unchanged |
| Tool hooks in the run loop | Verified | `.beast/hooks.toml` hooks named `pre_tool` and `post_tool`. A `pre_tool` hook that exits non-zero or cannot start refuses the call. Hooks run under `unshare --net` when the policy denies the network, are refused when isolation is required and missing, and are killed after 20 seconds. A hook sees `BEAST_HOOK`, `BEAST_TOOL`, and after the call `BEAST_TOOL_EXIT`. It also sees `BEAST_TOOL_PATH` and a redacted `BEAST_TOOL_COMMAND`, and never file contents |
| Harness state write guard | Verified | `write_file` and `apply_patch` refuse a path under `.beast/` without `WritePolicy`. The shell tool is stopped only by the filesystem sandbox |
| Shell in the filesystem sandbox | Verified | `filesystem_sandbox = true` in the config runs each shell call in bubblewrap with `.beast/` read-only and a `timeout` inside the sandbox. Off by default. Acceptance test: a write to the parent directory and to `.beast/` did not land, and `sleep 5` with a 1 second limit exited 124 |
| Counterfactual gate in the run loop | Verified | With a diff, the run loop and `beast verify --diff` reject a baseline failure that disappears through a test-only change. CLI test. A run gets a diff when the caller passes one, or from git, against the revision it started at, when the tree was clean at the start, with or without a test command. `beast run --test-command` measures the failing tests before and after the run and verifies with those sets; tested with a run that adds a failure, runs that weaken a test in a git tree with and without a test command and with the change committed by the run, and the same change outside git, where a contract with `protect_tests` ends `unverified` because the check had no diff |
| `beast test` and `beast review` | Verified | `test` runs the workspace's test command, reads failing test names from cargo, pytest, and go output, and names the ones not in a baseline file. It exits 0 only when the command did. `review` checks `git diff` or a diff file for protected paths, tests that lost assertions, and crate boundary violations, and calls no model. CLI tests for both. Other test runners' output is not parsed |
| Model registry overlay | Verified | `.beast/models.toml` replaces or adds model cards for `plan`, `model route`, `model limits`, and `session set-model`. The run loop reads it for the cost estimate and lowers the transcript budget to three quarters of the card's window and the reply cap to the card's `max_output_tokens` when it states one. A broken overlay is logged and skipped. Scripted provider only |
| Wiring commands | Verified | `context` prints selection, lint, duplicate, and topic-conflict diagnostics. `graph --impact`, `--cycles`, `--definitions`. `model route --max-input-price`, `model limits`. `session import`, `session set-model`, fork parent check in `session show`. `lessons add`, `find`, `import`. `contradict`. `rewind` without an id. `acp`. `mcp-call`, `mcp-tools`. `eval`. `mission --find`, `--timeline`. `init --contract`. `run --isolated`. `hypotheses`. `plugins`. `mission --timeline --keys`. One CLI test each |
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
| DAP refusals | Verified | `beast dap` and `handle_dap_request` answer JSON-RPC lines and refuse every debugging request (breakpoints, exception breakpoints, breakpoint locations, launch, attach, threads, stack, scopes, next, continue, evaluate, variables, stepIn, stepOut, pause, terminate, disconnect, restart) as unsupported without spawning anything. What is verified is the refusal. There is no debugger; see row 17 |
| perf and rr | Unimplemented | `doctor` reports whether `perf --version` and `rr --version` succeed on the machine (a CI runner may have `perf`; a test checks `doctor` agrees with the probe). Nothing calls either tool, and no profile or recording was captured |
| eBPF | Unimplemented | no probe is wired |
| ACP session handler | Verified | initialize, session/new, session/prompt, and session/cancel. `authenticate` does not echo a secret. `fs/readTextFile` does not read the file. Network permission is denied. This is not a full ACP client |
| MCP server handler | Verified | `beast mcp` speaks JSON-RPC on stdin. Resources and prompts do not call the tool handler. A denied `tools/call` does not run. No TCP listener |
| SSH worker lease | Verified | `supervise_ssh_workers` spawns at most four commands. A moved revision is not spawned. No fleet |
| SWE-bench and Terminal-Bench | Unimplemented | `eval_gate` returns `dataset license and version are not recorded` and does not produce a score. A local `true` command is not an official score |
| Formal verification | Unimplemented | certificates say they are empirical |
| Filesystem sandbox | Verified | Missing `bwrap` still refuses to run the command. With bubblewrap 0.9.0, `run_sandboxed` created `inside.txt` in the work directory and the host parent sibling was absent |
| Landlock | Verified | `beast-landlock-probe` enforced a write ruleset in a child process. The forbidden file was unchanged. `doctor` does not restrict itself |
| Hypothesis ledger | Verified | The model's `hypothesis` tool proposes, supports, and rejects. Each change is an event, so the ledger is rebuilt from the hash chain and survives a resume. Open and supported hypotheses are in the compiled context. A refused change writes no event. Offered outside the lightweight profile. `beast hypotheses <session>` lists them. Scripted provider only: no model has chosen to call the tool |
| Skill loader | Verified | TOML skills. `write_policy` is rejected. Default policy grants `read_file` and not `network`. Instructions are not executed |
| Semantic watchpoints | Verified | A hypothesis may cite one workspace file. The runtime hashes it. After every tool call a changed file rejects the hypothesis with a `watch` event. Acceptance test with a shell command that rewrites the file |
| Lessons by signature | Verified | exact `signature` column match. Loose `relevant_lessons` is unchanged |
| Imported lessons | Verified | `import_lessons` copies rows and does not change session status |
| Lessons in the prompt | Verified | `compile_context` adds an invariant when a task token matches the lesson signature, and omits it for an unrelated task |
| Provider protocol fixtures | Verified | OpenAI, Anthropic, Gemini, Bedrock, and Hugging Face fixtures parse `Hello`. Localhost fetch works. Any other host returns `live API is not enabled`. Presets stay `implemented == false`. Remote cards keep `verified_limits` false |
| Limit snapshots | Verified | `parse_limit_snapshot` and `unprobed_limit` keep `live` false, including when the JSON says true |
| Protected diff gate | Verified | `verify` rejects a diff that touches holdout, protected contracts, security, or scorer paths |
| Specification mining | Verified | `mine_assertions` finds `assert_eq!` and `assert!`. A mined line does not make a failing contract verified |
| Counterfactual class | Verified | A disappeared failure whose diff only edits tests is `not_a_fix`. A source-only diff is `possible_fix`. Neither class verifies the contract |
| Policy-checked hooks | Verified | A hook without Exec is not spawned. `sh`, `bash`, `bwrap`, and any command line the shell deny-list refuses are refused |

## Coverage of the original brief

The brief has 46 sections. This table is the honest state of each build section. "Partial" means some of it runs and is tested, and the rest does not exist.

| Section | State | What exists | What does not |
| --- | --- | --- | --- |
| 6 Providers | Partial | OpenAI-compatible and Anthropic adapters, tested on loopback | Any live call, multimodal input, structured output, capability negotiation, native Gemini, Bedrock, Hugging Face |
| 7 Router | Partial | Profile and record based choice of one model, fed by recorded request outcomes, a registry overlay, and a price ceiling. With `model = "auto"` the run loop uses the choice and fails over within the provider | Escalation on a failed check, cross-provider routing and review, Pareto optimizer |
| 8 Virtual memory | Partial | Typed memories, compaction, file observations invalidated by the run loop when the file changes | Paging levels, prefetch, symbol-level retrieval |
| 9 Context compiler | Integrated | Trust order, budget, provenance, lint | Cacheable prefix tracking |
| 10 Token filters | Partial | Filter packs for about fifteen tools, workspace packs loaded by the run loop, exit code kept. A shortened shell result is stored in full and read back with the `tool_output` tool or `beast output` | Tokenizer-measured savings. Stored output has a per-session byte allowance and is never deleted |
| 11 Code intelligence | Partial | Tree-sitter symbols for five languages, content search, callers, import-based impact and cycles. The run loop offers them as the `code_index` tool | Call graph, data flow, LSP client. The `code_index` tool parses only changed files within one process; the cache is not kept on disk |
| 12 Architecture genome | Partial | Declared crate boundary check | Drift detection, inferred rules, archaeology |
| 13 Agents | Partial | Off by default. With the capability and a delegation budget, `spawn_agent` runs a child of one of five roles in a git worktree, with a narrowed policy, a share of the parent's budget, lifecycle rows, cancellation, and crash cleanup. The spawn calls of one turn run at the same time up to `max_parallel`, and a repeated role and task is refused. Calls of one turn can depend on each other (`id`, `after`) and run in waves; cycles are refused | Task graphs across turns, priorities, preemption, queues and messages between agents, deadlock detection, redundant-work detection beyond an identical role and task, the other fifteen roles, delegation deeper than one |
| 14 Collaboration modes | Unimplemented | | All of it |
| 15 Scientific debugging | Partial | Hypothesis ledger with file watchpoints in the run loop, delta reduction as a command | Nothing tests a hypothesis. No experiments tied to one. No bisection |
| 16 Stagnation | Partial | Repeated identical tool call. Escalation stops when the contract's findings after a stronger model's attempt equal the findings the previous attempt got. The same tool error three times in a row with different arguments (standalone numbers in the error text are ignored) adds a note to the result, and six times stops the run | Signals from tokens or diffs; a test-result signal inside one leg (only the escalation loop compares results). Interventions beyond one note and stopping |
| 17 Native debugging | Unimplemented | DAP and perf are refused | All adapters |
| 18 Contracts | Partial | `command` and `file_contains` requirements, bound to the session. A command may set `max_seconds`; past it the command and its children are killed and the requirement is unmet. Standing contracts in `contracts/protected/` bind every run, for the repository or for listed path prefixes, and report `not_applicable` when out of scope | Organization and task-level precedence rules, budgets other than wall time |
| 19 Verification | Partial | Contract checks, baseline split, test-weakening scan, counterfactual gate when a diff is supplied. A new failure is measured a second time and one that does not repeat is named, without changing the verdict | Mutation, fuzzing, browser checks. Flaky detection past that one second measurement |
| 20 Evidence | Integrated | Hash-chained events and a hashed certificate | Signatures, an evidence graph |
| 21 Anti-cheating | Partial | Protected paths, weakened-test scan, and a scan for `todo!(` and `unimplemented!(` added to source, rejected under `protect_tests`. A scan for source that branches on a test's own values, recorded and never rejecting | Every scan is text only. The hardcoded-value scan cannot tell a cheat from a tested lookup table |
| 22 Digital twin | Partial | Git worktree experiments with a base check | Containers, VMs, competing patches |
| 23 Time travel | Partial | Replay, fork, checkpoint, resume, compare | Bisect, re-execution |
| 24 Failure immunity | Partial | Lessons by signature in the prompt, `beast lessons` to add, find, and import them. A failed tool result that contains a lesson's signature carries the lesson | Matching past a substring, lessons written by a run, regression test selection |
| 25 Behavioral fingerprinting | Unimplemented | | All of it |
| 26 Tools | Partial | Files, patch, search, shell, git read, compose | PTY sessions, browser, databases, HTTPS |
| 27 Intent tracking | Partial | Follow-up messages become mandatory instructions | Drift detection, requirement versions |
| 28 Extensibility | Partial | MCP on stdio, skills, `pre_tool` and `post_tool` hooks in the run loop, `beast plugins` lists what each manifest would be granted | WASM runtime, signed manifests, importers |
| 29 Security | Partial | Path jail, policy, redaction, a write guard on `.beast/`, shell in bubblewrap when the config asks for it | Secret store, tenant isolation |
| 30 Distributed | Partial | Local worker, SSH supervision of four commands | Worker registration, artifact transfer |
| 31 Self-improvement | Unimplemented | A path lock on protected files | Any optimizer or experiment |
| 32 Optimization compiler | Partial | Profile inference, `beast plan` | Profile transitions, measured feature value |
| 33 Semantic merge | Partial | File claims held for the length of a run | Symbol-level conflicts |
| 34 Benchmark lab | Unimplemented | A filter timing fixture, `beast eval` that records no official score | SWE-bench, Terminal-Bench, ablations |
| 35 Resource governor | Partial | Per-session request, tool, token, cost, and wall limits. A cost limit over 24 hours for the workspace's database | CPU, memory, disk. A budget across workspaces |
| 36 Mission control | Partial | One Ratatui view and a status page | Live streaming, the macOS app is unbuilt |
| 37 CLI | Partial | 55 commands, `test`, `review` and `sbom` among them | `debug` |
| 38 Research features | Unimplemented | Specification mining, counterfactual class | The rest |
| 43 Release | Partial | `beast sbom` prints a CycloneDX 1.5 bill of materials from `Cargo.lock`: components, the lockfile's SHA-256 checksums, package URLs, dependency edges. Checked on this repository's lockfile (387 packages, no dangling reference). Sparse registries are handled | Packaging, signatures, migrations, licenses and vulnerability data in the SBOM, non-Cargo ecosystems |
