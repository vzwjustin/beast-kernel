# Changelog

## Unreleased

- Extensions: `ext revoke-export` writes and signs a revocation feed and `ext revoke-import` verifies it against the trust list (required with `require_signature`; a bad signature is always refused). Index: Go `-tags` from `[index] go_tags`, `go.work` vendor directories, and TS/JS dynamic `import("./x")` edges. Not done: fetching or versioning a feed, a `-tags` CLI flag, and a run on a real Go repository.
- `beast sbom` and `beast package` list only the packages `beast-cli` links (`cargo tree --package beast-cli --edges normal,no-proc-macro`, offline, for the build's target, default features; 222 of 639 here), with `beast:scope` in the metadata and `--all` for the whole lockfile; a workspace with no `beast-cli` still gets everything. `--licenses` uses `cargo metadata --filter-platform`, so `cargo fetch --locked` is no longer needed first (and `release.yml` drops that step). `beast package --verify` also checks that the sums list one archive and the SBOM and that the archive holds an executable `beast`, `README.md` and the SBOM beside it. The package test builds its own `beast` when the shared one is newer than the test executable. Not done: signing, features other than the defaults in the SBOM, a run of `release.yml`, and a fix for the shared target directory beyond that one test.
- `beast lsp` is now a Language Server Protocol server an editor can start: `Content-Length` framing on stdio, `initialize`/`shutdown`/`exit` with the protocol's exit codes, and `textDocument/documentSymbol`, `workspace/symbol`, `textDocument/definition` (from the identifier under the cursor, within one language family), `textDocument/references` (the call sites the index recorded by name, declarations with `includeDeclaration`) and `textDocument/hover` (the definition's first line and `path:line`) answered from the code index, with UTF-16 positions, standard `Location`/`SymbolInformation`/`Hover` results and percent-encoded `file://` URIs. It is read-only and jailed: a URI outside the workspace, with `..`, or through a symlink that leaves it is refused. Anything else gets `-32601`. Tests drive the real binary with framed messages against a Rust, Python and TypeScript workspace. Not built: diagnostics, completion, rename, open-buffer tracking, type-aware references. Replaces the earlier one-JSON-line dialect (`name`/`file` params, `textDocument/documentHighlight`, rename refusal), which no editor could speak; `handle_lsp_request` is gone, `serve_lsp` replaces it.
- Linux app: `beast connect` runs in its own slot beside a task, with a **Running: connect <id>** chip and **Stop connect**; the Changes panel's `git` calls have a 20 second deadline and are killed (process group and all) when they become stale or overdue, with a note in the panel on a timeout; Stop is clicked in tests (egui pointer events, and a real X11 click on Stop task in the real window under Xvfb).
- Linux app: the subscriptions read has its own slot, so changing the workspace while a task runs no longer stops the task. The task keeps running in its old folder and its chip names that folder; a workspace change drops the old folder's session snapshot so the task's session is not looked for in the new one.
- Fix: a cancelled worker job stops its running command at once. The shell tool, the end-of-run contract command runner and the measured test commands now honour the run's stop flag; before, a cancel waited for the command or the shell tool's 20 second limit.
- `beast merge` lists the points where both sides inserted lines (kept in the order of their text); `merge --verify` reads the standing contracts from the merged tree and runs one with `paths` only when the merge changes a file under them; the `compete` text names a conflict as between alternatives or parts of one change (`--combine`); the guarded shell keeps 1 MiB per stream, not 64 KiB, and a cut says so. Not done: the insertion order is a guess; a side can change `contracts/protected` and is checked against its own gate (listed, not refused); line-parser extents have only a unit test; names past the capture limit are still not read, and no output is streamed.
- Batch: merge, compete, bisect, extensions, imports, debugging and the Linux app.
  - `beast merge` follows renames git detects, orders same-point insertions, and `--verify --contract FILE` runs a contract's commands and `file_contains` requirements on the merged tree; `beast compete --combine` lets `block_on_merge_conflict` block compete; intent scope is symbol-level from hunk headers; `beast verify` and the end of `beast run` run contract commands through the guarded shell.
  - `beast compete --sandbox/--timeout-secs` (bubblewrap, network cut, own build dir); `beast bisect --descend-merges/--record-session` and stop kills a bwrap command; task graphs take a graph-wide `[contract]`, a per-task `contract_file`, and reuse a verified identical earlier task.
  - Extensions: `ext revoke-manifest`, `trust --expires`, `ext rotate`; revocations apply with `require_signature` off. Index: Go `replace`, `go.work`, `//go:build`; Rust `#[cfg(feature)]` from dependents' features and enclosing inline `mod`; `rust_cfg::eval` renamed `evaluate_predicate`.
  - Genome reads `pnpm-workspace.yaml`, npm negation in npm's order and Cargo `dep/feat`; `graph --impact` uses resolved edges only; a second code-search eval corpus (vendored semver); `beast improve revert`.
  - `beast debug-script FILE`, watchpoints and conditional breakpoints in the `debug` tool; `http_request` per-call `extra_root` from `[policy] network_roots`, with expired and wrong-name certificates tested.
  - Linux app: a Tools section in the sidebar (20 tools in five groups plus More commands read from `beast --help`) with a form, a streamed run, a Stop button and a result card for each, and a `/` and Ctrl+Shift+P command palette; `beast app` opens the window and `scripts/install.sh` installs both binaries.
  - Linux app: chat-style layout, tool-call cards, Changes panel with git diff, plain-language status, dark and light themes checked for WCAG AA, Browse folder dialog, remembered workspace, accesskit tree. Fixed: the composer text box could not be clicked or typed in.

- Batch: workers.
  - `beast workers submit --sandbox`; workers report `timed_out` (also in `compete --worker`); Linux app: `workers serve` gets its own slot and a Stop worker button, new Cancel, Apply and Forget pages, a sandbox tick box and square tick boxes.

- Batch: sandbox, intent, extensions, index and the Linux app.
  - Added a Landlock filesystem sandbox for the guarded shell (`beast-landlock-exec`, `sandbox = "auto"|"bwrap"|"landlock"`, used when bubblewrap cannot start). `beast compete` repeats run in their own worktrees, `--sandbox` can read host Rust and Node toolchains read-only, and `--worker` now honours `--timeout-secs` and `--sandbox`. The package reproducibility test reads the binary once.
  - Intent scope names the definition containing each changed line (code index, header fallback); `merge --verify` runs standing contracts' file_contains and intent requirements; `mutate`, `test` and run's test-command measurements run under the policy via the guarded shell (exec denied means blocked).
  - Extensions: `ext sign` dates signatures and expiry is judged on the signing day; `ext revoke-import` merges an offline revocation feed. Index: Go `// +build` and vendoring, Cargo implicit members and `default-features = false`, TS side-effect import edges, npm folder-name fallback. The code-search scorer is unchanged after measured experiments.
  - Linux app: a task and a tool run side by side with a Running chip and a Stop for each; forms for `workers serve`, `register` and `submit` with a masked shared secret passed to `beast` by environment variable and never in argv, preview or output; git for the Changes panel runs off the UI thread; the theme choice is remembered; the workspace bar wraps; light-theme contrast fixes.

- Review follow-ups: the Rust `#[cfg]` evaluator stops at a nesting depth of 64 (unknown past it) instead of overflowing the stack; a failed job lease or a lost cancel race no longer leaves a remote job `running` or reports it as a success; `beast init` rejects blank `--provider` and `--model` and matches `mock` ignoring case and spacing; timestamp casts in the remote-job rows no longer wrap; `beast verify --session` refuses a malformed `tests_measured` payload instead of using other failures.
- `beast-gui`, a native Linux desktop app (egui, no web view) that spawns the local `beast` CLI for subscriptions, connect and run, and lists and follows sessions read-only. It is a workspace member but not a default member, and `beast` does not link it. See `apps/linux/README.md`.
- Provider loop: a failover rebuilds the provider from the new card's adapter. `beast run` takes `--image`, `--schema` and `--schema-name`, sent only to cards that declare vision or structured output, with recorded notes, one repair, and a failing run on a bad final answer.
- `beast workers apply|jobs|cancel` apply a returned diff under the coordinator's own policy, claims and protected-path checks, list remote jobs and stop one (the worker kills the command's process group). `beast compete --worker NAME` runs each candidate's test command on a registered worker.
- `beast merge --verify` builds or tests the merged tree and calls it clean only when the check passes. `[agents] block_on_merge_conflict` (off by default) makes the sub-agent and compete merge checks block. `beast verify --session` judges the intent requirement against a stored session's change.
- A `run_budget` event records the run's effective budget; `beast watch` shows it, ran on a real pseudo-terminal in a test, and no longer hides the request and tool-call meters. `http_request` TLS failures name the certificate error; tests cover https against a local TLS server and `pty` under bubblewrap.
- Go imports resolve through `go.mod`; `impact` uses resolved Python and TS edges; Rust `#[cfg(feature)]` on `use` and `mod` is read. Skill signatures are checked per file, skills enter a run as optional context (`skills_in_context` event), and `beast ext revoke` keeps a revocation list.
- `beast tasks run` starts a task when its own dependencies end, writes a `task_graph` event before the run, and ends a task verified only when its `[task.contract]` check passes.
- `beast init --provider P --model M [--disable-mock]` writes a real provider into a new config.

- Added a switch to turn the mock provider off: `allow_mock = false` in `.beast/config.toml` refuses a run whose provider is `mock` or that is scripted, and the router never picks a mock card. `beast doctor` reports it as `mock_provider`. The default stays on.
- Providers: model cards declare vision and structured-output support; requests are checked against the card before sending; `beast ask` sends one request with workspace images and a JSON schema (validated, repaired once); a native Gemini `generateContent` adapter is selected by a card's `adapter`; `beast model route --needs-vision` lists exclusions with reasons. Tested against local mock servers only, never a real endpoint.
- Added the `pty` tool and `http_request`, which needs `network` and a host in the new `[policy] network_hosts`.
- Added `beast merge`, a three-way merge that uses code-definition extents so edits to different functions merge and edits to the same function are reported as conflicts; `beast compete` and sub-agent batches flag overlapping edits automatically.
- Added the `intent` contract requirement (a path-scope gate that names out-of-scope files) and `beast intent diff <session> [vA vB]`.
- Added `beast watch [session] [--plain|--json-lines]`, which follows a running session live and read-only.
- Added `beast ext` (keygen, sign, verify, trust, untrust, list, import), signed extension manifests with an opt-in `[extensions] require_signature`, and `.beast/mcp.toml` with `--server` on `mcp-call` and `mcp-tools`.
- Index: resolve Rust `pub use`, `use` renames and `mod`/`#[path]`, read Python `__all__`, and make `impact` follow only the imported name; a resolved Rust `use` no longer matches by file stem.
- Added `beast tasks plan|run|status`: a local task graph for sub-agents with dependencies, priorities, a bounded queue, cycle refusal at submit, duplicate joining after normalisation, and a run-end report of tasks that never ran. It runs through the existing `spawn_agent` machinery and works only when the policy and budget enable sub-agents.
- Added `beast workers serve|register|list|remove|submit`: workers over TCP with a registry and heartbeat expiry, hashed and size-capped artifact transfer, a shared-secret handshake (no TLS), and jobs run under the worker's own policy.
- Fixed (findings the Kilo review left on the merged bench and release PR): `bench --out`, `improve sweep --out` and the results writer now refuse a report path that reaches `security/`, `eval/holdout`, `contracts/protected` or `scorer` through a symlink, including `link/../report.json` (the check follows links one component at a time and judges the resolved path, and it reads a link whose target does not exist yet, so a dangling link into a protected directory is refused too; a loop of links ends the walk after 40). `debug` `pause` no longer waits forever while the program keeps printing (one 5 s deadline for the whole wait). `beast package --verify` hashes only regular files and `package` refuses to write through a link at an output name. `add_licenses` returns an error, not a panic, on a bill of materials of the wrong shape. The config replace now sets the old file's mode before writing and syncs the directory after the rename.

- New: `beast bisect --good REV --bad REV --test-command CMD` binary-searches the first-parent commits of a git range in a temporary scratch worktree and reports the first bad commit, its date and files, and every tested commit; it never touches your checkout. The command runs through the `shell` tool's guarded path (new `beast_tools::run_guarded_shell`) and is read as `git bisect run` reads it: 0 pass, 125 skip, other fail. Git history only, not checkpoint or session time travel.
- `beast compete` gains `--stop-at-first-verified` (kills running candidates' test process groups, reports them `cancelled`, and reports unstarted ones `skipped`), `--repeat K` (candidates whose runs disagree are `flaky`, ranked below verified, never the winner) and per-candidate measured test duration (`duration_ms`, a tiebreak after status and change size). Worktree add and remove are serialized within a process.
- Code intelligence follows re-exports to the file that defines the name (Python `from .mod import f [as g]` and `import *` in `__init__.py`; TS/JS `export { f [as g] } from` and `export * from`; four hops, loop-safe), and checks a Rust `module::f()` against the one module file or inline `mod` its qualifier names. `callers`, `tests-for` and `graph --impact` use these links.
- `beast code-search` demotes test code (0.3 of its word-match score unless the task mentions tests) and weights comments more. A 27-query labelled eval of the ranking on this repo (`crates/index/tests/rank_eval.rs`) reports hit@1/3/10 and MRR for train and validation splits: overall MRR .279 to .378, but the 9 held-out queries barely moved.

- New: `beast code-search "<task>"` and a `search` query on the `code_index` tool rank indexed definitions against a task description (lexical BM25-style over name, path and the comment above each definition, with call-site and uncommitted-file nudges; each hit prints its score parts). Word matching, not semantic search; nothing runs it automatically.
- Code intelligence: a Python `from pkg import mod [as m]` or `import pkg.mod [as m]`, and a TS/JS default import, `import * as` or `require("./x")` of a relative path, are followed to the indexed file they name. `callers` prints the resolved file, `tests-for` selects a test for a change to that file only, and `graph --impact` finds the importer even for `__init__.py` and `index.*`. `require` calls are now import edges. A name that does not resolve stays a method call.
- `beast genome` follows Cargo member globs (`**`, `prefix-*`, `*-suffix`; `exclude` as Cargo reads it: a literal path, which is a behavior change from expanding it as a glob), records each crate's declared features and each edge's optional flag and enabled features and reports their drift, and snapshots npm `workspaces` packages and edges (mixed repos record both). A baseline without a `features` field reads as unknown, not drift.

- New: `beast improve sweep`. It grid-searches allow-listed settings (the same list `bench --ablate` accepts) on a train suite, checks the best candidate on a separate validate suite, and with `--apply` writes a strict-improvement winner to `.beast/config.toml` through a guarded path that replaces the file atomically (a temporary file beside it, synced, renamed over it) and records a `config_improvement` event. Suites, fixtures, scorers, policy and security paths are read-only to it. New suites in `bench/improve/`. Scripted suites only exercise budget-like limits; no live suite was run.

- New: the `debug` tool. A DAP client in `beast-tools` starts an ELF program in the workspace under `gdb -i dap`, sets breakpoints (file:line or function), steps, and reads the stack, locals and expressions, under the same exec gate and sandbox as `shell`. Tested with the scripted provider against a compiled C program (`a=42`, `result=84`), with and without the bubblewrap sandbox. Only gdb on Linux; no attach, watchpoints or perf.
- New: `beast bench run` and `beast bench compare`. Local benchmark suites (`bench/smoke.toml`, `bench/multistep.toml`) run through `App::run` in fresh temp workspaces, with allow-listed `--ablate` overrides, JSON results, a text summary, and a comparison that ignores wall time and refuses different suites. These are local suites, not SWE-bench or Terminal-Bench; no external score is claimed.
- New: `beast package` (a reproducible tar.gz with the binary, README, LICENSE files and SBOM, plus `SHA256SUMS`) and `beast package --verify`; a schema-version check when the store opens (a newer database is refused); `beast:license-file` in the SBOM for packages that name only a license file; and `.github/workflows/release.yml`, which has not run. Adds the `flate2` dependency (pure Rust backend). Nothing is signed.

- Fix: the built-in seed model cards were priced 1000 times too low for the `*_cost_per_mtok_micros` unit (`openai-small` was 150, meaning $0.00015 per million tokens). Every non-zero seed price is multiplied by 1000, so the dollar figures the seeds always implied now hold ($0.15 and $0.60 for `openai-small`; $5 and $15 for `openai-premium`; $3 and $15 for `anthropic-messages`). The figures were not checked against a vendor price list; the ids are generic. The critical-task score divided the input price by 100 and is now divided by 100,000, so the choice between the seed cards is unchanged and a card with a real price is no longer ruled out by price alone. Effects: cost estimates and the daily and per-task caps now count these cards at their real scale, so a run on `openai-premium` can reach the default $5 per-task cap after about a million input tokens. Two new route tests: the seed unit, and a $2 card with a perfect record beating a free flaky one (it fails with the old divisor). Three older route tests that hardcoded the old numbers were updated.

- New: a test-result stagnation signal inside one run. When three `shell` results in a row fail the same set of tests (read from libtest, pytest or `go test` output), the third result gets a `[harness]` note saying so and naming up to three tests, and a `stagnation_warning` event records `failing_tests` and `runs`. A set that changes (a test fixed) starts the count over, and a clean run ends it. The run is never stopped by this signal. Tested with the scripted provider (a streak of four runs gives one note, rebuilt on resume; a shrinking set gives none) and five unit tests of the parser and counter. Not seen with a real model.

- New: the `linux` CI job has an `SBOM schema` step. It installs `cyclonedx-python-lib[json-validation]==11.14.0` in a throwaway virtualenv, runs `beast sbom`, and validates the output against the CycloneDX 1.5 strict JSON schema with `.github/scripts/validate_sbom.py`. The script prints the first line of the library's message (the library's own message ends with the whole schema) and exits 1 on an invalid file. Run locally on this repository's lockfile the output is valid, and `{"bomFormat":"x"}` is rejected with `'specVersion' is a required property`. The step passed in CI on its first run (commit `3221483`). It covers the default output, not `--licenses` (that needs `cargo fetch --locked` first).

- `beast tokens` has a `prompt_prefix` section. Each `model_request` event now records `previous_messages` and `shared_prefix_messages` (how many of its messages repeat the start of the previous request of the same leg; `null` for the first), and the report lists the requests that changed an earlier message. On a scripted run the request after a `read_file` shares no messages with the one before it, because the system message gains the file observation. That is recorded as a known issue and a decision in `NEXT_TASKS.md`; nothing was changed to fix it, since the effect on a provider's cache has not been measured.

- The code index records where each Tree-sitter definition ends (`Symbol::end_line`; `0` for a call and for a definition the line parser found). Two uses: the `code_index` tool has a `source` query that returns the text of each definition of a name from its first line to the last line of its node (at most 120 lines each and five definitions, doc comment not included), so a model can read one function without reading the file; and `beast compete` / `beast conflicts` attribute a changed line to the innermost definition that contains it, so a change in the gap between two functions touches the file and no longer the function above it. Tests on the recorded ends, the cut, a definition with no end, a file that is gone, the tool through a scripted run, and the gap case.

- Checked, no code change: the output of `beast sbom` and `beast sbom --licenses` on this repository (387 components, 954 dependency edges) validates against the CycloneDX 1.5 strict JSON schema with `cyclonedx-python-lib` 11.14.0. Two copies with a deliberate fault (an unknown component type, a missing `bomFormat`) failed the same check, so it does reject bad input. The check is a manual one and is not run in CI.

- A shell command that fails under `shell_memory_mb` and prints a phrase an allocator or runtime uses when memory runs out (`Cannot allocate memory`, `MemoryError`, `std::bad_alloc`, `JavaScript heap out of memory`, ...) now has a `[harness]` note naming the limit, worded as "may have": the status alone cannot say, and a command that fails for another reason and prints the phrase gets the note too. A CPU or file-size limit's own signal keeps its own note. Tested on a real Python allocation under a 100 MB limit.

- A command that needs `.beast/config.toml` (`compete`, `conflicts`, `genome`, ...) in a workspace that was never initialized now says the file does not exist and to run `beast init`, instead of `io: No such file or directory`. `beast conflicts` and `beast compete --jobs 3` were run on three real diffs of this repository: two disjoint ones applied cleanly together, two edits of the same line were reported as colliding, and no worktree was left behind.

- `beast compete --jobs N` applies and tests up to N candidates at once (default one at a time). The worktrees are still made one after another; only the apply and the test command run in threads, and the ranking does not depend on finish order. A test shows two candidates that can only pass by running together, and a CLI test shows the same ranking with `--jobs 2`. The test commands share the machine, so a fixed port or shared database can still collide.

- `beast genome` now reads the root `Cargo.toml`'s `[workspace] members` (a directory, or `dir/*`, minus `exclude`) instead of only the directories under `crates/`, so members in `tools/` or `apps/` are in the baseline and the drift report. A pattern it cannot expand (`**`, `?`, a `*` that is not the last segment, `..`, an absolute path) or a listed directory with no `Cargo.toml` is an error rather than a skipped crate. A workspace with no `members` list behaves as before. Tests on members outside `crates/`, an exclude, and each error; on this repository the baseline is unchanged.

- `beast conflicts <a.diff> <b.diff> ...`: applies diffs in the order given to one scratch copy of HEAD, through the run's applier and policy, and reports which diff does not apply after the earlier ones and which pairs touch the same file or symbol. It runs no test and applies nothing to the workspace; exits 1 unless every diff applies and none overlap. It shares the symbol-touch logic with `beast compete`. Unit tests on a collision, a disjoint pair and bad batches; a CLI test on exit codes, the text form and the untouched workspace.

- `beast intent <session>`: lists the requirement versions of a stored session (version 1 is the task, each follow-up is the next, with its event, time and the file or directory names it contains), the files the run changed, and the changed files that no instruction points at: not the same path, not under a named directory, not a named file's name, not next to a named file. An advisory drift signal from text alone; it reports "not assessable" when no instruction names a file or directory. Reads the record, appends no event, asks no model. Unit tests on the path words and the scope rule; an acceptance test on a run, a follow-up and an instruction with no path.

- Fixed: `fingerprint` kept no output when a background process held a pipe open after the command exited; it now keeps what was read. `--suggest` writes the case's `env`. `compete` names its worktrees per run, so concurrent runs no longer delete each other's. An escalated leg after `resume` with a follow-up keeps that leg's budget allowance instead of being charged the whole session's spend.

- Escalation (`max_escalations`, `model = "auto"`) now also continues a run that was stopped as stagnated, not only one the contract rejected, on the next stronger model with a note of what repeated. It stops when the stronger model stalls the same way, and a stagnated run records no lesson candidate.

- Fixed: the code index returned nothing for a workspace that itself sits under `.beast`, `target`, `.git` or `node_modules` (for example a sub-agent's worktree in `.beast/worktrees/<name>`), because the skip rule read the absolute path. It now reads the part below the index root. `beast compete` also reports the `file:symbol` places each candidate touches and which candidates overlap.
- Fixed: `fingerprint` normalizes a case's `expect_stdout` and `expect_stderr` with the same rules as the output, `--suggest` escapes strings by TOML rules, and `compete` counts a removed line that starts with `--` as a change.

- `beast mutate <FILE> --test-command CMD [--max N] [--timeout-secs S]`: runs a shell test command against small mutants of one git-tracked, unmodified file (`==`/`!=`, `<`/`>=`, `>`/`<=`, `+`/`-`, `*`/`/`, `&&`/`||` or Python `and`/`or`, TypeScript `===`/`!==`, `true`/`false`; Rust, Python, TypeScript/JavaScript, Go) and reports KILLED, SURVIVED or TIMEOUT with a score. The file is backed up to `.beast/mutate-backup/` and restored byte for byte after every mutant, on error, on panic and on SIGINT/SIGTERM; a leftover backup blocks the next run. A failing baseline exits 2; a completed run exits 0 even with survivors. The contract command runner can now be stopped, which kills its process group.

- `beast compete --test-command CMD <diffs...>`: each candidate diff is applied through the run's applier and policy in its own detached worktree, the command runs in each, and they are ranked (verified first, then by change size). Nothing is applied to the workspace. Exits 1 when none is verified.

- `beast fingerprint <spec.toml> [--record NAME | --against NAME] [--suggest]`: behavioral comparison of a reference and a candidate command over a set of cases, with regex normalization of nondeterministic fields, written `expect_*` requirements kept apart from behavior merely observed in the reference, and `[[case]]` suggestions from divergences. Exits 1 on any non-timing difference.

- `beast resume` now continues a rejected run on the next stronger model, under the same opt-in as `beast run` (`model = "auto"`, `max_escalations > 0`, a routed session). A named model is never replaced.

Stagnation:

- New: a file edited back to content it held earlier is counted. The second return adds a note to the tool result (`stagnation_warning` with `oscillating_file` and `returns`, and the note is put back when a session is rebuilt), and the fourth stops the run as blocked. Writing the same content again, or new content each time, is not counted. Only what a file holds after each of the run's writes is compared, so restoring the content it had before the run's first write is not seen. Unit test, and two acceptance tests (an edit-revert loop and a run of new content each time).

Limits:

- New: opt-in per-command resource limits for the shell tool. `shell_cpu_seconds`, `shell_memory_mb` and `shell_file_mb` in `.beast/config.toml` (0 or absent means no limit) wrap each shell command in `ulimit` before it runs. A command that hits the CPU limit exits 152 and one that hits the file-size limit exits 153, and the tool result says which limit it most likely was (the number alone cannot prove a signal). A limit that cannot be applied refuses the command (exit 125). A process killed by a signal now reports 128 plus the signal number instead of 1, for every shell command whether or not a limit is set (tested with no limit). An inherited hard CPU limit equal to `shell_cpu_seconds` no longer refuses the command: the limit holds and the kill is a plain SIGKILL. Acceptance test with a CPU-bound command and a large write.
- New: a contract's optional `[budget]` table (`max_input_tokens`, `max_output_tokens`, `max_requests`, `max_cost_micros`, `max_tool_calls`, `max_wall_ms`, `max_loop_turns`, each at least 1; unknown fields refused). It can only tighten: the effective budget is the field-wise minimum of the run's budget and every bound contract's, standing contracts under `contracts/protected` included. `contract_bound` and `session_resumed` events carry `budget_tightened` (field, from, to), and `beast plan` shows the effective budget. Seven acceptance tests.

Architecture:

- A contract can now gate a run on architecture drift: a `command` requirement that runs `beast genome drift` with `expect_exit = 0` is satisfied while the dependency graph matches the baseline, rejected on a new or removed edge (exit 1), and rejected when there is no baseline (exit 2). No new requirement kind: the existing one is exercised by a CLI test through the real binary.
- New: `beast genome snapshot [--overwrite]` and `beast genome drift`. The snapshot records the workspace's crate dependency graph (normal, dev and build edges kept apart; an edge is a dependency whose package name matches a workspace member, with `package =` renames and `workspace = true` resolved) in `.beast/genome.json`, sorted and with no timestamp. Drift lists crates and edges added or removed since the baseline and marks an added edge that a declared `architecture.toml` boundary forbids (the same first-rule semantics as the boundary check). Exit 1 on any drift, 2 with no or a broken baseline, 8 when `snapshot` would replace an existing baseline without `--overwrite`. Run on this repository: 11 crates, 21 edges, no drift against its own snapshot. Index, runtime and CLI tests, including one through the real binary on a two-crate workspace.
- The shell write guard now watches `.beast/genome.json`, so a shell command cannot rewrite, delete or plant the baseline (the file tools already refused `.beast/` writes). Tested, and the test fails without the entry.

CLI:

- The symbol index now records path calls (Rust `math::add()` and `crate::m::f()`; `calc.add()`, `math.add()` and `pkg.Add()` when the first segment is a module, namespace or package the file imports), method calls (`obj.add()`), and calls in the arguments of standard Rust macros (`assert*!`, `debug_assert*!`, `dbg!`, the print and format family, `write!`/`writeln!`, `vec!`, `panic!`, `todo!`, `unimplemented!`, `unreachable!`), each with a form (`Bare`, `Path`, `Method`). `beast callers` prints bare calls as before, then path calls labelled `(path math::add)`, then method calls labelled `(method, receiver type unknown)`. `beast tests-for` keeps bare and path matches direct and reports a method-only match under a new inferred rule, `calls_changed_name_as_method`, ranked before the import rule. The `code_index` tool description and the `tests-for` caveat say the same. Tests per language for path and method calls, Rust macro arguments (and the cases that record nothing), the ranking, and a CLI test through the real binary.
- New: `beast tests-for [FILES...] [--json]` lists the tests a change can affect, from the symbol index. The index now records test sites: Rust `#[test]` and `#[...::test]` functions (not `#[cfg(test)]`), Python `def test*` in `test_*.py` and `*_test.py`, Go `func Test*` in `*_test.go`, and whole `*.test.*` and `*.spec.*` JS/TS files. A test is selected when it is in a changed file, when a bare-name call inside it names something a changed file defines, or, marked inferred, when its file imports a changed file; results are ranked in that order, each with a reason. With no files it uses what `git status` lists as changed. It runs nothing and exits 0 with `no affected tests found` when none match. Ten index unit tests, one of which pins the macro and path-call gap, and a CLI test through the real binary.
- New: `beast debug <session>` explains how a stored session ended, from its events and certificate and without asking a model: the events that stop, redirect or limit a run (stagnation, budget, a denied capability, a claim conflict, a provider failure or failover, a truncated reply, an escalation, a resume) each with a one-line meaning and its redacted payload; the checks the contract did not accept; new failing tests; tool errors counted by tool; and the last five tool errors with their output cut to 300 characters. Reading it appends no event. Acceptance tests on a stalled run and on a rejected run, and a CLI test on a stalled session and an unknown id. A `run` or `resume` that does not end in success now prints `` `beast debug <id>` explains how this session ended `` on stderr; stdout and the exit code are unchanged.

Failure immunity:

- New: `beast lessons list --candidates` prints only the lessons that have no invariant yet, so a person can find the candidates a run recorded. One CLI test.
- A run that the contract rejected and a stronger model then fixed (verdict Verified after at least one escalation) records a candidate lesson: signature is the id of the first check found `Unmet` (else the first `Blocked`; a skipped or not applicable check, a new failing test, or an id with a space names none), root cause is the checker output of the first rejection cut to 1,000 characters and redacted as a whole, and the invariant is empty. A `lesson_candidate` event names it. One candidate is kept for each signature, so a later fixed run on the same check adds none, and a run that was never rejected adds none.
- A candidate has no invariant, so it reaches no prompt and no tool result: `lesson_notes` skips any lesson whose invariant is empty. A person writes the text with the new `beast lessons promote <id> --invariant "<text>"`, which refuses an empty invariant and an unknown id and redacts what it stores. Model text cannot promote a lesson.
- Tested through the run loop (candidate recorded with the first rejection's cause, no duplicate for the same signature, nothing recorded for a clean run, an empty-invariant lesson naming a failure adds no note) and through the CLI (`lessons add` with an empty invariant, `promote` refusing empty and unknown, then success). No live model has been asked to act on a promoted lesson.

Release:

- New: `beast sbom --licenses` adds the license each package declares, read with `cargo metadata --format-version 1 --locked --offline` (`--locked` keeps `Cargo.lock` unchanged, `--offline` keeps it off the network). A declared license becomes a CycloneDX `expression` only when it parses as an SPDX expression of ids from a built-in list of about fifty common ones (with `AND`, `OR`, `WITH <exception>`, a trailing `+`, balanced parentheses; a legacy `/` is read as OR); anything else (`Proprietary`, `MIT/`, a dangling operator, an id the list lacks) is kept as a license name, not claimed as an id. Two packages with the same name and version are skipped on both sides. A package with only a `license-file` gets none, and `metadata.properties` records `N of M components`. Every package of the lockfile must be in Cargo's cache, including ones for other platforms that a build does not fetch, so the error says to run `cargo fetch --locked`. Run on this repository after `cargo fetch --locked`: 387 of 387 components got a license, all valid SPDX text. Unit tests for the merge and the license text, and a CLI test that runs real cargo on a throwaway crate and checks `Cargo.lock` is byte-for-byte unchanged.
- New: `beast sbom` prints a CycloneDX 1.5 JSON bill of materials for the workspace's `Cargo.lock`: one component for each locked package with its package URL and the SHA-256 checksum the lockfile holds, packages with no source marked `beast:local_path_package` (the lockfile cannot tell a workspace member from a path dependency outside the workspace), and the dependency edges. It carries no timestamp, so one lockfile gives the same bytes every time. It reads the lockfile and writes nothing. It has no licenses, suppliers, vulnerability data or signature, because the lockfile has none. Registry, sparse registry (the crates.io sparse index needs no repository URL), and git sources get a package URL. Tested on small lockfiles (registry, other registry, sparse, git, local path package, two versions of one crate, a name clash) and through the CLI; run on this repository's lockfile it listed all 387 packages and every dependency reference resolved.

Stagnation:

- The digest the escalation stop compares hashes each finding on its own before combining them, so one finding whose output holds a newline and a finding-shaped line can no longer equal two findings. Unit-tested.
- Escalation stops when a stronger model's attempt is rejected with exactly the findings the previous attempt was given (same unsatisfied checks, details and new failing tests, compared as a digest of the uncut findings, so a change past the 3,000 character cut of the message the model sees still counts): an `escalation_stopped` event records the reason and no further tier is asked. Tested with a third tier added through `.beast/models.toml`. Findings that differ only in changing output (a timing, a temp path) look different and do not stop it.
- The repeated-error signal reads each standalone number in the first 200 characters of an error as `#`, so `main.rs:12: error` and `main.rs:48: error` count as the same error. A number is collapsed only with a space, `:`, `=` or `,` on each side; any other neighbour (a letter, `_`, `.`, `-`, `/`, a bracket) keeps its digits, so `chunk1.txt`, `1.txt`, `download (1).txt` and `E0308` stay different errors. Unit-tested on the streak; the run-loop acceptance test is unchanged and passes.

Code intelligence:

- `beast_index::index_path_cached` keeps each file's symbols and imports with a hash of its text and parses only files whose hash changed; a deleted file leaves the cache. The `code_index` tool uses one cache per workspace for the life of the process. Every file is still read and hashed on each call, so an edit between two calls is always seen, including one of the same length. Tested: the cached result equals a fresh index after no change, a same-length edit and a delete, and a run that asks the index, writes a file, and asks again sees the change. Not measured for speed; the saving is the tree-sitter parse of unchanged files.

Context, compaction:

- `digest_of` is split into small helpers (carry-over of an earlier note, the main argument, one line per call, the rendering) after the review tool rated it complex. No change in what it prints; the unit tests are unchanged and pass. `beast-context` now depends on `serde_json` directly (it was a dev dependency).
- The `context_compacted` event records `calls_listed`, the number of tool calls the note lists, and the compaction acceptance test checks it against the dropped turns in a real run loop.

Context, compaction:

- The note that replaces dropped turns now lists the tool calls those turns held: name, main argument (`path`, `command`, `pattern`, `query`, `name`, or `task`, cut to 80 characters), and `ok`, `error` or `no result`. At most 60 lines; older calls are counted ("N older tool calls are not listed.") and the lines are carried over when the note is itself compacted later. Mandatory requirements are still repeated verbatim. Unit-tested on the note; no live model was asked whether it uses the list.

Docs, model limits:

- README has a `models.toml` card for `claude-sonnet-5-5` with the window, max output and prices from the vendor's models overview (read 2026-12-08), and lists the other Claude 5.x ids. Not probed live, so `verified_limits` stays false. KNOWN_ISSUES now notes that the built-in seed prices look about 1000 times below their field's unit.

Providers, model card output limit:

- A model card may state `max_output_tokens` in `.beast/models.toml`. The run lowers the config's `max_output_tokens` to it for the request (`max_tokens`, the request time limit, and the `output_truncated` event) and again after a failover to another model. The card never raises the cap, and a missing or 0 limit changes nothing. The built-in cards state no limit, because none was probed. Tested with the scripted provider and a unit test of the rule; no live API was called.

Providers, thinking blocks:

- The Anthropic adapter now keeps thinking. `ContentBlock::Thinking` (text and signature) and `ContentBlock::RedactedThinking` are parsed from the SSE stream in stream order, recorded in `model_response`, rebuilt on resume, and sent back unchanged and in their original position. A block with no signature is not sent, because the API would refuse it. The session's recorded thinking text is not redacted, since changing a block makes the API reject the request. The OpenAI adapter and the subscription CLI renderer leave thinking out. Context estimates count it.
- When a session resumes on a different model (an escalation), thinking blocks from the earlier model are dropped from the replay unless the turn was cut off in the middle of its tool calls. Tested with fixtures only: the parser, the request body, the redaction exception and the drop rule each have a test. No live API was called, so whether the API accepts the replay is not shown.

Tests:

- Fixed: the wait in `write_exe` gave up after five seconds without saying so. It now panics naming the file that is still held open, and a test covers it.

Docs:

- Fixed (tests): a fake CLI written by a provider test could fail to run with "Text file busy" when another test thread forked while the file was open for writing. `write_exe` now waits until no process holds the file open, and a test shows the failure and the wait. It failed once in CI on a docs-only change.
- README and the `[agents]` doc comment now say that `max_delegations` caps the sub-agents of the whole run (resumes included, tested) and that a role needs `model = "auto"` to be routed and escalated.

Sub-agents, model choice:

- Tested: a sub-agent whose role has `model = "auto"` and whose standing contract rejects it continues on the next stronger model, within its share of the parent's budget; its change comes back only after that leg verifies. A role without `model = "auto"` does not escalate: a child is given the model its parent was routed to. `RunRequest.child_escalation_scripts` is the test seam, like `child_scripts`.

Sub-agents, lease and clock:

- Fixed: a parent that lost its session lease while a child ran took the loss for a git failure, settled that child into the session another run now held, and went on with a new model turn. The loss now ends the parent run at once and writes nothing more. Found by a new test that takes the lease while a child runs.
- Tested: a wave that would start after the parent's wall clock ran out is not run; its agent is recorded as failed with "wall clock" and nothing is applied.

Sub-agents:

- Added: `spawn_agent(role, task)` runs a child session. It is offered to the model only when `[policy] allow = ["spawn_agent"]` is set and `budget.max_delegations` is above 0. The default is one agent, as before.
- Added: five roles. `implementer` and `test_engineer` may write. `investigator`, `reviewer`, and `security` are read-only. A child can never spawn, write policy or evaluation criteria, or read secrets, whatever the parent holds.
- Added: a child runs in a detached git worktree of the parent's `HEAD`, under the parent's hooks, filter packs, and standing contracts, with the budget the parent has left. What it spends counts against the parent. The worktree is removed when it ends.
- Added: a writing role's change comes back as a diff applied to the parent under the parent's policy, file claims, and hooks, all files or none. A diff that cannot be applied is returned to the parent as text.
- Added: a child that changes files outside its worktree is recorded as failed and nothing it made is applied. A change to the parent's policy or acceptance files is put back.
- Added: `[agents.roles.<role>]` in `.beast/config.toml` sets a role's `model`, `max_requests`, and `max_tokens`.
- Added: agent rows with a lifecycle (`queued`, `running`, `done`, `failed`, `cancelled`, `crashed`). Stopping the parent stops the child. An agent whose parent run died is marked `crashed` and its worktree removed at the next run or `beast agents`.
- Added: several `spawn_agent` calls in one model turn run as a batch, at most `[agents] max_parallel` (default 2; 0 or 1 means one at a time) at once. Each child gets an equal share of the requests, tokens, cost, and tool calls the parent has left, with one tool call per spawn call held back. A child that waited for a place gets only the wall time the parent still has. Diffs are applied in call order after every child has ended; a later diff that clashes with an earlier one is not applied and names that agent.
- Added: a `spawn_agent` call with the same role and task as an agent of the session, or as an earlier call of the turn, is refused, starts nothing, and is not counted as a delegation.
- Added: an `agent_batch` event, and `max_parallel` in `beast agents`.
- Added: `spawn_agent` takes `id` and `after`. The calls of one turn are levelled into waves by their dependencies. A dependent starts after its dependencies ended, in a worktree that holds their applied changes, and is given their summaries. A dependent of a call that failed, or whose change was not applied, is cancelled with the reason. A cycle, an unknown or repeated id, and a call that waits on itself are refused before anything starts. An `agent_graph` event lists the waves.
- Changed: a child in its private worktree takes and honours no file claims. Its change still reaches the parent only as a patch applied under the parent's claims.
- Added: the scripted provider takes a `tools` step that returns several tool calls in one reply.
- Changed: `beast agents` lists whether sub-agents are enabled, the roles, and the agents recorded in the workspace. It printed a fixed note.
- Fixed: a command whose output was piped to a reader that left early (`beast agents | head`) panicked. It now stops quietly with status 141.
- Fixed: nested `compose` calls skipped the run's hooks and the tool-call budget. A pre-tool hook now sees each nested call (tool name, path, command) and a failing one refuses that call; a post-tool hook runs after each nested call that ran; each nested call counts against `max_tool_calls`; a compose inside a compose is refused before anything runs.
- Fixed: a sub-agent's shell could plant `core.fsmonitor`, a filter driver, or a hook in the `.git` it shares with the parent, and the harness's own `git diff`, `status`, `add`, or `worktree add` would run it outside the policy (confirmed with a planted fsmonitor). The config, hooks, and `info/` of `.git` are now copied before each wave and put back after it, a change fails that wave's children, and every harness git call goes through `beast_tools::git_in`, which turns off the fsmonitor and the hooks directory, empties the filter drivers the repository's config names, and passes `--no-ext-diff --no-textconv` on diffs. Global and system git config is untouched.
- Changed: the test `perf_and_rr_are_not_available` asserted that this machine has no `perf` or `rr`, which failed on a CI runner that ships `perf`. It is replaced by a test that `doctor` reports `perf` and `rr` exactly as the probe finds them; the probe itself is still tested with `true`, `false`, and a missing name.
- Added: `.github/workflows/test.yml` runs `cargo fmt --check`, clippy with warnings denied, and the workspace tests on Ubuntu for each pull request and push to `main`. Its first run failed because the runner blocks unprivileged user namespaces, so the shell tool refused to run (as designed, it fails closed); the workflow now lifts that restriction on the runner and probes `unshare` and `bwrap` before the tests. There is no macOS job: the macOS-only tests and the SwiftUI app have not been run on a Mac.
- Changed: `beast evolve` and `beast dap` say what they do in `--help`. `evolve` writes at once with no evaluation gate (it said "propose"); `dap` refuses every debugging request. `doctor` lists `debug_adapter` as unavailable, the `IMPLEMENTATION_STATUS.md` DAP row says that what is verified is the refusal, and `ROADMAP.md` and `TESTING.md` match the tree.
- Tested: a sub-agent with `filesystem_sandbox = true` sees only its own worktree. A shell command that writes `../../../a.txt` and plants a git config and hook leaves the parent untouched and the wave reports no breach; the same command with the sandbox off fails the child. Git cannot run inside the sandboxed child, because the worktree's git dir is not mounted.
- Changed: the file list a dependency passes to its dependents is cut to 20 names of 120 characters and redacted.
- Fixed: the CLI's `println!` override rejected a bare `println!()`. It now prints an empty line, as `std::println!` does.
- Fixed: the shell guard removed an empty guarded directory that existed before the command, and a guarded file past the 2,000-file watch limit.

Routing:

- Added: `max_escalations` in `.beast/config.toml` (default 0). With `model = "auto"`, a run whose contract check rejected its work is continued on the next stronger model of the same provider, up to that many times. It resumes the same session with the checker's findings as a message (not a mandatory instruction), records `model_escalated` and, when no stronger card is left, `escalation_stopped`, and keeps counting against the run's original budget: an escalation buys no new one. A named model is never replaced.
- Added: `beast_provider::next_stronger`.

Wiring existing parts into the run:

- Added: `model = "auto"` in `.beast/config.toml`, or `--model auto`, lets the router choose the model for a run. Candidates are the registry cards of the configured provider, with `.beast/models.toml` applied and recorded request outcomes as statistics. The choice is stored as a `model_routed` event with its reasons and fallbacks.
- Added: when a model request fails with a provider error, a routed run moves to the next model in its route, records `provider_failover`, and continues. A user stop does not fail over. A resumed session keeps its stored model and has no fallbacks.
- Added: the `code_index` tool. The model can ask for the definitions of a name, its callers, and the files a change to it reaches. It was reachable only through `beast index` and `beast lsp`.
- Removed: `spawn_agent` from the tools offered to the model. The default policy denies it and nothing schedules a second agent, so every call failed.
- Added: `[policy]` in `.beast/config.toml` with `allow` and `deny` lists of capability names. The run's policy was the built-in default with no way to change it. A name in both lists is denied.
- Fixed: a shell command could rewrite `.beast/config.toml`, hooks, filter packs, contracts, `contracts/protected`, and `eval/holdout`, which the file tools refuse. Those files are recorded before a shell call and put back after it, and the call is marked failed, unless the policy grants `write_policy` or `write_eval_criteria`.

Bug hunt, run loop and store:

- Fixed: a run that weakened a test and committed the change was verified. The diff was taken with `git diff HEAD` at the end, which a commit empties. It is taken against the revision the run started at.
- Fixed: without `--test-command` a run took no diff at all, so a contract with `protect_tests = true` verified a run without checking any test file. In a clean git tree every run takes a diff now.
- Changed: a contract with `protect_tests = true` and no diff ends `incomplete` with a skipped `test_integrity` check. It was `verified`. This is the case outside git, in a tree with uncommitted changes at the start, and for `beast verify` without `--diff`.
- Fixed: two runs in one workspace could fail with `database is locked`, leaving a session marked running. An event append read first and took the write lock second. It takes the write lock first.
- Fixed: a read error while appending an event started a second hash chain at `genesis`. It is returned as an error.
- Fixed: a file claimed by a run that crashed stayed claimed for good, and every later write to it was refused. A claim whose session holds no live lease is dropped.
- Fixed: a run that lost its session lease released the claims of the run that took the session over. Claims are released only by the lease holder, with the lease, in one transaction.
- Fixed: `max_requests = N` allowed N + 1 requests.
- Fixed: the input-token estimate counted only the system text of each request, and the output estimate ignored tool-call arguments, so a run that wrote large files stayed far under its token and cost limits. Both count the whole message.
- Fixed: a run with no contract listed every failing test as a new failure, including those the baseline had.

Bug hunt, verification, filters, and provider streams:

- Fixed: the protected-path and test-weakening checks read only `+++ b/` lines. A deleted test file, a rename, a mode change, a quoted file name, and a diff made with `--no-prefix` were not seen. They are read now, and a deleted test file is a finding.
- Fixed: a removed line starting with `-- ` or an added line starting with `++ ` was read as a file header, which moved later findings to the wrong file or lost them. A hunk's content is counted from its `@@` line, so the two together are content too.
- Fixed: the test-weakening check missed `#[ignore = "..."]`, `@pytest.mark.skipif`, `it.skip(`, `t.Skip(`, and an assertion replaced by `assert!(true)`. An assertion inside a comment no longer counts as one.
- Fixed: `src/websecurity/` was treated as the protected `security/` directory, and `contest.rs` and `latest.py` as test files. Paths are compared by component.
- Fixed: a `file_contains` requirement with an empty text was met by any file, and it read a path through a symbolic link that left the workspace.
- Fixed: test names were read wrongly from coloured output and from a pytest parameter containing ` - `, so the same failure counted as a new one. A pytest collection error was not counted as a failure.
- Fixed: the output filter removed every later copy of a repeated line across the whole output, so the second of two identical errors vanished. Only a run of the same line is collapsed, with a count.
- Fixed: the filter kept one line after an error and none of the end of the output, so a compiler note or a final summary was cut. It keeps three lines after and the last three lines. `fatal` counts as an error word.
- Fixed: a command whose own output had a line starting `exit_status:` could be read as the harness's status line. Such a line is prefixed `output> `.
- Fixed: an `error` event in an Anthropic or OpenAI stream, and an error body sent with status 200, ended as an empty successful reply. They are returned as errors.
- Fixed: two OpenAI tool calls sent without an `index` were merged into one. A tool call with no arguments is `{}`, not an empty string.
- Fixed: a character split across two network reads became replacement characters. The bytes are decoded once the stream ends.
- Fixed: context compilation dropped a mandatory component as a duplicate when an optional one with the same text and a higher priority came first, and the optional copy could then be cut for the budget.

Bug hunt, permission layer:

- Fixed: `write_file` and `apply_patch` followed a symbolic link whose target did not exist yet and created the target, anywhere on the machine. Such a link is now refused.
- Fixed: with the filesystem sandbox on, a shell command could write `.git/config` or a hook, and the `git status` BEAST runs on the host afterwards executed it outside the sandbox. `.git/config` and `.git/hooks` are read-only in the sandbox, and the file tools refuse any path under `.git/` without `WritePolicy`.
- Fixed: `beast evolve` wrote into `eval/holdout`, `security/`, and `contracts/protected` when the path reached them through `..`, a symbolic link, or another letter case, and it wrote `.beast/` and `.git/`. The guard now also checks the resolved path.
- Fixed: `search` printed lines from `.env` and other files `read_file` refuses, and `apply_patch` rewrote them. Both now apply the secret-path rule. A matching line is cut at 400 characters.
- Fixed: redaction missed `DB_PASSWORD=...`, `client_secret=...`, `secret_access_key`, a quoted JSON key, a quoted value with spaces, an opaque token after `Authorization: Bearer` or `Basic`, and the password in a URL.
- Fixed: `read_file` panicked on a file over 200,000 bytes when the limit fell inside a multi-byte character.
- Fixed: `apply_patch` failed on any diff that changed two files, read an added line starting with `++ ` as a file header and reported success while dropping lines, and skipped a file deletion without saying so. A patch that deletes a file is now refused whole.
- Fixed: a shell call waited for a job left running with `&` past its time limit, and waited the full run of a job started with `setsid`. In the sandbox, `timeout_secs: 0` meant no limit and the output was not capped.
- `beast doctor` has a `subscription_runs` entry: what a run through an official CLI does, and that it is read-only through Claude Code.
- Fixed: a subscription CLI was started in the directory `beast` was called from, so with `--workspace` it worked on the wrong directory. It is started in the run's workspace. Found by a live run whose CLI tried to write into the caller's directory and was stopped by its own permission check.
- Fixed: a run through a subscription CLI was recorded with the configured model name, `mock-fast` unless one was set, though the CLI chooses its own model. The session, its events, and the certificate now name `claude-cli`, `codex-cli`, `gemini-cli`, or `cursor-cli`. Found by the first live run through Claude Code.
- New: `beast lessons list` prints every lesson stored in the workspace.
- A run that ends normally with no contract, or with an incomplete one, now has status `unverified`. It was `interrupted`, which read as a run that was cut off. Stored tasks with the old status still load.
- Fixed: `beast init` replaced an existing `.beast/config.toml` with the defaults. It now keeps the file. It also no longer writes a boundary rule for `beast-kernel` into every workspace, or a `.beast/contracts/workspace.toml` that nothing read. A workspace with no rule file has no boundary rules.
- Fixed: a filter compiled its regular expressions on every call. Each pattern is now compiled once per process. `beast benchmark` in a debug build went from 6.1 seconds to 0.2 seconds for 201 applications.
- Fixed: the `git` tool and the dirty-file check ran `git` with the caller's environment. They now use the same scrubbed command as the status reader, and the tool refuses a mutating subcommand through the shared check.
- Fixed: the test-weakening check counted one assertion per line, so removing one of two on a line was missed. It counts each.
- Fixed: `beast serve` answered every path with the status page, could wait forever on a client that sent nothing, stopped at the first bad connection, and accepted an address other machines could reach while having no sign-in. It now answers 404 for an unknown path, gives a client two seconds, keeps serving after a bad connection, and refuses an address that is not loopback (a host name such as `localhost` is resolved, and every address it names must be loopback). Details on the page are written as text.
- Removed the unused `async-trait` dependency from `beast-runtime`.
- Standing contracts. Every `*.toml` file in `contracts/protected/` is checked on each run and each `beast verify` in the workspace, with the task's contract or without one. A contract with `paths = [...]` applies when the diff touches a listed prefix and is reported `not_applicable` otherwise. Their requirement ids are prefixed with the contract id. A file that does not parse stops the run before a session is created.
- Fixed: `write_file` and `apply_patch` could write under `contracts/protected/` and `eval/holdout/`. The default policy denied `WriteEvalCriteria`, and no tool asked for it. Both tools now refuse those paths without it.
- A failed tool result that contains a stored lesson's signature carries that lesson's invariant, once per lesson per session, and a `lesson_matched` event records it. A resume puts the note back on the same result.
- Fixed before release: a second test measurement that could not run ended the whole run. It is now recorded in the `recheck` event with its error, and the verdict keeps the first measurement.
- When `--test-command` shows a failure the baseline did not have, the command runs a second time. A `tests_measured` event with phase `recheck` lists the new failures that did not fail again as `not_reproduced`. They still count as new failures and the verdict does not change.
- A daily cost limit for the workspace. `budget.max_cost_micros_per_day`, 25 dollars by default, is compared with the estimated cost of every session in the workspace's database over the last 24 hours. A run over it stops with `budget_exhausted` before it asks the model again. Zero sets no limit.
- `verify` and `beast review` list source that branches on a test's own values: an added source line that holds two values one test assertion also holds, within three added lines and next to a comparison. A tested lookup table looks the same, so the finding is recorded as the `hardcoded_scan` check and `hardcoded_test_values`, and never changes a verdict or an exit code.
- One session keeps at most `raw_output_bytes` of shortened shell output in full, 2 MiB by default. Past that a shortened result says its full text was not kept instead of naming an id. Zero keeps none.
- Starting an SSH worker retries a "text file busy" error for up to a second.
- A contract `command` requirement accepts `max_seconds`. A command still running at the limit is killed with its children and the requirement is unmet. A contract without the field serializes as before, so stored contract hashes do not change.
- Fixed: contract commands ran on the async thread with no lease heartbeat, so a check longer than 60 seconds let the session lease lapse while the run was still verifying. Verification now runs on a blocking thread with the heartbeat.
- A shell result that a filter shortened is stored in full, redacted, in a `tool_output_raw` event. The shortened result names its call id, and the model can read the full text, or only the lines containing a string, with the new `tool_output` tool. `beast output <session> <call>` prints it.
- Fixed: a contract with no requirements could be verified when a failure-set or integrity check was satisfied. It is now incomplete, as an empty contract always should be.
- `verify` scans the diff for stub markers added to source (`todo!(` and `unimplemented!(` calls). Under `protect_tests` the run is rejected; otherwise the finding is recorded. `beast review` lists them as `added_stubs`.
- A second stagnation signal: when one tool returns the same error three times in a row, whatever the arguments, the third result carries a note telling the model to change approach, and a `stagnation_warning` event is written. At six the run stops as blocked.
- The diff a run takes from git includes files the run created. The tree must have no untracked file at the start for the diff to be taken.
- `beast run --test-command C` runs the tests before and after the run. The failing tests become the baseline and current failure sets the contract is verified with, and a `tests_measured` event records each run. In a git tree that was clean at the start, `git diff HEAD` at the end is the diff for the test-weakening check. A resume measures again with the stored command.
- New command: `beast test [--command C] [--baseline F] [--write-baseline F]` runs the tests and names new, known, and fixed failures. Its output feeds `verify --baseline-failure` and `--current-failure`.
- New command: `beast review [--base REV | --diff F]` checks a change for protected paths, weakened tests, and broken crate boundaries without a model. It exits 1 when one is found.
- Fixed: a new run created its session row before it took the session lease, so a second process could resume the session in between and the first run then failed. The lease is now taken first. Found by a new test that races two `beast` processes on one session.
- The failure sets and the diff a run is verified with are stored in a `verification_inputs` event. A resume that passes none uses the stored ones. Before this change a resume verified without them.
- Fixed: the Anthropic request capped every reply at 1024 tokens, and a reply cut at the limit was treated as complete, so a half-written tool call could run. `max_output_tokens` in the config, 8192 by default, is now sent as `max_tokens`. A cut reply writes an `output_truncated` event, its tool calls are answered with an error instead of running, and a cut text reply is continued.
- Fixed: a tool call whose arguments did not parse was sent back to the Messages API with a string as its input. It is sent as an empty object.
- The request time limit grows with the output cap: 30 seconds plus one second per 40 tokens.
- With `filesystem_sandbox = true`, files another session holds are mounted read-only for a shell call. `run_sandboxed` takes the list of such files.
- The model request and its failover moved out of `drive_leased` into `ask_model`. `drive_leased` is 238 lines. No behaviour change.
- Each tool is sent to the model with a JSON schema of its arguments. Before this change every tool had the same open schema. A call with a missing required argument or an argument of the wrong type is refused before the tool runs, with the argument named.
- In a git workspace a `shell` call reports the files it created, changed, or deleted, and they are claimed for the session like a `write_file` target. The `tool_result` event lists them under `files`.
- `apply_patch` claims every file it names before it runs. If another session holds one, the patch is refused whole and the claims it took are given back.
- Fixed: a multi-file patch whose later file was refused or did not match left the earlier files written. Every file is now checked before the first write.
- The run loop is split: `run_tool_call` runs one tool call and `finish_run` verifies and writes the certificate. `drive_leased` went from about 560 lines to 272. No behaviour change.
- The two-run claim test also runs with two `beast` processes.
- Fixed: `pre_tool` and `post_tool` hooks did not run for the `hypothesis` tool. They now run around it as for any other tool.
- Hooks see `BEAST_TOOL_PATH` and a redacted `BEAST_TOOL_COMMAND`. File contents and patch bodies are still withheld.
- The run loop reads `.beast/models.toml` for its cost estimate and compacts to three quarters of the model card's window when that is under `transcript_token_budget`. `context_budget` events record both numbers. `beast plan` and `beast compact` report the same budget.
- `write_file` claims its target before writing. `claim_file` is one SQL statement, so two connections cannot both take a free path. Before this change two live runs could both pass the claim check and both write.
- A tool call refused for lack of a capability writes a `capability_denied` event.
- `beast inspect` reports recorded, active, and invalidated memory, and whether the session row and the task row agree on the status.
- `beast model limits` shows `router_window`, the window the router keeps using whatever the catalog says. `beast verify --diff` prints the counterfactual class. `beast gaps` notes on stderr how many assertions it found. `beast contracts` notes a boundary rule that names no crate.
- New command: `beast model native <kind> <url>` parses a Gemini, Bedrock, or Hugging Face shaped reply served on loopback. Other hosts are refused.
- Fixed: `Store::task_status` returned the status with its JSON quotes.
- No public function is left without a caller.
- The model has a `hypothesis` tool. Proposals, support, and rejections are events in the session's hash chain. A hypothesis can cite a file, and a later change to that file rejects it. Live hypotheses are in the compiled context. `beast hypotheses <session>` lists them.
- `beast plugins` lists the capabilities each manifest in `.beast/plugins` would be granted. `beast mission --timeline N --keys jk` moves the selection.
- Wired into the run loop: file claims, per-model request statistics, workspace filter packs from `.beast/filters/`, `pre_tool` and `post_tool` hooks from `.beast/hooks.toml`, file observations with invalidation when the file changes, and the counterfactual gate when a diff is supplied. Each was library code with no caller before.
- `filesystem_sandbox = true` in the config runs shell calls in bubblewrap. `.beast/` is read-only inside it.
- `write_file` and `apply_patch` refuse paths under `.beast/` without `WritePolicy`. Before this change a model could rewrite the config.
- Hooks run under the shell's network isolation and deny-list and are killed after 20 seconds. They see `BEAST_HOOK`, `BEAST_TOOL`, and `BEAST_TOOL_EXIT`. `run_hook` takes `isolate_net` and `env` arguments.
- Fixed: `beast tasks` skipped a session whose task row could not be read and still exited 0. Only a session with no task row is skipped now.
- New commands: `acp`, `mcp-call`, `mcp-tools`, `eval`, `lessons`, `contradict`. New flags: `graph --impact --cycles --definitions`, `model route --max-input-price`, `model limits`, `session import`, `session set-model`, `mission --find --timeline`, `verify --diff --baseline-failure --current-failure`, `init --contract`, `run --isolated`. `rewind` without a checkpoint id uses the latest one.
- `beast context` prints why each component was selected and the lint, duplicate, and topic-conflict diagnostics.
- `.beast/models.toml` overlays the model registry for routing and reports.
- Fixed: `import_cycles` compared file paths with import text and never found a cycle. It now resolves an import to an indexed file.
- Fixed: `mcp_list_tools` waited for the server to exit while holding its stdin open, and hung on a server that reads until EOF. It now uses the session helper with read timeouts.
- Removed `tool_result_body`, a stub nothing called, and the duplicate `status_label`.
- The run loop compacts the transcript when it is over `transcript_token_budget` (default 60000 estimated tokens). Before this change `compact` was called only by its own test.
- `beast resume --message` and `beast chat` send a follow-up message into a session. It is stored as a mandatory instruction.
- New read-only commands: `plan`, `tasks`, `memory`, `compact`, `tokens`, `inspect`, `compare`, `skills`.
- Fixed: memories shared one topic per class, so a second user instruction displaced the first in compiled context.
- `beast resume <session>` continues a stored session. Before this change it printed the session row and did not call the model. `beast session show <id>` still prints the row.
- `model_response` events now store the redacted assistant message and the cumulative usage. `tool_result` events store the call id. Sessions recorded before this change cannot be resumed and are refused with a message that says so.
- Fixed: Anthropic requests sent a tool call as an empty text turn and a tool result as plain user text. They now send `tool_use` and `tool_result` blocks, with the results of one assistant turn in one user turn.
- A run or resume holds a session lease with a heartbeat. A resume of a session that another run holds is refused and writes nothing.
- The contract is bound to the session in a `contract_bound` event with its SHA-256. `beast resume` reuses it without `--contract` and refuses a contract with a different hash.
- A tool call that has no recorded result is answered on resume with an error that says the outcome is unknown. The runtime does not run it a second time.
- Subscription spend through the official CLIs, under the contract in `docs/adr/0005-official-subscription-clis.md`. Commands: `beast subscriptions` and `beast connect <id>` for `claude`, `codex`, `gemini`, and `cursor`.
- Child-only removal of the API-key variables that move Claude, Codex, and Gemini onto API billing: `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `OPENAI_API_KEY`, `CODEX_API_KEY`, `GEMINI_API_KEY`, and `GOOGLE_API_KEY`.
- SwiftUI source for a native macOS app at `apps/macos`, built on a Mac with `apps/macos/build-app.sh`. It has not been compiled or launched in this environment. Linux cannot compile it. No `.app` is claimed.

## 0.1.0

First working slice.

- Cargo workspace, edition 2021, stable toolchain.
- Permission checks, path jail, budgets, secret redaction.
- SQLite event chain, checkpoints, session fork and export.
- Scripted provider plus OpenAI chat and Anthropic Messages streaming.
- Router with a single-model choice per profile. Parallel premium models are not launched.
- Filesystem, shell, patch, search, git read, HTTP, and compose tools.
- Context compiler, compaction, invalidation, and a linter for contradictions.
- Declarative token filters and built-in packs.
- Contracts, baseline versus new failures, test-weakening detection, evidence certificates.
- One-agent runtime, local worker subprocess, stagnation detector, architecture boundary check.
- CLI, one-shot mission-control view, and a local status page.
- Acceptance tests for the behaviors listed in `TESTING.md`.

Also in this tree:

- MCP `tools/call` is refused before it is written when policy denies the tool. A tool result cannot change the policy.
- The TUI has a key loop: q, j/k, tab. Tests drive it without a terminal.
- Experiment checkouts use `git worktree add --detach` under `.beast/worktrees`.
- Filter packs for docker, journalctl, and go test. A filter still cannot hide `panic` or `FAILED`, or change the exit code.

Also in this tree, from the twelve-agent pass:

- `beast mission --keys` replays the mission-control keys and draws a frame. `--interactive` stops when stdin is not a terminal.
- `handle_mcp_request` answers initialize, tools/list, and tools/call. A denied call does not run the tool.
- `run_sandboxed` does not fall back to a plain shell when the filesystem sandbox binary is missing.
- `accept_experiment` refuses a result when the primary checkout has moved.
- Rust symbols are parsed with Tree-sitter. Other languages stay on the line parser.
- OpenAI and Anthropic stream fixtures parse. Remote model cards stay unverified.
- Self-improvement cannot write holdout, security, protected contracts, or scorer paths. Verification rejects a diff that touches them.
- Hypothesis ledger, exact lesson lookup, an event timeline, and terraform, kubectl, and gradle filter packs.

Also in this tree, from the thirteen-agent pass:

- `beast mcp` answers JSON-RPC on stdin and stops at EOF. A denied tool call does not run.
- The mission loop can be driven by the next event. `q` quits. A non-terminal `--interactive` still refuses.
- Bubblewrap ran a command that wrote inside the work directory. The host parent did not gain the sibling file.
- Tree-sitter parses Python, TypeScript, TSX, and Go as well as Rust. A missing tree stays on the line parser.
- `commit_experiment_result` stores the summary only when the base revision still matches.
- An SSH worker plan is not spawned when the revision moved. A success that races a moved revision is `rejected`. There is no fleet.
- ACP-style `initialize`, `session/new`, `session/prompt`, and `session/cancel` keep the policy unchanged.
- Gemini, Bedrock, and Hugging Face fixtures parse `Hello`. Their live adapters stay off.
- Skills intersect the policy. Watchpoints drop a stale hypothesis from the prompt. Lessons can be copied between stores without changing a session. Hooks do not run without Exec. Pip, Maven, and CMake filters keep failures. Mined assertions are not a verdict.

Also in this tree, from the roadmap pass:

- `beast mission --interactive` quit on `q` when stdin was a pseudoterminal.
- `search_content` finds a comment the symbol index does not, without Tantivy.
- An LSP subset returns document symbols and rejects paths outside the workspace. A DAP subset refuses launch, attach, and breakpoints.
- MCP resources and prompts do not grant tools. ACP refuses credentials, file reads, and network permission.
- Up to four SSH workers run; a moved revision is not spawned.
- Gemini, Bedrock, and Hugging Face text can be fetched from localhost only. Other hosts stay disabled. Parsed limit rows stay `live: false`.
- Landlock ran in `beast-landlock-probe` and left the forbidden file unchanged. `perf` and `rr` are absent here.
- Lessons can appear in a compiled prompt. A test-only diff that removes a failure is `not_a_fix`. SWE-bench and Terminal-Bench still have no score.

Also in this tree:

- `beast experiment commit`, `beast lsp`, and `beast dap` call the existing handlers.
- Definition lookup returns an indexed location. DAP stack and thread requests stay unsupported.
- `session/list` does not echo prompt text. `completion/complete` is denied. `run_checked_experiment` refuses a shell and stores a summary only when the base revision still matches.
- `importers_of` lists inferred importers. `redact` covers `ghp_`, `github_pat_`, `AKIA`, and Bearer JWTs. A tampered session export is rejected. The context budget report names a kept mandatory item when the estimate is over budget.
- Clippy and rustfmt filters keep failures. `git status` is read-only. A cost ceiling cannot select a card above it or mark limits verified. An architecture test catches `app` depending on `kernel`.

Also in this tree:

- A task token that matches a lesson signature adds that invariant to the compiled prompt. An unrelated task does not.
- `beast experiment run` records a `true` program and refuses `sh`. `beast graph --importers` lists inferred importers.
- LSP references are file-level and labeled inferred. DAP `evaluate` and `variables` stay unsupported. MCP `logging/setLevel` is denied. ACP prompt text is redacted before it is returned. SSH plans that contain `ProxyCommand` are refused.
- Rust identifier calls are inferred symbols, separate from function definitions. A forked session can check that the parent hash chain still verifies.
- Secret paths such as `.env` are not returned or written without `ReadSecret`, and writes to them are refused. PEM private keys are redacted. An unverified snapshot cannot change a model card. A `not_a_fix` counterfactual keeps the verdict rejected. Make directory noise can be filtered without hiding `error:`.

Also in this tree:

- Mission control accepts `/` to filter recorded events. An empty query still shows every event. `q` quits only when search is closed.
- `beast search` prints literal workspace hits. An empty query exits with an error and does not read files.
- `callers_of` lists indexed call symbols. A definition of the same name is not a caller.
- `ddmin` reduces a line list against a caller-supplied predicate. It does not run a test suite.
- Checkpoint path diff lists files unique to each saved checkpoint and does not restore them.
- A run records one `context_budget` event. The text names the token estimate and contains no progress percentage.
- Shell lines that contain `sudo`, a pipe into `sh`, `chmod 777`, `rm -rf /`, or `mkfs` are refused before a process starts. Slack tokens are redacted. A card with a zero context window is not routed.
- LSP `workspace/symbol` returns indexed names only. DAP `stepIn` and `stepOut` stay unsupported. MCP `roots/list` is denied and does not echo the workspace path. ACP `session/load` does not read a file. SSH plans that contain `IdentityFile` or `ProxyJump` are refused. Experiment programs named `python`, `node`, `perl`, or `ruby` are refused before a worktree is created. Vitest `PASS` lines can be filtered without hiding `FAIL`.

Also in this tree:

- `beast callers` lists indexed call sites. `beast reduce --needle` keeps a `ddmin` subsequence of stdin and does not run a test suite.
- TypeScript, TSX, and Python identifier calls are inferred symbols. Method calls are not recorded.
- Event payloads are redacted before they are hashed. A GitLab `glpat-` token is redacted. `git push --force`, `git push -f`, a fork bomb, and `dd if=` are refused before a shell starts.
- An unknown model id is rejected and does not change `verified_limits`. Hover returns the indexed name and kind on that line, with no invented documentation. DAP `pause` and `terminate` stay unsupported. MCP `sampling/createMessage` is denied. ACP `fs/writeTextFile` does not create a file. SSH plans that contain `ForwardAgent` are refused. Experiment programs named `env` or `busybox`, or a program that starts with `-`, are refused.
- `g` and `G` move the mission scroll when search is closed. Jest `PASS` lines can be filtered without hiding `FAIL`. A text scan lists Rust tests whose bodies contain no assertion. Duplicate context bodies are reported and do not change what the compiler keeps.

Also in this tree:

- Go identifier calls are inferred symbols. Selector calls such as `pkg.Helper()` are not recorded.
- `beast gaps` lists Rust tests in a workspace file whose bodies contain no assertion. A path outside the workspace is not read. `beast checkpoint diff` prints paths unique to each checkpoint and does not restore files.
- `sessions_in_workspace` matches the workspace string exactly.
- A pipe into `bash` and `chmod -R 777` are refused before a shell starts. A Hugging Face `hf_` token is redacted. An empty provider name is rejected and does not change `verified_limits`.
- Document highlight returns the indexed name, kind, and line. It does not invent a column. DAP `disconnect` and `restart` stay unsupported. MCP `resources/subscribe` is denied. ACP `terminal/create` does not spawn. SSH plans that contain `DynamicForward` or `RemoteForward` are refused. Experiment programs named `curl`, `wget`, `nc`, `ncat`, or `socat` are refused before a worktree is created.
- Ctrl-d and Ctrl-u page the mission scroll when search is closed. A diff scan lists added tests that contain no assertion. A loop-turn stop records `loop turn limit`. A failed budget check records that check's own error. PHPUnit success lines can be filtered without hiding `FAILURES`. The word `assertions` in a count is not treated as an assertion failure. `assert_eq`, `panic`, and `FAILED` stay protected.

Also in this tree:

- `definitions_named` lists indexed definitions and skips call symbols. Home and End move the mission scroll when search is closed. `assertion_count` counts `assert!`, `assert_eq!`, and `assert_ne!` and does not count the word `assertions`. An npm token is redacted. DAP `setExceptionBreakpoints` and `breakpointLocations` stay unsupported.
- `beast session list` prints sessions for the command workspace only. `event_kind_counts` groups one session's events by kind.
- `shutdown`, `reboot`, and `poweroff` are refused before a shell starts. A card with a zero context window is rejected and does not change `verified_limits`. CTest start lines can be filtered without hiding `Failed`.
- LSP rename is refused and does not write a file. MCP `resources/unsubscribe` is denied. ACP `fs/readDirectory` does not list a directory. SSH plans that contain `GatewayPorts` or `PermitLocalCommand` are refused. Experiment programs named `ssh`, `scp`, `sftp`, or `rsync` are refused before a worktree is created. A tool-call stop records `tool call limit N reached`.

Not in this version: a live model-limit probe, a signed-in subscription CLI run, a compiled Mac app, a worker fleet, an official benchmark score, and a formal proof.
