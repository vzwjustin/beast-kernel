# Benchmarks

`beast benchmark` measures one thing: the cargo output filter applied 200 times to a fixed compiler fixture.

The report includes:

- `duration_us` from `Instant`
- `bytes_in`, the fixture length once
- `bytes_out`, the filtered length
- `exit_code`, which stays 101
- `measured: true`

That number is not a token saving, not a cost per successful task, and not a comparison with another harness. Token estimates elsewhere are characters divided by four unless the provider response includes usage.

No SWE-bench or Terminal-Bench run is wired: they need datasets, network access and paid model calls, and nothing here downloads, runs or scores them. A comparison against another product requires the same model, permissions, budget, and environment, and this tree does not contain that run.

## Local suites and ablations (`beast bench`)

`beast bench run <suite.toml>` runs a suite of small local tasks and records, per task and repeat, whether the contract check gave the verified verdict, the status, model turns, tool calls, estimated tokens and cost, wall time and the session id. These are local suites: not SWE-bench, not Terminal-Bench, and no external score is claimed by the command, its output or its results files.

- A suite is a TOML file (see `bench/smoke.toml` and `bench/multistep.toml`). Each `[[tasks]]` entry has an `id`, a `fixture` directory (relative to the suite file; copied into a fresh temporary workspace for every run, with a one-commit git repository made from it), the `task` text, a `[tasks.contract]` in the same format as a `.beast/contracts/*.toml` file (at least one requirement; an empty contract is refused), a `mode`, and optional `tags`.
- `mode = "script"` replays recorded model replies (`[[tasks.script]]`, the format of `beast run --script`). It is offline, calls no provider and costs nothing, and its estimated cost is zero on the mock model cards. `mode = "live"` calls the provider configured in the invoking workspace's `.beast/config.toml` and may spend money, so a suite with a live task is refused unless `--live` is passed. No live task ships in this tree and none has been run.
- Every run goes through `App::run`, the path `beast run` uses. A task that errors (an unreadable fixture, a missing config for a live task) is recorded as a failed run with its error, and the suite goes on.
- `--repeat N` runs each task N times. `--out FILE` sets the results file (default `.beast/bench/<suite>-<unix ms>.json`); a path under `security/`, `eval/holdout` or `contracts/protected` is refused. `--keep-workspaces` leaves each run's workspace and records its path so `beast --workspace <path> debug <session>` can read it. `--require-all-pass` exits 1 when any run did not pass; without it the exit status is 0 whenever the suite ran.
- `--ablate key=value` (repeatable) overrides one setting for every run. Accepted keys: `budget.max_input_tokens`, `budget.max_output_tokens`, `budget.max_requests`, `budget.max_cost_micros`, `budget.max_tool_calls`, `budget.max_wall_ms`, `budget.max_loop_turns`, `max_escalations`, `transcript_token_budget`, `max_output_tokens`, `raw_output_bytes`, `model`, and `contract.protect_tests`. A key that touches policy, security paths, evaluation criteria, the network, sandboxing, agents, delegation or credentials is refused with a reason, and so is any key not on the list. There is no filter-mode setting in the configuration, so none can be ablated.
- `beast bench compare a.json b.json` prints the per-task and aggregate difference of two results files. It refuses results of different suites, and of the same suite id whose tasks or fixtures changed between the runs (the results carry a hash of the suite file and its fixtures). Wall time is recorded but never compared.
- In `script` mode two runs of a suite give the same verdicts and the same event-derived counts (turns, tool calls, token estimates, event totals and counts by kind); a test checks this. That is a property of replayed replies, not a measure of any model.
