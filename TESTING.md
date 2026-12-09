# Testing

```bash
cargo fmt
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --no-fail-fast
```

Tests that need the filesystem sandbox need `bwrap` on PATH (`apt-get install bubblewrap` on Ubuntu). One provider test, `status_text_decides_signed_in...`, can fail under heavy load and passes on a rerun.

The suite is the acceptance evidence for this build. Do not weaken a test to match a bug.

## What the tests cover

- Kernel path jail, symlink escape, budgets, redaction, profile inference.
- Filter packs: failures and non-zero exits survive, including a filter that tries to drop the word `error`. Raw mode returns the original text.
- Context: mandatory text survives a tiny budget, tool output does not override policy, compaction keeps a required sentence, stale hypotheses are marked, obligations are not.
- Verify: exit 1 rejects, a passing file and command verify, baseline failures are separated from new ones, dropping assertions or adding `#[ignore]` / `assert!(true)` rejects when tests are protected, a missing binary is unmet.
- Store: hash-chain tamper, checkpoint restore, contradicted hypotheses kept, lessons do not auto-reject.
- Tools: outside writes, symlink writes, stale hashes, claims, compose jail, HTTP deny, unified diff, secret redaction, shell exit or fail-closed, git commit refused.
- Provider: scripted determinism, OpenAI SSE tool-call assembly, one 429 retry, timeout text without the API key, Anthropic SSE, router profiles, registry overlay.
- Runtime acceptance: local OpenAI SSE session, mock edit plus contract, tool failure recorded, unauthorized write, network and compose, resume from recorded events (transcript rebuilt, interrupted tool call not re-run, tool-call budget carried over, wrong workspace refused), failover, model switch keeping a mandatory sentence, budget stop, stagnation versus stress, secrets and malicious grant text, failed contract, isolated workspaces, concurrent claims, worker exit 1, checkpoint and replay, plugin and self-improvement lock, lightweight delegation ceiling, benchmark and doctor.
- Sub-agents: roles and policy narrowing, worktrees, batches and the task graph (waves, dependents seeing applied changes, cancellation, bad graphs, budget shares), a child reaching outside its worktree, and a child planting a git config or hook that the harness would run.
- Compose: nested calls pass hooks and the tool-call budget, and a compose inside a compose is refused.
- Git: `git_in` does not run a planted fsmonitor, filter driver, or hook, and a plain git does (the control).
- TUI: one frame contains the session id, and the text cockpit does not invent a percent.
- Code index and reports: definitions, callers (bare, path, method and standard-macro calls), `tests-for` selection and its inferred rules, the architecture genome and drift (including a contract that gates a run on it), the SBOM and its licenses, `beast debug`, `beast intent`, `beast conflicts`, and candidate lessons.
- Escalation and stagnation: a rejected run continues on a stronger model on `run` and on `resume` and stops on identical findings, a repeated tool error stops with numbers normalized, and a file edited back and forth is warned about and then stopped.
- Limits and budgets: shell CPU, memory and file-size limits (Linux, `dash` only) and a contract's `[budget]` table that can only tighten a run.
- Commands that run other commands: `fingerprint` (normalization, requirements versus observations, timeout, stored records), `compete` (worktree isolation, ranking, nothing applied to the workspace) and `mutate` (restore after every mutant, SIGINT, SIGTERM and SIGKILL through the real binary). They are tested with `sh` scripts and throwaway git repositories, not against a real reference program.
- CLI: `doctor` reports sqlite and reports formal verification and tree-sitter unavailable; a typo task reports zero delegations.

## What is not tested

Live calls to paid providers. Those stay behind the operator's own keys. The HTTP tests use a local TCP server.

SWE-bench, Terminal-Bench, and holdout evaluations are not in this repository. `beast benchmark` times the cargo filter on a fixed fixture and records the input size and the preserved exit code 101.
