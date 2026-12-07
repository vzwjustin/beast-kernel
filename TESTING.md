# Testing

```bash
cargo test --workspace
```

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
- TUI: one frame contains the session id, and the text cockpit does not invent a percent.
- CLI: `doctor` reports sqlite and reports formal verification and tree-sitter unavailable; a typo task reports zero delegations.

## What is not tested

Live calls to paid providers. Those stay behind the operator's own keys. The HTTP tests use a local TCP server.

SWE-bench, Terminal-Bench, and holdout evaluations are not in this repository. `beast benchmark` times the cargo filter on a fixed fixture and records the input size and the preserved exit code 101.
