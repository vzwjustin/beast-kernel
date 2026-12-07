# BEAST

BEAST is a local engineering runtime for coding agents. A model proposes the next step. The runtime decides whether a tool may run, records what happened, and refuses to call the work verified unless a contract check actually passed.

The first slice is a Rust workspace you can run without a database server or a paid model. A scripted provider drives the same loop the HTTP providers use.

## What you can do

```bash
cargo build --release
./target/release/beast init --workspace .
./target/release/beast doctor
./target/release/beast run --task "fix the typo in the comment" \
  --script examples/noop.json --json
./target/release/beast mission --session <id>
./target/release/beast serve --bind 127.0.0.1:47321
```

`beast run` without `--script` calls an OpenAI-compatible or Anthropic Messages endpoint. Set `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`, or pass `--provider`, `--model`, and `--base-url`. The key is read from the environment and is not written into the session log.

`beast doctor` lists what this build can and cannot do. Unavailable items stay unavailable.

## Layout

| Crate | Role |
| --- | --- |
| `beast-kernel` | Types, permissions, budgets, redaction, evidence |
| `beast-store` | SQLite sessions, hash-chained events, checkpoints |
| `beast-provider` | Scripted provider, OpenAI chat SSE, Anthropic Messages SSE, router |
| `beast-tools` | Files, shell, patch, search, git read, HTTP, compose |
| `beast-context` | Context compiler, compaction, invalidation |
| `beast-filters` | Output filters that keep failures and the exit status |
| `beast-verify` | Contracts, baselines, test-weakening checks, verdicts |
| `beast-index` | Regex symbol index and crate-boundary check |
| `beast-runtime` | One-agent loop, workers, doctor, benchmark |
| `beast-tui` | Mission-control text and one Ratatui frame |
| `beast-cli` | `beast` binary |

## Verification

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
```

A green test run is evidence about this workspace. It is not a formal proof and it is not a claim of parity with another harness.

## License

MIT OR Apache-2.0. See `LICENSE`.
