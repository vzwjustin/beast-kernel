# Architecture

The runtime is the kernel. Models are replaceable. Tools are the only way the process changes the workspace. Verification does not trust the model's last sentence.

```
cli / tui / serve
        |
     runtime  ---- store (SQLite, hash chain)
        |
        +-- provider (scripted | OpenAI chat | Anthropic messages)
        +-- context compiler
        +-- tools  (permission check on every call, including compose)
        +-- filters
        +-- verify (contracts, baselines, test diffs)
        +-- index  (regex symbols, inferred imports)
```

Dependency direction:

- `kernel` depends on nothing in the workspace.
- `store`, `provider`, `tools`, `context`, `filters`, `verify`, and `index` depend on `kernel` and not on `runtime`.
- `runtime` composes them.
- `tui` and `cli` depend on `runtime`. `kernel` does not depend on a UI.
- `beast init` writes `.beast/architecture.toml` forbidding `beast-kernel` from depending on `beast-cli`, `beast-tui`, or `beast-runtime`. `beast contracts` checks that rule against `Cargo.toml` files.

## Execution

`execute` opens one provider for the whole turn. A scripted provider is not reconstructed per step, so its queue does not restart. Tool calls run on a blocking thread. The policy object is cloned into the tool context so a tool result cannot mutate grants.

Lightweight profiles force a delegation ceiling of zero. `spawn_agent` does not fork a process. The default policy denies it.

When the loop ends, the runtime appends a verification event, then reads the chain head, then writes an evidence certificate. The certificate hash is the SHA-256 of the certificate JSON with `certificate_hash` empty. The certificate says the checks were empirical.

## Persistence

SQLite uses WAL. Events store canonical JSON and a hash of `previous || newline || payload`. Checkpoints store file bytes by content hash. Restoring a checkpoint writes those bytes back. It does not undo a shell command that already ran.

## Context

Trust order is policy, user, repository, tool output, external, model. A lower-trust item does not replace a higher-trust item on the same topic. Mandatory items are kept even when the token budget is exceeded, and the compiler records that. `mark_stale` invalidates facts, hypotheses, observations, and assumptions when the source hash changes. User instructions, obligations, contracts, and decisions stay.

## What is intentionally absent

PostgreSQL, Redis, Kubernetes, a vector database, Wasmtime, Tantivy, eBPF, and a browser driver are not linked. Tree-sitter, a read-only LSP subset (symbols, definition, references, hover), and up to four SSH commands are in this tree. Imports stay inferred. `beast doctor` still reports live model APIs, formal proof, and a worker fleet unavailable.
