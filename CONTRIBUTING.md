# Contributing

1. Read `AGENTS.md` and `IMPLEMENTATION_STATUS.md`.
2. Change the smallest crate that owns the behavior.
3. Add a test that fails before the change and passes after it.
4. Run `cargo fmt --all`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --workspace`.
5. Update `IMPLEMENTATION_STATUS.md` and `KNOWN_ISSUES.md` when a capability changes state.
6. Do not advertise a CLI command that is not implemented. The command list is the `Commands` enum in `crates/cli/src/main.rs`.

Configuration lives in `.beast/config.toml` after `beast init`. The schema is `BeastConfig` in `beast-runtime`. There is one schema version in the SQLite `meta` table. A migration is required before that version changes.

Shell completion:

```bash
beast completions bash
```

Supported shells are bash, zsh, and fish.
