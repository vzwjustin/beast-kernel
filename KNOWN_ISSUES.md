# Known issues

- Model context windows in the built-in registry are placeholders. `verified_limits` is true only for the mock cards this repository owns. Live cards must be treated as unverified.
- Token counts are `(chars + 3) / 4` unless the provider returns usage. Cost is estimated from the card and is separate from a provider invoice. The current estimator uses `div_ceil`.
- Shell isolation is `unshare --net --map-root-user` or a fail-closed refusal. It is not a filesystem sandbox. The probe result is whatever `doctor` prints on that machine.
- The patch applier matches hunks as exact line sequences. It is not `git apply`.
- The symbol index is a line regex for a few languages. Imports are inferred. Cycles use that inferred graph.
- `beast serve` is a blocking status page on one connection at a time. It does not stream a live session.
- The Ratatui view renders one frame in tests. There is no keyboard event loop.
- MCP support is newline-delimited `initialize` and `tools/list`. There is no `tools/call` client and no MCP server.
- ACP is not implemented.
- Workers are local processes with a SQLite lease. There is no SSH transport.
- Self-improvement is a path denylist, not a trained optimizer.
- The redactor covers common assignment and token shapes. It will miss a secret that does not match those patterns.
- HTTPS tool requests are refused with an unavailable result. There is no TLS client in the tool.
- Checkpoint restore writes snapshotted file bytes. External side effects stay done.
- Replay prints the recorded events. It does not re-call the model.
