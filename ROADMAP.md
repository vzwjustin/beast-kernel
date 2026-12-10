# Roadmap

States match `IMPLEMENTATION_STATUS.md`. A phase is not done because its directory exists.

## Done in this tree

- Phase 0 foundation: workspace, threat notes in `SECURITY.md`, ADRs, this roadmap.
- Phase 1 runtime: CLI, two HTTP protocols, scripted provider, tools, permissions, sessions, acceptance tests that do not need a paid API.
- Phase 2 slice: context compiler, compaction, invalidation, regex index, token filters. Retrieval is the compiler's trust order, not a vector index.
- Phase 3 slice: contracts, protected test diffs, baseline split, certificates. A failing check cannot be accepted by the model saying so.
- Resume: `beast resume` continues a stored session from its events. A live or crashed run holds a session lease, so resume is refused for up to 60 seconds after a crash.

## Next

- A person has not sat at `--interactive`. A pseudoterminal session has.
- Live window and price probes before any remote card gets `verified_limits`. Parsed snapshots stay `live: false`.
- SWE-bench or Terminal-Bench, only after a caller records the dataset license and version. `eval_gate` still returns no score.
- The Mac app and the subscription CLIs stay unverified on a machine that cannot compile Swift or find those CLIs.

## Started, and not finished

- LSP serves documentSymbol, workspace/symbol, definition, references and hover over framed stdio from the code index (read-only, tested against the real binary). No editor has been attached, and there are no diagnostics, completion, rename or open-buffer tracking; references are name-based call sites. DAP refuses to debug and is not an editor session.
- ACP refuses credentials and file reads. It is not a full client.
- SSH supervision caps at four commands and refuses a moved revision. It is not a fleet.
- Gemini, Bedrock, and Hugging Face answer localhost fixtures. `doctor` still reports the live APIs unavailable.
- Landlock is enforced in the probe child. `doctor` does not restrict itself.

Research items in the original brief (semantic watchpoints, counterfactual engineering, specification mining, cross-project learning) stay experimental until a test shows they change an outcome.
