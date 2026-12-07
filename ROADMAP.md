# Roadmap

States match `IMPLEMENTATION_STATUS.md`. A phase is not done because its directory exists.

## Done in this tree

- Phase 0 foundation: workspace, threat notes in `SECURITY.md`, ADRs, this roadmap.
- Phase 1 runtime: CLI, two HTTP protocols, scripted provider, tools, permissions, sessions, acceptance tests that do not need a paid API.
- Phase 2 slice: context compiler, compaction, invalidation, regex index, token filters. Retrieval is the compiler's trust order, not a vector index.
- Phase 3 slice: contracts, protected test diffs, baseline split, certificates. A failing check cannot be accepted by the model saying so.

## Next

- Interactive TUI event loop on the same cockpit state.
- MCP `tools/call` with the same permission check as native tools.
- Bubblewrap or Landlock when the host provides it, still fail-closed when a requested guarantee is missing.
- Tree-sitter where a grammar crate is justified, with parsed edges labeled separately from inferred ones.
- A recorded-fixture conformance test per provider protocol we claim.
- Git worktrees for isolated experiments, replacing the directory copy only where git is the source of truth.
- Holdout evaluation that cannot be edited by `apply_improvement`.

## Later, and not started

- Distributed workers over SSH with leases that reject stale revisions.
- ACP interoperability.
- SWE-bench or Terminal-Bench, only after the dataset license and version are recorded.
- Desktop or editor UI. The local status page is not that UI.
- Self-improvement experiments with a protected scoring function.

Research items in the original brief (semantic watchpoints, counterfactual engineering, specification mining, cross-project learning) stay experimental until a test shows they change an outcome.
