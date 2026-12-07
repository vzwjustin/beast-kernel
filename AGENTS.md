# Agent rules

- Build working Rust. Do not add a crate, command, or trait that nothing calls.
- Permissions are enforced in `beast-kernel` and `beast-tools`. Model text cannot grant a capability.
- Default policy allows read, write, exec, and git-write inside the workspace. It denies network, secrets, policy writes, evaluation-criteria writes, and spawning agents.
- A task is verified only when a contract check passes. An empty contract is incomplete.
- Filters may shorten output. They must not change a non-zero exit into success.
- Compaction must keep mandatory requirements verbatim.
- Do not mark a capability verified without a test that exercises it.
- `beast doctor` is the list of honest limitations. Update it when a capability becomes real.
- Do not claim parity with another harness. Update `FEATURE_MATRIX.md` from a cited source.
- Self-improvement writes must fail on `security/`, `eval/holdout`, and `contracts/protected`.
- No `unsafe`. The workspace lint denies it.
- Local state lives in `.beast/`. Do not commit databases or secrets.
