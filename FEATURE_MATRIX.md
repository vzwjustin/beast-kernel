# Feature matrix

This is a reading of public pages, not a bake-off. BEAST did not run those products. A cell is "documented" when the cited page says it, and "not surveyed" when this session did not open a current source. Nothing here is a parity claim.

Sources, with the dates they print:

- Index Agentica, "Terminal coding agents compared", last verified 2026-10-02. https://indexagentica.com/compare/coding-agent-harnesses/
- Loams, "Coding-agent harnesses, taken apart", 2026-10-18. https://loams.dev/blog/coding-agent-harnesses
- Secondary excerpts used only where noted: https://llms-technical-reviews.com/compare/coding-agents/ and https://romankryvolapov.com/en/ai-agent-harnesses/ (2026-10-30).

Versions below are the ones those pages named. They go stale. Check the project before relying on a version.

## Surveyed products

| Product | Version named in the source | License named in the source | Documented strengths | Documented limits | BEAST today |
| --- | --- | --- | --- | --- | --- |
| Claude Code | v2.1.287 (2026-10-01) | Proprietary | Permission modes, OS Bash sandbox on macOS/Linux/WSL2, MCP client, skills, `claude -p`, checkpoints, subagents, reads `CLAUDE.md` and `AGENTS.md` | Sandbox off by default. File tools, MCP, and hooks run outside it. Native Windows unsandboxed. Auto mode is a classifier, not the boundary | Subscription spend runs `claude -p --output-format json` after `claude auth login`. BEAST does not read `~/.claude`. Anthropic Messages SSE is a separate path, implemented against a local fixture. Permissions in the runtime are code, with network denied by default. The official CLI's own permissions sit outside that jail. No OS filesystem sandbox in BEAST. No MCP server. No skills loader |
| OpenAI Codex CLI | rust-v0.160.0 (2026-10-01) | Apache-2.0 | Sandbox on by default (Seatbelt / bubblewrap), `codex exec`, MCP client, skills, `AGENTS.md` | `danger-full-access` removes limits. The `codex mcp-server` command was removed per the Agentica page | Subscription spend runs `codex exec --json --sandbox workspace-write` after `codex login`. BEAST does not pass `danger-full-access` and does not read `~/.codex/auth.json`. No Codex app-server client. OpenAI chat SSE is a separate path. BEAST's own sandbox is `unshare --net` or refuse. `AGENTS.md` is a repo rule file, not an importer |
| Gemini CLI | v0.62.0 (2026-09-29) | Apache-2.0 | Opt-in sandbox (Seatbelt, Docker, Podman, gVisor, LXC), `gemini -p`, MCP, skills, `GEMINI.md` | Sandbox is opt-in | Subscription spend runs `gemini -p`. Sign-in is interactive `gemini` with the Google account that holds Google AI Pro or Ultra. BEAST does not spawn a Gemini login and does not read Gemini credential caches. No native Gemini HTTP adapter. `doctor` reports that native adapter unavailable |
| GitHub Copilot CLI | v1.0.91 (2026-10-01) | Proprietary | Several models, `copilot -p`, MCP, skills, instruction files including `AGENTS.md` | Needs a Copilot subscription. Sandbox called a public preview in the Agentica page | No Copilot adapter |
| OpenCode | v1.18.34 (2026-09-30); site mentioned v2 | MIT | Many providers, `opencode run` and `serve`, per-tool allow/ask/deny, plan agent, MCP, skills | No OS sandbox in the sources used by Agentica | Per-tool policy is a fixed capability list, not a glob config importer |
| Cline | desktop-v0.0.42 around 2026-10-02; CLI separate | Apache-2.0 | Many providers, plan/act, MCP, skills, headless `--json` | CLI auto-approves by default per Agentica. Loams: native tools since 3.35; no OS sandbox | Default policy does not auto-approve network or spawn |
| goose | v1.52.0 (2026-09-23) | Apache-2.0 in the repo; docs conflict noted by Agentica | Extensions are MCP servers, many providers, skills | Default autonomous approval. No OS sandbox in the Loams reading | MCP client lists tools and does not grant them |
| Aider | v0.86.0 (2025-08-09) | Apache-2.0 | Git commit per edit, lint/test loop, repo map | No sandbox. No MCP or skills in the Agentica row. Last release they listed is August 2025 | Git writes are refused. Repo map is a regex index, not tree-sitter |
| Cursor agent | not pinned | proprietary, not re-read as a license file | Auto-review plus sandbox, allowlist, worktrees, MCP ask-by-default (Loams, 2026-10-18) | Terminal approvals described as best-effort. Linux sandbox needs Landlock v3 | Subscription spend runs `agent` or `cursor-agent` only when that binary's `--help` documents `-p` or `--print`. Login is `<binary> login` only when help lists `login`. BEAST does not read Cursor tokens. No Cursor rules importer. No worktree scheduler |
| Roo Code | docs still online; Loams says shut down May 2026 | not recorded here | Orchestrator delegated subtasks; ignore file was not a sandbox | Product shutdown reported by Loams | Not a goal to clone a shut-down product |

Loams also describes the shared loop: the model proposes tool calls, the harness gates them, compaction rewrites context, and checkpoints are undo rather than prevention. BEAST follows that split. The gate is `authorize`. Compaction keeps mandatory strings. Checkpoints restore file bytes only.

## Capability rows

| Capability | Where it showed up | BEAST | Status |
| --- | --- | --- | --- |
| Tool loop with structured calls | Claude Code, Codex, Cline after 3.35 (Loams) | `execute` plus tool schemas | Verified with the scripted provider and local SSE fixtures |
| Permission gate outside the model | All of the surveyed harnesses, with different defaults | `authorize`, default deny network and spawn | Verified |
| OS sandbox | Codex on by default; Claude Code and Gemini opt-in; Cursor Landlock/Seatbelt (Loams, Agentica) | `unshare --net` on Linux or a deny-network Seatbelt profile on macOS, or refuse, plus `run_sandboxed` with bubblewrap when `bwrap` exists. An official subscription CLI applies its own permissions outside this jail | Verified for a missing binary and for one bubblewrap 0.9.0 run. Landlock is absent |
| MCP client | Every harness in the Agentica table | `initialize` and `tools/list` only | Partial. Calls are not implemented |
| Skills and hooks | Claude Code, Codex, Gemini, Copilot, OpenCode, Cline, goose | TOML skills intersect the policy. Hooks do not spawn without Exec and cannot be `sh` | Verified for the loader and the refusal. Not a vendor skill importer |
| Subagents | Claude Code, OpenCode, goose, Roo (Loams) | Off by default. `spawn_agent` runs a child in a git worktree, and the calls of one turn run together up to `max_parallel` (default 2), with a role policy and a share of the budget; lightweight ceiling 0 | Implemented, verified with a scripted provider |
| Checkpoints / rewind | Claude Code, Cursor, Cline, OpenCode (Loams) | File-byte checkpoints | Verified for bytes, not for shell side effects |
| Repo map / retrieval | Aider tree-sitter map; Continue FTS plus embeddings (secondary excerpt) | Tree-sitter for Rust, Python, TypeScript, TSX, and Go. Imports stay inferred | Verified for those grammars. Not full-text or embedding search |
| Headless CLI | `claude -p`, `codex exec`, `gemini -p`, `copilot -p`, `opencode run` | `beast run --json` | Implemented |
| Subscription CLIs | Claude `claude -p`, Codex `codex exec`, Gemini `gemini -p`, Cursor headless (ADR 0005) | Spawn the installed binary. Remove API-key variables from that child only. Credential files stay unread | Implemented. Claude answered one live one-word prompt on 2026-12-07; the other three CLIs were not run |
| Instruction files | `AGENTS.md`, `CLAUDE.md`, and others | `AGENTS.md` is documentation for humans and agents. It is not injected into every prompt | By design for this slice |

## Named and not re-verified here

Devin, Windsurf, Amp, Kiro, Qwen Code, Zed AI, JetBrains AI, Junie, Amazon Q Developer, SWE-agent, AutoGPT, AutoGen, LangGraph, CrewAI, RTK, Pi, and OpenHands were named in the build brief. This session did not open current official docs for each of them, so they have no capability cells. OpenHands appears in the secondary comparison as a control plane that can delegate to an ACP agent. ACP itself is unimplemented in BEAST.

RTK is the public inspiration for filtering command output. BEAST filters are original: declarative packs, a safety keep for failures, and an exit code that the filter cannot change. That is not a claim about RTK's license or internals.

## Licensing

BEAST is MIT OR Apache-2.0. HTTP adapters speak published HTTP protocols. Subscription use executes the official CLIs named in `docs/adr/0005-official-subscription-clis.md`. BEAST does not reuse another product's source or prompt text, does not read its credential files, and does not impersonate the client. Proprietary products in the table are described from secondary write-ups of their docs, plus the official CLI pages cited in that ADR. Do not copy their prompts or clients into this tree.
