# Security

Threats this build actually addresses, and the limits of that address.

## Enforced outside the model

- Every tool call, including a nested `compose` step, calls `authorize`. Compose cannot call itself, and depth is capped at 2 with at most 8 steps.
- Paths are canonicalized. `..` and symlinks that leave the workspace are denied.
- Writes can require the previous content hash and a session claim. A different session's claim blocks the write.
- HTTP runs only when `Network` is allowed. The default policy denies it before a socket opens. HTTPS is reported unavailable even if network were granted; the client is plain HTTP on `std::net::TcpStream`.
- Shell, when network is denied and isolation is required, runs under `unshare --net --map-root-user` if that probe succeeds. If the probe fails and the policy fails closed, the shell is refused.
- Git `commit`, `add`, and `push` are refused. `status`, `diff`, and `log` are allowed.
- API keys are stripped from provider errors. File reads and event payloads pass through the redactor for common key and token shapes.
- MCP `tools/list` does not grant capabilities. Names that look like policy, evaluation, or secret tools map to denied capabilities.
- `apply_improvement` rejects paths under `security/`, `eval/holdout`, and `contracts/protected`.

## Not a sandbox

The path jail is a userspace check. A shell that is allowed to run can still read files the process can read, except for the network namespace when `unshare` succeeds. There is no Landlock, seccomp, Seatbelt, or bubblewrap profile. File tools are not OS-isolated. If a task requires an OS sandbox this build does not provide, the call fails closed only for the network-isolation flag, not for every other isolation claim.

When a subscription command runs an official CLI, that program enforces its own permissions. Those checks are outside this path jail.

## Official subscription CLIs

`beast subscriptions` and `beast connect <id>` spend a Claude, Codex, Gemini, or Cursor subscription by executing the official CLI. The ids are `claude`, `codex`, `gemini`, and `cursor`. BEAST does not read `~/.claude`, `~/.codex/auth.json`, Gemini credential caches, or Cursor tokens, and it does not impersonate those clients.

For the child process only, BEAST removes the variables that switch the official CLI onto API billing and off the subscription:

- Claude: `ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN`
- Codex: `OPENAI_API_KEY` and `CODEX_API_KEY`
- Gemini: `GEMINI_API_KEY` and `GOOGLE_API_KEY`

Sign-in stays with the official CLI. Claude uses `claude auth login`. Codex uses `codex login`. Gemini sign-in is an interactive `gemini` session with the Google account that holds Google AI Pro or Ultra, and BEAST does not spawn a login. Cursor login is `<binary> login` only when that binary's help lists `login`.

Codex is invoked as `codex exec --json --sandbox workspace-write`. BEAST does not pass `danger-full-access`. Claude is invoked as `claude -p --output-format json`. Gemini is invoked as `gemini -p`. Cursor is invoked as `agent` or `cursor-agent` only when that binary's `--help` documents `-p` or `--print`.

The official CLI enforces its own permissions. That enforcement is outside BEAST's path jail. The contract and the vendor pages are in `docs/adr/0005-official-subscription-clis.md`.

## Trust of inputs

Repository files, tool output, web pages, and model text are untrusted. They are not passed to `authorize`. Prompt text cannot add a capability.

## Reporting

Do not send secrets in an issue. Session databases under `.beast/` can contain redacted-but-still-sensitive project text. Delete that directory to drop local session state.
