# ADR 0005: Official CLIs spend the subscription

## Decision

BEAST spends a Claude, Codex, Cursor, or Gemini subscription by executing the official CLI. The invocations are:

- Claude: `claude -p --output-format stream-json --verbose --include-partial-messages --tools "" --strict-mcp-config --disable-slash-commands --safe-mode --system-prompt-file <file>`, with the prompt on stdin, after `claude auth login`. BEAST drives it: Claude has no tools of its own and asks for BEAST tools in `<tool_call>` blocks, which BEAST runs under its policy. See the [headless](https://code.claude.com/docs/en/headless) and [authentication](https://code.claude.com/docs/en/authentication) pages.
- Codex: `codex exec --json --sandbox workspace-write`, after `codex login`. The sandbox flag is `workspace-write`. BEAST does not pass `danger-full-access`. See [Codex auth](https://developers.openai.com/codex/auth) and [non-interactive mode](https://developers.openai.com/codex/non-interactive-mode).
- Gemini: `gemini -p`. Sign-in is an interactive `gemini` session with the Google account that holds Google AI Pro or Ultra. BEAST does not spawn a Gemini login. See [Gemini CLI authentication](https://geminicli.com/docs/get-started/authentication/).
- Cursor: the `agent` or `cursor-agent` binary, and only when that binary's `--help` documents `-p` or `--print`. Login is `<binary> login` only when help lists `login`. The vendor page is [Cursor headless](https://cursor.com/docs/cli/headless). The help text of the installed binary is the gate BEAST uses.

`beast subscriptions` lists these ids. `beast connect <id>` connects one of them. The ids are `claude`, `codex`, `gemini`, and `cursor`.

For the child process only, BEAST removes the environment variables that switch the official CLI onto API billing and off the subscription:

- Claude: `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`
- Codex: `OPENAI_API_KEY`, `CODEX_API_KEY`
- Gemini: `GEMINI_API_KEY`, `GOOGLE_API_KEY`

BEAST does not read `~/.claude`, `~/.codex/auth.json`, Gemini credential caches, or Cursor tokens. It does not impersonate those clients.

Claude acts only through BEAST's tools. Codex, Gemini, and Cursor run their own agents: those CLIs enforce their own permissions, outside BEAST's path jail.

HTTP adapters stay as ADR 0002 describes them. Native Gemini, Bedrock, and Hugging Face adapters remain unavailable. The subscription path does not add those parsers.

## Why

The subscription is the user's login on the official CLI. The Claude authentication page documents `claude auth login`, and it documents `ANTHROPIC_API_KEY` as an API-key login that a local session unsets in order to fall back to the subscription. BEAST also removes `ANTHROPIC_AUTH_TOKEN` from that child. The Codex auth page separates ChatGPT sign-in from API-key access, and it says file storage keeps tokens in `~/.codex/auth.json`. The Gemini authentication page tells a Google AI Pro or Ultra subscriber to use the Google account on that subscription. BEAST removes the listed API-key variables from the matching child because those variables switch the official CLI onto API billing and off the subscription. Reading the credential files would put those secrets in this process. BEAST does not impersonate the clients.

Codex non-interactive mode documents `--sandbox workspace-write` for edits, and it documents `danger-full-access` as a broader setting. BEAST stays on `workspace-write`.

Cursor's headless flags are whatever the installed binary prints in `--help`. BEAST runs `agent` or `cursor-agent` only when that help documents `-p` or `--print`.

## Rejected

Parsing `~/.claude`, `~/.codex/auth.json`, Gemini caches, or Cursor token stores. Shipping a copied authentication client. Passing `danger-full-access` to Codex. Spawning a Gemini login. Invoking a Cursor binary whose help does not document `-p` or `--print`. Treating the CLI's permission prompts as a pass through `authorize`.

## Consequences

`beast subscriptions` and `beast connect <id>` depend on the official binaries being installed and on the sign-in above. Gemini connect does not spawn a login. A missing binary, a refused login, or Cursor help text without `-p` or `--print` leaves that subscription unavailable. `IMPLEMENTATION_STATUS.md` records the adapters as Implemented. They are not Verified: this tree has not executed a logged-in CLI. The macOS app is outside this decision.
