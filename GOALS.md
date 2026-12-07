# Goals

BEAST is a local runtime that makes a model call useful only when the surrounding machinery is checkable.

1. One laptop can run a full coding turn with a mock provider and no network.
2. The same turn can target an official OpenAI-compatible or Anthropic Messages endpoint.
3. Tool permissions, budgets, and contract verdicts are enforced in code.
4. A session can be resumed from SQLite after a provider failure.
5. Advanced machinery (swarms, remote workers, formal proof, browser drivers) stays off until it is implemented and measured.

The product goal is more verified software per token and per human correction. Feature count is not the score.
