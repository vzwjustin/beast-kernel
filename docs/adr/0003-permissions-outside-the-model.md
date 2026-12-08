# ADR 0003: Permissions are not a prompt

## Decision

`authorize` takes a policy and a capability. It does not take model text. The default policy allows read, write, exec, and git-write inside the workspace and denies network, secrets, policy edits, evaluation-criteria edits, and agent spawn. Nested `compose` calls the same function, and its nested calls pass the run's hooks and tool-call budget. If OS network isolation is required and `unshare` is missing, the shell is refused.

## Why

A model can be instructed, by a file it just read, to grant itself network access. That instruction has to be data, not a capability.

## Rejected

Regex filters on shell strings as the only control. They miss metacharacters and are not a sandbox. This build still does not claim a filesystem sandbox. See `SECURITY.md`.

## Consequences

New tools must call `authorize` before the side effect. A tool that forgets is a bug, and the acceptance suite is where that bug should fail.
