# ADR 0004: Certificates record checks, they are not proofs

## Decision

A run is `verified` only when contract checks pass and new failures and protected-test weakening are absent. No contract means `incomplete`. The certificate hashes its own body and lists the limits. The words "proof" and "formal verification" are reserved for a procedure this build does not contain. `doctor` reports formal verification unavailable.

## Why

A green compile, a single test, or the model saying "done" has been treated as completion in other loops. The verdict type exists so those cases stay distinct.

## Rejected

Letting the implementation agent set the verdict. The verify crate does not read the assistant message.

## Consequences

Contracts have to be written for a task that should be allowed to finish as verified. The stub contract from `beast init` has no requirements, so a run against it stays incomplete until a real contract is passed.
