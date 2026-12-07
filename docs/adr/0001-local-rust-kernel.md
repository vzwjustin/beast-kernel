# ADR 0001: Local Rust workspace and SQLite

## Decision

BEAST is a Cargo workspace on Rust edition 2021, pinned to the stable toolchain. Persistent state is SQLite in `.beast/beast.db` with WAL. PostgreSQL, Redis, and Kubernetes are not dependencies.

## Why

A single-user install has to run on one machine. The event chain, checkpoints, and certificates fit in one file. Optional servers can be added later behind an explicit adapter. They are not required to boot.

## Rejected

A service mesh or a hosted database as the default. That would make the first coding turn depend on infrastructure the user did not ask to operate.

## Consequences

The store API is synchronous behind a mutex. The runtime is async. Tool work that blocks uses `spawn_blocking` or plain threads. Crash safety is the SQLite transaction plus WAL, not a distributed consensus claim.
