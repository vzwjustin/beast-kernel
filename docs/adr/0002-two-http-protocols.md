# ADR 0002: Two HTTP protocols, presets, and explicit gaps

## Decision

The provider crate implements OpenAI chat completions streaming and Anthropic Messages streaming. Other vendors in the preset list reuse the OpenAI-compatible parser when their public API is that shape. Gemini, Bedrock, and Hugging Face have no adapter and are reported unavailable.

## Why

A preset that only changes the base URL is a real adapter. A preset that pretends to speak a different protocol is not. Capability cards carry `verified_limits: false` unless this repository owns the fixture, which is true for the mock cards only.

## Rejected

Hardcoding one vendor's SDK as the core. Wrapping every vendor in the lowest common request and dropping tool-call streaming.

## Consequences

Adding a protocol means a parser, a fixture test, and a doctor line. Token counts stay estimates until the response includes usage. Cost on the card is an estimate, not an invoice.
