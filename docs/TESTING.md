# Testing

This repo is qualified by a Rust contract model plus an Atto fixture, per
the mandatory language policy in README.md: Rust and Atto are the only
implementation and testing languages, negative cases are required, skipped
cases never count as passing, and runs record exact revisions and outcomes.

## How to run

```bash
cargo test --all-targets
```

The CI contract workflow (`.github/workflows/contract.yml`) runs the same
command on every push and pull request.

## Rust contract model — `tests/model.rs`

A std-only model of the wire format contract: frame well-formedness, size
limits, version negotiation and canonical per-kind encoding. Each rule
carries a positive and a negative case:

- `frames_are_wellformed_or_rejected` — declared length must match.
- `oversized_payloads_are_rejected` — the 65536 limit is enforced.
- `unknown_versions_are_rejected` — no best-effort decode.
- `only_send_carries_a_payload` — one canonical shape per kind.
- Golden vectors in `vectors.hex` pin the byte-level encoding.

Seeded tests use a deterministic LCG so a failure is replayable from the
same seed.

## Atto fixture — `atto/wire.atto`

The same rules expressed in Atto. Marked NOT_EXECUTED: the Atto backend
for this repo is not yet verified, so the fixture is a written contract,
not a passing test, until a backend runs it. Outcomes will be recorded
here with the exact revision.

## Qualification areas

README.md names: malformed input, size limits, canonical encoding and
version negotiation. All four are covered by the cases above.