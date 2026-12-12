# Agent rules

## Tests

- Concise. Each test has a comment stating its intent, and each HTTP request a comment stating what it tests.
- Assertions are specific and anti-fragile; invariants are explicit.
- No retry loops or sleeps that mask flakes; find and document the root cause.
- Before committing, run `make check` on an x86-64 host with Landlock ABI ≥ 11
  and state the host in the commit message. `make ci` (CI) runs arm64 under
  emulation in unkernel and does not replace it.

## Commits

- Commit after every edit task unless told not to: local only, Conventional Commits message.

## Quality

- No hacks to make tests pass; never weaken or bypass assertions.
- Change production code only to fix a real bug or implement requested behaviour.
