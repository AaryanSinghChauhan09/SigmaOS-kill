# SigmaOS-kill — Current Working & Connection Status

## Component

- **Name:** SigmaOS-kill
- **Description:** kill(1)-compatible process signal sender
- **Manifest:** `COMPONENT.toml`
- **Agent rules:** `AGENTS.md`

## Working status

- Implementation: Rust crate (`src/lib.rs` + `src/main.rs`), real working code — no stubs.
- Verification gates: `cargo build`, `cargo test`, `cargo clippy -- -D warnings`, `cargo fmt --check`.
- Tests: 18 AAA-pattern binary-level integration tests under `tests/`.
- Fidelity: faithful port of GNU coreutils 9.4 `kill.c` + `operand2sig.c` + gnulib
  `sig2str.c`, including a literal port of glibc `getopt_long` permutation
  (`exchange`/advance/`process_long_option`) so option/operand interleaving,
  `--`, POSIXLY_CORRECT, and ambiguous-prefix diagnostics match byte-for-byte.
- Differential evidence: ~4200 argv cases (option matrix, permutation fuzz,
  POSIXLY_CORRECT, real signal sends vs ESRCH/EPERM) byte-identical vs a locally
  built GNU coreutils 9.4 `kill`; `--help`/`--version` byte-identical.

## Contract

- Provides:  `kill`
- Depends on:  
- Interconnect hook: `tools-sigmaos.sh`

## Connection status

- Part of the SigmaOS multi-repository component ecosystem; single `main` branch per repository.
- Cross-component wiring is declared in `COMPONENT.toml` ([contract] provides/depends_on) and exercised through `tools-sigmaos.sh`.
- Gaps and next milestones are tracked in `COMPONENT.toml` ([maturity]) and the project wiki.

## AI agent rules for future development

See `AGENTS.md` — it is the authoritative rule set (build/test gates, no-unsafe, AAA tests,
GPL-3.0-or-later, SigmaOS identity, no upstream references, fail-fast, secure defaults).

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Implemented`
- **Test evidence:** cargo test
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
