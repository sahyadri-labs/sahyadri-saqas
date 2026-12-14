# Sahyadri SAQAS Soundness Certificate

Reproducible soundness accounting for **SAQAS** — Sahyadri's signatureless
STARK-based account-authorization relation over the Goldilocks prime field
(Poseidon2-W8 + Plonky3 FRI).

## Status

- **Construction**: documented at https://docs.sahyadri.io/saqas
- **Research paper**: https://docs.sahyadri.io/signatureless_stark.pdf
- **Implementation under review**: signatureless STARK authorization (SAQAS).
- **This repo**: source-pinned soundness assessment, assumptions, and reproduction contracts.
- **NIST Category 1**: not established; no NIST certification is claimed.

## What this repo contains

- `crates/fri-soundness` — FRI soundness bound calculator for SAQAS parameters
- `crates/poseidon2-assumptions` — Poseidon2-W8 cryptanalysis notes and assumptions
- `crates/air-audit` — AIR constraint audit harness
- `contracts/` — verification contracts for each claim
- `reports/` — generated JSON reports with source-pinned hashes

## Security boundary

This repo documents **what is proven and what remains open**. It does not
claim a completed end-to-end post-quantum security theorem for SAQAS.

## License

Apache-2.0. See `LICENSE`.

## Current assessment (2026-12-04, v0.3)

The v2 numerical FRI result is withdrawn: the assumed RS tuple fails the
cited theorem's `k <= n/2` precondition. The current report is a theorem-
applicability audit and emits no numeric FRI bound until degree/domain,
protocol equivalence and AIR-to-proximity obligations are verified.
NIST Category 1 remains **NOT ESTABLISHED**. See
`docs/SAQAS-Soundness-Certificate-v0.3.md`.

## Current assessment (2026-12-04, v0.4)

The source-derived `p3-security 0.8.0` proven-model result is 94.56666412 bits (94.57 rounded), with separate AIR trace log 7 / FRI input log 8 accounting. The binding LDR m=3 term is batching. NIST Category 1 remains **NOT ESTABLISHED**; no production parameter change is made. See `docs/SAQAS-Soundness-Certificate-v0.4.md` and `reports/saqas-proven-security-v04.json`.
