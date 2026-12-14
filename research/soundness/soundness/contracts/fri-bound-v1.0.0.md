> **SUPERSEDED — DO NOT CITE AS A SECURITY CLAIM.** The v1 formula's
> query-plus-PoW-minus-folding-loss arithmetic is not a theorem for the
> deployed SAQAS source. See `fri-bound-v2.0.0.md` and
> `docs/SAQAS-Soundness-Certificate-v0.2.md`.

# Verification Contract: FRI Soundness Bound v1.0.0

**Claim:** For SAQAS FRI parameters (16x blowup, 60 queries, 20-bit PoW, 20 folding rounds), the transparent soundness bound is 110.68 bits under Johnson regime with 25-bit conservative loss.

**Status:** Reproducible. Not an independent audit.

## Parameters under test

| Parameter | Value |
|---|---|
| log_blowup | 4 (rate rho = 1/16) |
| num_queries | 60 |
| query_pow_bits | 20 |
| num_folding_rounds | 20 |
| conservative_loss_bits | 25.0 |
| regime | Johnson (conjectured) |

## Expected outputs

| Config | total_bits |
|---|---|
| 60q Johnson simple | 135.67807190511263 |
| 60q Johnson conservative | 110.67807190511263 |
| 72q Johnson simple | 159.67807190511263 |
| 72q Johnson conservative | 134.67807190511263 |
| 72q Capacity simple | 303.67807190511263 |

## How to verify

git clone https://github.com/sahyadri-core/sahyadri-saqas-soundness
cd sahyadri-saqas-soundness
cargo test -p fri-soundness
cargo run -p fri-soundness --example report

All 5 tests must pass. Report output must match the expected total_bits values above.

## Reproduction receipt

- Commit: bc5d342 (or later with matching lib.rs)
- Cargo.lock: committed at repo root
- Platform: Any Rust >= 1.75 target
- Reproduction command: cargo run -p fri-soundness --example report

## Scope of this claim

Included:
- Per-query soundness at delta = 1 - sqrt(rho) under Johnson regime.
- Grinding contribution.
- Folding union bound over R rounds.
- Conservative list-decoding loss as configurable constant.

Not included:
- Formal FRI soundness theorem for deployed Plonky3 transcript.
- QROM Fiat-Shamir reduction.
- Composition across AIR, commitments and FRI.
- Independent cryptanalysis of Poseidon2-W8.

## Known discrepancies with docs

| Docs claim | This bound | Note |
|---|---|---|
| 110 bits at q=60 | 110.68 | Matches with 25-bit loss |
| 128 bits at q=72 | 134.68 | Docs more conservative (~32-bit loss) |
| 236 bits at q=72 (Capacity) | 303.68 | Docs more conservative (~68-bit loss) |

See docs/fri-soundness-derivation.md section 4 for reconciliation.

## Reviewer checklist

- [ ] cargo test -p fri-soundness passes
- [ ] Report output matches expected values
- [ ] Formula in lib.rs matches derivation in docs/fri-soundness-derivation.md
- [ ] Parameter table matches docs.sahyadri.io/saqas
- [ ] Open obligations in docs/security-boundary.md unchanged

## Version history

- v1.0.0 - initial transparent model, 5 tests, JSON report example.
