# SAQAS Soundness Certificate v0.3 — Theorem Applicability Review

**Document type:** source-pinned research assessment / theorem applicability audit  
**Assessment date:** 2026-12-04  
**Status:** preliminary; no end-to-end security certification  
**NIST Category 1:** NOT ESTABLISHED

## Executive conclusion

The active source snapshot identifies a SAQAS-specific FRI configuration with
60 queries, log blowup 4, and a 20-bit query-proof-of-work setting. The previous
v1 heuristic arithmetic was not a theorem. The v2 implementation attempted to
instantiate Block–Tiwari's provable FRI RBR theorem, but its assumed Reed–Solomon
parameters do not satisfy a stated theorem precondition.

Under the explicit working assumptions `|L0| = 128 * 16 = 2048 = 2^11` and
`d0 = 128 = 2^7`, we have `n = 11`, `k = 7`, and `2k = 14 > 11 = n`. The
paper assumes `k <= n/2`. Theorem 1 is therefore not applicable to this tuple.
The v2 value `2^-24.933478...` is withdrawn as a soundness bound. The v3
calculator also withholds a numeric bound until the actual degree/domain,
exact PCS protocol and AIR-to-proximity reduction are independently verified.
See `reports/saqas-fri-bound-v3.json` and `docs/fri-soundness-derivation.md`.

## Source identity

The source identity is captured in `reports/saqas-source-manifest.json` using
Git HEAD/branch, dirty-tree status and selected SHA-256 hashes. The production
checkout was dirty and the SAQAS source file was untracked at the time of the
initial manifest. A Git commit alone is not a complete source identity for
that working state.

## Observed SAQAS implementation values

| Item | Value |
|---|---:|
| Base field | Goldilocks |
| Poseidon2 width | 8 |
| Authentication trace height | 128 |
| Public values | 16 |
| Secret representation | 64 bytes, 16 u32 limbs |
| Secret range witness columns | 224 |
| SAQAS log blowup | 4 |
| FRI queries | 60 |
| Query-PoW setting | 20 bits |
| Maximum log arity | 1 |
| Final polynomial log length | 0 |

These are source observations, not security-strength claims. A 64-byte secret
container does not establish 512 bits of entropy. A quadratic extension field
does not by itself establish 128-bit security.

## Theorem applicability result

| Quantity | Working assumption |
|---|---:|
| FRI domain | 2048 = 2^11 |
| RS degree bound | 128 = 2^7 |
| `n` | 11 |
| `k` | 7 |
| Theorem requirement | `k <= n/2` |
| Actual comparison | `7 <= 5.5` — FAIL |

**No numerical provable FRI bound is issued.** The v3 report emits null for all theorem-bound fields unless the mathematical
preconditions and all implementation/AIR applicability obligations are verified.

## Additional open obligations

- Verify the actual RS degree bound and LDE domain inside the pinned Plonky3
  PCS implementation.
- Establish exact equivalence of custom `HidingFriPcs`, FRI folding, batching,
  transcript, MMCS, and query grinding to the theorem's protocol.
- Prove an AIR-to-FRI proximity reduction for false authorization statements.
- Determine BCS global random-oracle query bound `Q` and output length `kappa`.
- Establish a QROM Fiat–Shamir theorem with explicit losses.
- Prove the hiding/zero-knowledge properties of the deployed PCS and RNG path.
- Analyze Poseidon2-W8 sponge/compression security against classical and
  quantum attacks.
- Trace wallet key generation/recovery to establish minimum secret entropy.
- Formalize and analyze the complete adaptive unauthorized-authorization game.
- Compare every relevant weakest attack with NIST Category 1's AES-128
  reference in applicable classical and quantum resource metrics.

## Certification statement

This document is not an audit opinion, NIST certification, or a claim that
SAQAS meets NIST Category 1. The assessment remains preliminary and the
current FRI theorem applicability check fails under the stated working tuple.

Approved public wording:

> Sahyadri SAQAS is undergoing a source-pinned post-quantum soundness
> assessment against the NIST Category 1 security reference.

## References

1. Alexander R. Block and Pratyush Ranjan Tiwari, *On the Concrete Security
   of Non-interactive FRI*, IACR ePrint 2024/1161, especially the RS-code
   preliminaries and Theorem 1: https://eprint.iacr.org/2024/1161
2. NIST, *Security (Evaluation Criteria)*:
   https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Post-Quantum-Cryptography-Standardization/Evaluation-Criteria/Security-(Evaluation-Criteria)
