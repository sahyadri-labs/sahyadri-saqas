# SAQAS v0.4 — Split-Geometry Proven-Model Derivation

## Geometry invariants

The production prover has two different lengths because ZK hiding extends the committed polynomial domain:

```text
Original AIR trace subgroup H:        128 = 2^7
ZK-extended committed polynomial:     256 = 2^8
FRI blowup:                            16 = 2^4
FRI LDE input domain:                4096 = 2^12
Quotient chunks:                       32 = 2^5
Per-chunk quotient domain:            128 = 2^7
Final FRI domain:                       16 = 2^4
Binary fold rounds:                      8
```

Use these separate values in the term-level calculator:

- `air_trace_log = 7` for DEEP–ALI.
- `fri_input_log = 8` for FRI/LDT and batched-opening terms.
- `fri_lde_log = fri_input_log + log_blowup = 12`.

Do not pass `7` as the global `InstanceShape.log_trace_length` for the FRI calculation: that would change the LDT and batching domain. Do not pass `8` to DEEP–ALI: the DEEP identity is tied to the original AIR trace subgroup.

## Recorded raw model and corrected DEEP geometry

`p3-security 0.8.0` exposes named error terms and a composite report, but its `InstanceShape` does not encode both trace logs at once. A FRI-oriented run at `log_trace_length=8` produced these raw DEEP terms:

| Regime | Raw DEEP at log 8 | Split DEEP at log 7 |
|---|---:|---:|
| UDR | 113.95543512 | 114.95526437 |
| LDR m=3 | 110.14808020 | 111.14790945 |

The v0.4 final table records the split DEEP values. LDT and batch values remain those from the `log=8` FRI model. ALI values remain as reported by `p3-security` for each proximity regime. The resulting minima are UDR `74.71245847` and LDR `94.56666412`; the combined result is `94.56666412` bits.

The raw and corrected values are intentionally both retained in `reports/saqas-proven-security-v04.json` so an auditor can see the geometry correction rather than silently replacing the old values. The included replay runner reproduces only the raw log=8 full report; automated second-pass Rust evaluation of the DEEP term at log=7 remains a follow-up.

## Batched-opening count

```text
main trace:       2 × (318 + 2) = 640
quotient chunks: 32 × (2 + 2)  = 128
random poly:      1 × (2 + 2)  =   4
                                      ---
                                      772
```

## Extension-field lower bound

The ALI term is field-size limited. With 2,149 constraints:

```text
UDR ALI now             = 127 - log2(2149) = 115.93055023 bits
UDR field target        = 128 + log2(2149) = 139.06944977 bits
UDR gap                 = 12.06944977 bits

LDR m=3 ALI now         = 112.12319531 bits
LDR field target        = 127 + (128 - 112.12319531)
                        = 142.87680469 bits
LDR gap                 = 15.87680469 bits
```

These are necessary field-size targets for the ALI term only. They are not sufficient conditions for the composite model or end-to-end protocol.

For Goldilocks `p = 18446744069414584321`, `floor(log2(p^2)) = 127` and `floor(log2(p^3)) = 191`. Thus an integer extension degree of three is the first one whose field-size floor is high enough to clear the ALI-only thresholds. No claim is made about cubic-extension availability, irreducibility selection, implementation cost, PCS compatibility, cryptographic suitability, or final security. No production parameter is changed.

## Grinding attribution

The active setup records query PoW 20, OOD PoW 0 and batch PoW 0. The query grind belongs to the FRI query/LDT phase only. It is not credited to ALI, DEEP–ALI or batching. In particular, increasing query PoW alone cannot lift the 94.56666412-bit batch-binding term.

## Model boundary

The package-level `p3-security` theorem model is an input to the analysis, not an independent certificate for Sahyadri. Collision cap 128 is assumed, and Poseidon2-W8, transcript QROM, AIR-to-proximity, hiding PCS, key entropy and complete authorization composition remain unaudited or incomplete.
