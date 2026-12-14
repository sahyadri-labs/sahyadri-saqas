# SAQAS D3 Source-Bound Soundness Evidence Record

**Assessment date:** 14 December 2026  
**Profile:** `SAQAS-GOLDILOCKS-D3-POSEIDON2-AIR-SHA3-PCS-FS-V1`  
**Assessment status:** **FULL SECURITY NOT ESTABLISHED**  
**NIST Category 1:** **NOT ESTABLISHED**

> This is a source-bound technical evidence record, not a third-party audit,
> a proof of end-to-end authorization security, or an official NIST certification.
> The numeric values below are outputs of the recorded security model and must
> not be advertised as a proven security level for the complete SAQAS system.

## 1. Source identity and reproducibility

| Evidence | Value |
|---|---|
| Node repository HEAD | `cc334138a3ce0299e099e406a40b042817239a2d` |
| Node branch | `research/dagknight-v0` |
| Source-bound files | 16, as reported by the manifest generator |
| Active SAQAS source | `crypto/plonky3/src/signatureless_auth.rs` |
| Active source size | 68,541 bytes |
| Active source SHA-256 | `a231ecce0a004348af2537fff9698b05f3f72234c3b95c1bf4aefe92a8d4633e` |
| Source-binding manifest SHA-256 | `ee9e01c67f100cf1140178cbb7b2c1d5d1d9e1aefe3a02c0ad6caf10b10a32aa` |
| Geometry transcript SHA-256 | `0f79984ad6da09550339969a6f3132e2c6b63258049f1bf33e6b935ae99a741f` |
| Model transcript | `saqas-d3-source-bound-model-20261214T043923Z.txt` |
| Model transcript SHA-256 | `edbdd8cba96a58bd6a78b0b35c02fea7de06994fe0500e0b9352ee5b3ef87ab1` |
| Production Cargo.lock snapshot | `Not recorded in model transcript.` |

The manifest was regenerated against the current node HEAD. The active
`signatureless_auth.rs` hash was checked against the generated manifest.
The geometry transcript, manifest, and model transcript all identify the
same D3 profile.

## 2. Source-derived geometry

| Parameter | Observed value |
|---|---:|
| Extension field degree | 3 |
| Goldilocks extension cardinality floor | 191 bits |
| AIR trace height | 256 |
| ZK committed trace height | 512 |
| Main trace width | 318 |
| Public values | 16 |
| AIR constraints | 2,149 |
| Maximum constraint degree | 10 |
| Quotient chunks | 32 |
| Maximum combination | 2 |
| Batched functions | 840 |
| FRI log blowup | 4 |
| FRI queries | 60 |
| FRI final polynomial log length | 0 |
| FRI maximum log arity | 1 |
| Query PoW bits | 20 |
| Random codewords | 3 |

The geometry test passed. The reported hiding-budget check was compatible:
trace mask height 256, one-point budget 126, two-point budget 132,
and `hiding_compatible=true`.

This is a geometry and budget check. It is not, by itself, a proof of
zero knowledge or a complete soundness theorem.

## 3. D3 source-bound model results

The source-bound model reported:

| Model component | Unique-decoding regime | List-decoding regime |
|---|---:|---:|
| AIR composition | 179.93055023 bits | 169.92773522 bits |
| DEEP-ALI | 176.95552050 bits | 166.95270548 bits |
| Low-degree test | 74.73234171 bits | 139.83109906 bits |
| Batch combination | 168.28747300 bits | 138.86116993 bits |
| Commitment collision | 0 bits | 0 bits |
| Core binding minimum | **74.73234171 bits** | **138.86116993 bits** |

The model's own summary flags:

- `UDR_CORE_128_BIT_PASS=false`
- `LDR_CORE_128_BIT_PASS=true`
- `ZERO_COLLISION_COMPOSITE_BITS=0.00000000`
- `FULL_SAQAS_SECURITY=NOT_ESTABLISHED`

### Interpretation

The 138.86116993-bit LDR figure is a model result for the list-decoding
regime. It is not accepted here as the security level of SAQAS until the
applicability of that regime and its theorem assumptions are independently
established for this exact construction.

The UDR model result is 74.73234171 bits and does not reach 128 bits.
The model assigns zero bits to commitment-collision resistance. Consequently,
its aggregate binding result with that term included is zero. This does not
mean the implementation literally has zero security; it means the present
evidence does not establish a positive aggregate bound when that term receives
no justified credit.

The 191-bit extension-field cardinality floor must not be presented as
191-bit system security.

## 4. Security claims not established

The present evidence does not establish:

1. A complete AIR-to-proximity and end-to-end FRI soundness reduction for the
   exact production construction.
2. Which decoding regime is rigorously applicable, including the relevant
   degree, domain, and theorem preconditions for D3.
3. A justified concrete collision-resistance bound for the commitment and
   PCS hash surfaces.
4. A complete hiding/zero-knowledge theorem; budget compatibility alone is
   insufficient.
5. Fiat-Shamir security in the quantum random oracle model.
6. A complete reduction from proof acceptance to unauthorized-authorization
   probability, including all error terms and composition.
7. A concrete cryptanalytic security assessment of the Poseidon2 parameters
   used by this profile.
8. A complete, independently reviewed security proof for the deployed
   implementation and its secret-generation assumptions.

## 5. Permitted claims

Based on this evidence, it is accurate to state:

- SAQAS has a source-derived D3 geometry and a reproducible source-bound
  model transcript for the identified node revision.
- The model reports the UDR and LDR component values recorded above.
- The current evidence does **not** establish full SAQAS security,
  128-bit end-to-end security, or NIST Category 1.

It is not accurate to state that SAQAS is NIST Category 1, has proven
128-bit post-quantum security, or has a certified 138.86-bit security level.

## 6. Evidence files

- `reports/saqas-d3-source-binding-manifest.json`
- `reports/saqas-d3-source-bound-model-20261214T043923Z.txt`
- `reports/` production Cargo.lock snapshot identified above
- `/tmp/saqas_d3_security_geometry.txt` (local geometry transcript)

The geometry transcript is recorded by hash above; it is outside the
soundness repository and should be archived alongside the report when
publishing a reproducibility bundle.

---

**Final disposition: NOT ESTABLISHED.**

This record preserves the current D3 measurements without converting
conditional model outputs into unsupported security or NIST claims.
