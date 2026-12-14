> **SUPERSEDED — DO NOT CITE THE V2 NUMERIC FRI BOUND.** The v2
> calculation omitted the paper's RS-code condition `k <= n/2`; the
> working tuple `d0=128=2^7`, `|L0|=2048=2^11` fails it. See
> `docs/SAQAS-Soundness-Certificate-v0.3.md`.

# SAQAS Source-Pinned Soundness Assessment

**Assessment ID:** SAQAS-SPA-2026-12-04-v0.2  
**Assessment date:** 2026-12-04  
**Type:** independent-style research self-assessment / reproducible evidence package  
**Verdict:** **NOT ESTABLISHED** for NIST Category 1 or end-to-end post-quantum security.

> This document is not a NIST certificate, external audit, certification, or proof that SAQAS meets any NIST security category. It records an implementation snapshot, a conditional FRI theorem calculation, and unresolved proof obligations.

## 1. Executive finding

The production source snapshot supplied for this assessment configures SAQAS with Poseidon2-W8 over Goldilocks, a 128-row authentication trace, 16 public values, 60 FRI queries, log blowup 4, and 20 query-proof-of-work bits. Its dedicated SAQAS PCS uses hiding Merkle/FRI types and fresh RNG construction markers.

The previous repository calculator reported 110.68 bits by combining a query heuristic, adding the PoW setting and subtracting an assumed folding-round loss. That arithmetic is not a demonstrated theorem for this implementation and is superseded by v2.

A conditional instantiation of the published provable FRI RBR theorem gives a field/domain error term of approximately \(2^{-24.933478}\), assuming the domain is 2,048, the code rate is 1/16, the theorem's FRI variant applies, and the invalid statement has the required proximity. The distance/proximity reduction and exact implementation equivalence are not yet proven. This is not an end-to-end security estimate.

## 2. Source identity and reproducibility

The executable source manifest is `reports/saqas-source-manifest.json`. It records SHA-256 hashes of selected production files, Git HEAD/branch, dirty status and extracted parameters. The supplied snapshot had:

- Git HEAD: `9ec0af376f95d01e274a9d97692eff5d7120a968`;
- branch: `research/dagknight-v0`;
- production working tree: dirty;
- `crypto/plonky3/src/signatureless_auth.rs`: untracked in that Git checkout at manifest generation, but SHA-256 pinned in the manifest.

Consequently, Git HEAD alone does not reproduce the active SAQAS implementation. The per-file SHA-256 values and dirty status are part of the source identity. Regenerate the manifest immediately before any public release of this assessment.

Commands:

```bash
python3 scripts/generate_source_manifest.py
cargo test -p fri-soundness
cargo run -p fri-soundness --example report
```

The generated FRI report is `reports/saqas-fri-bound-v2.json`.

## 3. Implementation snapshot

| Element | Observed source value |
|---|---:|
| Base field | Goldilocks, \(p=2^{64}-2^{32}+1\) |
| Poseidon2 width | 8 |
| STARK extension field | \(\mathrm{BinomialExtensionField}(\mathbb F,2)\) |
| Authentication trace height | 128 |
| Public values | 16 |
| Public input layout | 4 address fields + 8 transaction u32 limbs + 4 auth-tag fields |
| Secret representation | 64 bytes = 16 u32 limbs |
| Range-witness columns | 224, from 7 words × 32 bits |
| SAQAS FRI log blowup | 4 |
| SAQAS FRI queries | 60 |
| Query PoW setting | 20 bits |
| Maximum log arity | 1 |
| Final polynomial log length | 0 |

The shared generic config has `LOG_BLOWUP=3`; the dedicated SAQAS builder uses `log_blowup=4`. This assessment uses the dedicated SAQAS value.

A 64-byte key representation does not establish 512 bits of entropy. A quadratic extension field does not by itself establish 128-bit security. The current source manifest pins implementation facts, not cryptographic conclusions.

## 4. Conditional FRI theorem result

See `docs/fri-soundness-derivation.md` for the theorem statement and derivation. The reproducible scenario uses `m=3`, `eta=1/48`, and `delta=0.70` to satisfy the theorem's parameter inequalities for rate 1/16. The 0.70 proximity value is an illustrative assumption; the AIR-to-FRI reduction has not proved it.

| Quantity | Result |
|---|---:|
| Assumed LDE domain | 2,048 |
| Code rate | 1/16 |
| Field/domain error log2 | −24.933478046 |
| Query term log2, without grinding | −104.217935650 |
| Query term log2, with configured 20-bit grinding | −124.217935650 |
| Conditional RBR error upper bound | \(2^{-24.933478046}\) |

The field/domain term dominates. The query grinding setting cannot reduce this theorem's maximum below that term. Because the preconditions are not fully established, this result is conditional and cannot be promoted to an unconditional SAQAS bound.

## 5. Fiat–Shamir and QROM

The published BCS lemma bounds the non-interactive random-oracle soundness by:

\[
\epsilon_{FS}\le Q\epsilon_{RBR}+3(Q^2+1)/2^\kappa.
\]

The adversary's global random-oracle query bound \(Q\) and the exact random-oracle output length \(\kappa\) are not yet pinned for the deployed transcript. The protocol's `num_queries=60` is not \(Q\). No numerical FS result is therefore issued. The classical ROM/BCS expression is not a QROM theorem; quantum Fiat–Shamir security remains open.

## 6. Component assessment

| Component | Current evidence | Status |
|---|---|---|
| Source identity | SHA-256 manifest, dirty state recorded | Partial; production file untracked |
| SAQAS AIR | Stage selectors, public bindings, Boolean secret-bit constraints visible | Not independently proven complete |
| FRI parameters | Extracted from dedicated builder | Pinned |
| FRI theorem | Conditional RBR formula implemented | Conditional only |
| Query PoW | 20-bit field configured | Effect on theorem conditional on exact implementation semantics |
| Hiding PCS | Hiding MMCS/FRI types and fresh RNG path visible | Zero-knowledge theorem not established |
| Fiat–Shamir | BCS lemma parameterized | Q and kappa not pinned |
| QROM | No exact reduction in this package | Open |
| Poseidon2-W8 | Width and configuration pinned | Quantum/classical cryptanalysis incomplete |
| Key entropy | 64-byte encoding known | End-to-end min-entropy unverified |
| Unauthorized-authorization game | Not fully formalized | Open |
| NIST Category 1 | No weakest-attack resource comparison | Not established |

## 7. NIST Category 1 comparison boundary

NIST defines Category 1 by reference to resources at least comparable to AES-128 key search. It considers multiple relevant resource metrics. Its published preliminary quantum estimate for AES-128 is \(2^{170}/\mathrm{MAXDEPTH}\) logical quantum gates, with a classical estimate of \(2^{143}\) gates; NIST also lists a SHA3-256 collision reference. A single classical “bits” figure is not sufficient for this comparison.

SAQAS has not yet supplied a complete attack inventory and comparable classical/quantum gate, depth, memory and query estimates for every weakest attack path. Therefore no Category 1 claim is made.

## 8. Required work before a stronger verdict

1. Pin the exact Plonky3/p3-fri dependency revision and inspect the custom `HidingFriPcs`, MMCS, challenger, grinding and transcript implementations.
2. Verify the actual LDE domain and degree bound from the pinned prover code.
3. Prove an AIR-to-FRI proximity reduction for every invalid authorization statement, including the actual minimum relative distance.
4. Apply the published FRI theorem only after proving the deployed FRI variant satisfies its hypotheses.
5. Determine the global random-oracle query bound and exact output length for BCS/Fiat–Shamir.
6. Prove an applicable QROM reduction with explicit losses.
7. Audit Poseidon2-W8 permutation, sponge, compression and commitment binding under classical and quantum attacks.
8. Prove the hiding PCS zero-knowledge property and audit RNG entropy/failure behavior.
9. Trace wallet key-generation and recovery to establish minimum supported secret entropy.
10. Formalize the adaptive unauthorized-authorization game and compose all soundness/knowledge errors.
11. Compare the weakest credible attack against the NIST AES-128/SHA3-256 reference metrics.

## 9. Approved public wording at this stage

> Sahyadri SAQAS is undergoing a source-pinned post-quantum soundness assessment against the NIST Category 1 security reference.

Do not describe SAQAS as NIST-certified, Category 1 certified, or proven to provide 128-bit post-quantum security on the basis of this assessment.

## References

1. Alexander R. Block and Pratyush Ranjan Tiwari, *On the Concrete Security of Non-interactive FRI*, IACR ePrint 2024/1161. https://eprint.iacr.org/2024/1161
2. NIST, *Security (Evaluation Criteria)*, updated 2026-12-02. https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Post-Quantum-Cryptography-Standardization/Evaluation-Criteria/Security-(Evaluation-Criteria)
