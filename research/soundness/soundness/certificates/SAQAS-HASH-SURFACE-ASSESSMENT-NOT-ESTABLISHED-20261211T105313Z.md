# SAQAS Cryptographic Hash-Surface Assessment

- Generated: 2026-12-11T10:53:13.916541+00:00
- Profile: `SAQAS-GOLDILOCKS-D3-POSEIDON2-W8-FRI-V3`
- Status: **NON-CERTIFYING RESEARCH ASSESSMENT**
- NIST PQ Category 1: **NOT ESTABLISHED**

## Hash and transcript roles

### secret commitment, address derivation, transaction authorization tag
Primitive: `Goldilocks Poseidon2 W8`
Status: **NOT_ESTABLISHED**
Evidence: native_poseidon2_w8; SignaturelessAuthAir / Poseidon2W8Air; domain-separated SAQAS stages

### main-trace Merkle leaf hashing
Primitive: `PaddingFreeSponge<MmcsPerm, 8, 4, 4>`
Status: **NOT_ESTABLISHED**
Evidence: SignaturelessAuthValMmcs; MerkleTreeHidingMmcs; OS-seeded StdRng; SALT_ELEMS=4

### main-trace and FRI Merkle internal-node compression
Primitive: `TruncatedPermutation<MmcsPerm, 2, 4, 8>`
Status: **NOT_ESTABLISHED**
Evidence: SignaturelessAuthValMmcs; MerkleTreeHidingMmcs

### FRI Fiat-Shamir transcript challenger
Primitive: `DuplexChallenger<F, Perm, 8, 4>`
Status: **NOT_ESTABLISHED**
Evidence: DuplexChallenger over Goldilocks; Poseidon2Goldilocks W8

## Poseidon2-W8 parameters

- S-box: `x^7`
- Full rounds: `8` total (4 per half)
- Partial rounds: `22`
- Native/fixed vector parity test: `PASS`

## Output-space ceiling (not an achieved security bound)

- Digest codomain: `18446744069414584321^4`
- `log2(|digest space|)`: `255.99999999865638554029072485880500262475560797928859673164790570108773830086541`
- Generic birthday-work exponent ceiling: `127.99999999932819277014536242940250131237780398964429836582395285054386915043270`
- Actual collision resistance credited: **0 bits**
- Specialized classical collision security: **NOT ESTABLISHED**
- Quantum collision security: **NOT ESTABLISHED**

The birthday figure is only a generic output-space ceiling. It does not prove that Poseidon2 behaves as a random function, and it does not bound the best structural, algebraic, or quantum attack.

## Remaining certification obligations

1. Independent cryptanalysis of the deployed full-round Goldilocks Poseidon2 W8 instantiation, including its sponge and compression constructions.
2. A complete reduction from every invalid SAQAS authorization to the assumed proximity/soundness statement.
3. Fiat-Shamir security in the quantum random-oracle model for the exact deployed transcript and challenger.
4. End-to-end composition of commitment, hiding, FRI, secret entropy, and authorization-game failure probabilities.

## Provenance

- Node source: `/home/surajdatir/sahyadri-final/sahyadri`
- D3 source manifest SHA256: `f8710f3852f062237eb538677f83485cb1d32a3eb9f95f4ebd8b8fbde6aaf080`
- Geometry transcript SHA256: `e038e64f0a45cb2b6b82993e356013491364853d002969bb87d02aa44ac7c8bc`

This document is not a NIST certificate, independent audit, or claim of PQ Category 1 security.
