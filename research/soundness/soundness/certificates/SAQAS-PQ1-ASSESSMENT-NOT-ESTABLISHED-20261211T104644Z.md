# Sahyadri SAQAS PQ Category 1 Assessment — D3

**Assessment ID:** SAQAS-PQ1-D3-20261211T104644Z  
**Date:** 2026-12-11T10:46:44.850196+00:00  
**Profile:** `SAQAS-GOLDILOCKS-D3-POSEIDON2-W8-FRI-V3`  
**Status:** **NOT ESTABLISHED — NON-CERTIFYING RESEARCH ASSESSMENT**

## Verdict

This record does **not** certify SAQAS as NIST Post-Quantum Category 1. The current evidence is insufficient to make that claim. It records the tested D3 implementation, source identity, model replay and remaining proof obligations without assigning unverified cryptographic strength.

The reported `p3-security` composite of `0.00000000` bits is computed with **zero collision-resistance credit**. It must not be interpreted as the real-world security level being zero. It means the model refuses to credit the unestablished hash assumption.

## Source-bound implementation

- Node Git HEAD: `e78e909e16a07cf9ef7bcdd26e67c7176aeae954`
- Source files pinned: `16`
- D3 extension degree: `3`
- Goldilocks extension field floor: `191` bits
- AIR constraints / quotient chunks / batched functions: `2149` / `32` / `840`
- FRI queries / blowup log2: `60` / `4`
- Trace height / committed trace height: `256` / `512`

## Test evidence

- Signatureless authentication tests passed: `23`; zero failures.
- Native SAQAS Poseidon2 W8 vs fixed Plonky3 builtin parity test: **PASS**.
- Test transcript SHA-256: `99e36e45949b6209e1eca27a845a95369892be0127e9b3cac506949f9fd5ed18`
- Source-bound model transcript SHA-256: `03cc23d8759b0fa3d97b6b984de8812df5755a222401b4512cf1c7e671181253`
- Source manifest SHA-256: `f8710f3852f062237eb538677f83485cb1d32a3eb9f95f4ebd8b8fbde6aaf080`

The permutation parity test checks implementation equivalence for deterministic vectors. It does not prove Poseidon2 cryptographic security or AIR round-constant equivalence.

## Cryptographic construction inventory

- W8 Poseidon2 permutation over Goldilocks.
- S-box degree 7; round constants and round counts are taken from the pinned Plonky3 Goldilocks implementation.
- Merkle leaf hashing uses a padding-free Poseidon2 sponge; Merkle compression uses a truncated Poseidon2 permutation.
- Fiat–Shamir uses a Poseidon2-based duplex challenger.
- SAQAS uses the D3 extension for STARK challenges; the shared node `config::EF` remains D2.

## Unresolved obligations

- Independent classical and quantum collision/preimage analysis of the exact deployed Poseidon2-W8 Merkle leaf hash and compression construction.
- Proof that the Fiat-Shamir transcript and its Poseidon2 challenger satisfy the required quantum random-oracle-model reduction for this exact protocol.
- A complete AIR-to-proximity reduction linking every invalid authorization to the proximity condition used by the FRI theorem.
- A complete hiding/zero-knowledge proof for the deployed HidingFriPcs and MerkleTreeHidingMmcs composition.
- End-to-end key-entropy analysis, including the 12-word and 24-word mnemonic backup derivation routes and the generated-key route.
- Independent review of error composition, domain separation, implementation and consensus verification paths.

## Scope

No O(1) DAG, Ashwa, DAGKnight, chain-recursion or shared node configuration files were changed by this patch. This document is not a NIST certificate, not an independent audit, and not a post-quantum security guarantee.

## NIST reference

NIST IR 8547 (final, October 2026) describes the post-quantum security categories and symmetric-cryptography reference strengths. A custom STARK construction cannot be assigned a NIST category merely from its extension-field size or a single `p3-security` output. See https://csrc.nist.gov/pubs/ir/8547/final.
