# SAQAS
## Signatureless STARK Authorization

**An independent cryptographic research project by Sahyadri Protocol Research — Sahyadri Labs.**

SAQAS explores signatureless authorization through a transparent STARK/FRI proof construction. It is developed as an independent Rust library, not as a blockchain-specific component.

The library is intended for independent integration into blockchains, wallets, decentralized identity systems and other Rust applications.

## Installation

Add the following to your Cargo.toml:

    [dependencies]
    sahyadri-saqas = { git = "https://github.com/sahyadri-labs/sahyadri-saqas" }

The Rust crate name is `sahyadri_saqas`.

## Public API

The current library exposes:

- `derive_signatureless_address`
- `prove_signatureless_auth`
- `verify_signatureless_auth`
- `encode_signatureless_auth_proof`
- `decode_signatureless_auth_proof`

The secret remains local to the prover. The verifier receives the address, transaction hash and authorization proof.

## Current V1 profile

| Parameter | Value |
|---|---|
| Base field | Goldilocks |
| Challenge extension | Cubic trinomial, degree 3 |
| Algebraic AIR | Poseidon2 W8 |
| Proof system | Plonky3 STARK / FRI |
| PCS Merkle hashing | SHA3-256 |
| Fiat-Shamir transcript | SHA3-256 |
| Secret input | 64 bytes |
| Address | 32 bytes |
| AIR trace height | 256 |
| Committed trace height | 512 |
| FRI blowup | 16x |
| FRI queries | 60 |
| Query PoW | 20 bits |
| Hiding random codewords | 3 |

Profile:
SAQAS-GOLDILOCKS-D3-POSEIDON2-AIR-SHA3-PCS-FS-V1

## Build and test

    cargo check --locked --lib
    cargo test --locked --lib -- --test-threads=1

## Security research status

SAQAS is post-quantum-oriented by design: its authorization relation does not depend on conventional RSA or elliptic-curve signature assumptions.

Its complete post-quantum security is still under research.

NIST Post-Quantum Security Category 1 is a research target, NOT an established classification.

No NIST certification, complete 128-bit end-to-end security proof or independent third-party audit is claimed.

Open research obligations include:
- Concrete Poseidon2 W8 cryptanalysis.
- PCS and commitment collision-resistance analysis.
- Applicable FRI soundness reduction.
- Fiat-Shamir quantum random oracle model analysis.
- Complete AIR knowledge-soundness and authorization reduction.
- Independent implementation and cryptographic review.

## Research repositories

Implementation:
https://github.com/sahyadri-labs/sahyadri-saqas

Soundness research:
https://github.com/sahyadri-core/sahyadri-saqas-soundness

Research attribution: Sahyadri Protocol Research
Organization: Sahyadri Labs
License: Apache-2.0
