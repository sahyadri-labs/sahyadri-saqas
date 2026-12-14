# SAQAS Source-Pinned Implementation Review

Status: preliminary research assessment; not a certification.

## Active implementation snapshot

The source manifest records the production Git HEAD, working-tree state,
SHA-256 hashes and extracted parameters.

Generate it with:

    python3 scripts/generate_source_manifest.py

The dedicated SAQAS configuration in `signatureless_auth.rs` must be
distinguished from the generic shared configuration in `config.rs`.
The supplied source snapshot showed SAQAS `log_blowup = 4`, while the
generic shared configuration uses `LOG_BLOWUP = 3`.

The supplied SAQAS source showed:
- Poseidon2 width 8 over Goldilocks.
- Quadratic extension field for the STARK configuration.
- 128 authentication trace rows.
- 16 public values: 4 address fields, 8 transaction u32 limbs,
  and 4 authorization-tag fields.
- 64-byte secret represented as 16 u32 limbs.
- 224 secret range-witness columns per row.
- FRI: blowup 4, final polynomial log length 0, max log arity 1,
  60 queries, query proof-of-work 20 bits, other PoW fields zero.
- Hiding Merkle MMCS and hiding FRI PCS types with fresh RNG construction.

These are implementation parameters, not security-strength results.

## Prohibited inferences

- 60 FRI queries do not automatically mean 60-bit security.
- 20-bit query proof-of-work is not automatically added to soundness.
- A quadratic extension does not itself prove 128-bit security.
- A 64-byte secret container does not prove 512 bits of entropy.
- A 32-byte digest does not itself prove 256-bit quantum security.
- Hiding PCS types alone do not complete a zero-knowledge proof.

## Open proof obligations

1. Derive a proven FRI soundness bound for the exact domain, folding
   schedule, query strategy and field assumptions.
2. Audit the pinned Plonky3 hiding PCS, MMCS, transcript and RNG code.
3. State the unauthorized-authorization security game.
4. Establish the applicable Fiat-Shamir theorem and QROM loss.
5. Analyze Poseidon2-W8, its sponge and compression constructions.
6. Trace wallet key entropy from generation through recovery.
7. Compare classical and quantum attack resources against the AES-128
   reference used for NIST Category 1.

## Claim boundary

Permitted: "SAQAS is undergoing a source-pinned post-quantum soundness
assessment against the NIST Category 1 security reference."

Not established: NIST certification, NIST Category 1, or proven
128-bit post-quantum security.
