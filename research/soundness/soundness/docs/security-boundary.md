# Security Boundary

See https://docs.sahyadri.io/saqas for the full, current security boundary.

## Proven (implementation-level)

- Signatureless authorization path implemented (no public key on-chain).
- SAQAS AIR with eight Poseidon2-W8 stages, 16 public Goldilocks values.
- Plonky3 FRI path, blowup 16x, 60 queries, 20-bit PoW.
- Recorded benchmarks: deriveAddr 1.65 µs, proveAuth 31.39 ms, verifyAuth 0.90 ms.

## Open research obligations

- FRI composed soundness bound for exact deployed parameters.
- Poseidon2-W8 cryptanalysis for the exact instantiation.
- QROM Fiat–Shamir reduction for the deployed transcript.
- Composed zero-knowledge proof.
- End-to-end recursive aggregation verifier.
