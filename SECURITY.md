# SAQAS Security Policy

SAQAS is experimental cryptographic research software.

The implementation has passed its current 26 unit tests. This establishes
the behavior covered by those tests, not complete cryptographic security.

Current security disposition:

- Signatureless STARK authorization: implemented.
- Goldilocks D3 source geometry: measured.
- FRI soundness: model analysis available; complete applicable reduction pending.
- Commitment collision resistance: not established.
- Poseidon2 W8 cryptanalysis: incomplete.
- Fiat-Shamir QROM security: not established.
- Complete hiding / zero-knowledge theorem: not established.
- End-to-end authorization security: not established.
- NIST PQ Category 1: not established.

Do not interpret a proof-size, field-size, query-count or isolated model
result as a complete security level.

Do not use experimental builds to protect valuable assets without
independent review.
