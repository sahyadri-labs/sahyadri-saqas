# SAQAS D3 V1 Technical Profile

Profile:
SAQAS-GOLDILOCKS-D3-POSEIDON2-AIR-SHA3-PCS-FS-V1

Base field: Goldilocks
Extension: Cubic trinomial extension, degree 3
Extension cardinality floor: 191 bits
AIR permutation: Poseidon2 W8
AIR trace height: 256
ZK committed trace height: 512
Main trace width: 318
Public values: 16
AIR constraints: 2149
Maximum constraint degree: 10
Quotient chunks: 32
Maximum combination: 2
Batched functions: 840

FRI log blowup: 4
FRI queries: 60
FRI final polynomial log length: 0
FRI maximum log arity: 1
FRI query PoW: 20 bits
Hiding random codewords: 3

PCS Merkle leaf/node hashing: SHA3-256
Fiat-Shamir transcript hashing: SHA3-256

The 191-bit extension cardinality floor is not a 191-bit system-security
claim. Collision resistance, FRI soundness, QROM security and complete
authorization-security composition remain separate proof obligations.

A 120-query research sweep is not the deployed V1 profile.
NIST PQ Category 1: NOT ESTABLISHED.
