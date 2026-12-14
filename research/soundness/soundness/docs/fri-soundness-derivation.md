# SAQAS FRI Theorem Applicability Review — v3

**Status: theorem not applicable under the current working RS-code assumptions.**
**Supersedes:** the v2 numerical instantiation and the v1 heuristic calculator.

## 1. Source-pinned FRI parameters

The source manifest currently records a 128-row authentication trace,
`log_blowup = 4`, 60 FRI queries, a 20-bit query-PoW setting, `max_log_arity = 1`,
and `log_final_poly_len = 0`. The generic shared `config.rs` blowup setting is
3; the dedicated SAQAS FRI builder sets 4.

For this audit only, the LDE domain is provisionally assumed to be
`trace_height * 2^log_blowup = 128 * 16 = 2048`. The RS degree bound is
provisionally assumed to be 128 (the trace height). Both assumptions must be
verified from the exact pinned `HidingFriPcs` / Plonky3 implementation.

Thus the working tuple is:

- `|L0| = 2048 = 2^11`, so `n = 11`;
- `d0 = 128 = 2^7`, so `k = 7`;
- `rho = d0 / |L0| = 1/16`.

## 2. Failed precondition in the cited theorem

Block and Tiwari's paper sets up its RS codes with `|L| = 2^n`, `d = 2^k`,
and **`k <= n/2`**. Theorem 1 then gives the provable FRI RBR error bound
under those hypotheses, as well as the stated `m`, `eta`, and `delta` ranges.

For the current working tuple:

`k = 7`, while `n/2 = 5.5`.

Equivalently, `2k = 14 > 11 = n`. The exponent condition fails. Therefore
Theorem 1 cannot be instantiated for this tuple. The v2 report's numerical
`2^-24.933478...` calculation evaluated the theorem's field term outside the
stated parameter domain; it is **not** a valid soundness bound and is now
superseded. The v3 calculator fails closed and emits no numeric FRI bound.

## 3. The query grinding observation is not enough to repair this

The paper explains that `z` bits of grinding reduce only the query-phase term
`(1-delta)^ell` to `(1-delta)^ell * 2^-z`. Grinding does not remove a failed
mathematical precondition on the field/domain term. In addition, the production
20-bit field can be relied on as this exact grinding parameter only after the
pinned implementation is shown to match the paper's grinding construction.

## 4. More assumptions remain open even if the exponent condition is fixed

1. The actual PCS degree bound and LDE domain have not yet been traced through
   the pinned Plonky3 source; `degree_bound = trace_height` is a working
   assumption, not a verified fact.
2. The cited analysis excludes certain batched-FRI optimizations. The exact
   deployed custom `HidingFriPcs`, batching behavior, MMCS, transcript and
   grinding code must be audited for theorem equivalence.
3. No AIR-to-proximity reduction proves that every invalid SAQAS authorization
   produces an oracle at least the chosen `delta`-far from the RS code.
4. BCS/Fiat-Shamir requires an applicable RBR bound plus a global adversary
   random-oracle query bound `Q` and oracle output length `kappa`.
5. Classical ROM/BCS accounting is not a QROM proof.
6. Poseidon2-W8, hiding/zero-knowledge, secret entropy, and the complete
   authorization-forgery game remain unaudited or unproved.

## 5. Required next engineering/research step

Read the actual FRI degree bound and domain construction from the pinned
`HidingFriPcs` and Plonky3 sources. Then determine whether another theorem
covers that exact parameter regime and exact PCS variant. Do not alter the
protocol parameters merely to make this theorem's inequality pass; any
parameter change must be evaluated for performance, implementation
compatibility, and security from first principles.

## 6. Current claim boundary

Permitted public wording:

> Sahyadri SAQAS is undergoing a source-pinned post-quantum soundness
> assessment against the NIST Category 1 security reference.

Not supported: a numeric FRI security claim from Theorem 1 for the current
working tuple, end-to-end 128-bit post-quantum security, or NIST Category 1.
