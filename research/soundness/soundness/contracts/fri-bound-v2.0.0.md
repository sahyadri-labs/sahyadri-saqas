> **SUPERSEDED — DO NOT CITE THE V2 NUMERIC FRI BOUND.** The v2
> calculation omitted the paper's RS-code condition `k <= n/2`; the
> working tuple `d0=128=2^7`, `|L0|=2048=2^11` fails it. See
> `docs/SAQAS-Soundness-Certificate-v0.3.md`.

# Verification Contract: Conditional FRI RBR Bound v2.0.0

**Claim type:** conditional theorem instantiation for the FRI subprotocol only.  
**Status:** reproducible calculation; key applicability assumptions remain unverified.  
**Supersedes:** v1.0.0 arithmetic model.

## Source parameters

Read from `reports/saqas-source-manifest.json`:

- trace height 128;
- log blowup 4;
- assumed LDE domain 2,048;
- assumed RS rate 1/16;
- Goldilocks field size `18446744069414584321`;
- 60 queries;
- 20 configured query-PoW bits.

## Theorem and explicit scenario

Block–Tiwari, IACR ePrint 2024/1161, Theorem 1:

\[
\epsilon_{RBR}\le\max\left\{
\frac{(m+1/2)^7 |L_0|^2}{3\rho^{3/2}|F|},
(1-\delta)^\ell 2^{-z}
\right\}.
\]

Scenario: `m=3`, `eta=1/48`, `delta=0.70`, `ell=60`, `z=20`.

The result is conditional on the theorem applying to the exact deployed PCS, the LDE/domain assumptions being correct, the invalid statement being at least 0.70-far from the RS code, and the query-PoW field implementing the theorem's query-phase grinding.

## Expected values

| Component | log2(error term) |
|---|---:|
| Field/domain term | −24.933478046 |
| Query term, no grinding | −104.217935650 |
| Query term, 20-bit grinding | −124.217935650 |
| Maximum (conditional RBR bound) | −24.933478046 |

The output is a conditional RBR soundness error bound, not end-to-end security bits.

## Reproduction

```bash
python3 scripts/generate_source_manifest.py
cargo test -p fri-soundness
cargo run -p fri-soundness --example report
python3 -m json.tool reports/saqas-fri-bound-v2.json >/dev/null
```

## Fiat–Shamir

The BCS bound is parameterized as `Q * epsilon_RBR + 3*(Q^2+1)/2^kappa`.
No numeric value is emitted until `Q`, `kappa`, and the transformation hypotheses are established.

## Exclusions

No QROM theorem, Poseidon2 quantum security, AIR-to-proximity theorem, hiding theorem, key entropy proof, unauthorized-authorization composition theorem, or NIST Category 1 verdict is claimed.
