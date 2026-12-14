# Verification Contract: SAQAS FRI Theorem Applicability v3.0.0

**Status:** v2 numeric output withdrawn; v3 applicability check is reproducible.

## Expected working tuple

Assuming FRI domain = trace height × blowup and degree bound = trace height:

- domain = 128 × 16 = 2,048 = 2^11;
- degree bound = 128 = 2^7;
- `n = 11`, `k = 7`;
- cited paper requires `k <= n/2`;
- `7 <= 5.5` is false.

## Expected behavior

`cargo run -p fri-soundness --example report` must emit:

- theorem status `THEOREM_NOT_APPLICABLE_UNDER_CURRENT_RS_ASSUMPTIONS`;
- `numeric_bound_emitted = false`;
- theorem bound numeric fields as JSON `null`;
- a failed-precondition entry identifying `k <= n/2`.

## Reproduction

```bash
python3 scripts/generate_source_manifest.py
cargo fmt --all
cargo test -p fri-soundness
cargo run -p fri-soundness --example report
python3 -m json.tool reports/saqas-fri-bound-v3.json >/dev/null
git diff --check
```

This contract checks theorem applicability under explicit working assumptions;
it does not establish that those assumptions equal the deployed Plonky3 PCS.
