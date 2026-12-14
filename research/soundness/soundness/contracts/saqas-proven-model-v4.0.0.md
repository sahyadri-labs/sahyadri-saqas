# SAQAS Proven-Model Verification Contract v4.0.0

**Claim class:** source-derived model result with split trace geometry.  
**Model package:** `p3-security = 0.8.0`.  
**Recorded result:** `94.56666412` bits (rounded `94.57`).  
**NIST Category 1:** `NOT ESTABLISHED`.

## Required inputs and source identity

The generator requires the existing research files:

- `reports/saqas-source-manifest.json`
- `scripts/generate_source_manifest.py`
- `crates/fri-soundness/examples/saqas_proven_report.rs`
- pinned `p3-security = "=0.8.0"` in the `fri-soundness` crate manifest
- matching `p3-security 0.8.0` package in `Cargo.lock`

It hashes these files plus the research `Cargo.toml`, `Cargo.lock` and source manifest. It does not alter any of them.

## Geometry contract

```text
air_trace_log = 7
fri_input_log = 8
fri_lde_log = 12
trace_rows = 128
committed_polynomial_domain = 256
fri_lde_domain = 4096
quotient_chunks = 32
num_batched_functions = 772
```

## Error-term contract

| Regime | ALI | DEEP (log 7) | LDT (log 8) | Batch (log 8) | Collision cap | Minimum |
|---|---:|---:|---:|---:|---:|---:|
| UDR | 115.93055023 | 114.95526437 | 74.71245847 | 105.40941295 | 128 | 74.71245847 |
| LDR m=3 | 112.12319531 | 111.14790945 | 104.15725117 | 94.56666412 | 128 | 94.56666412 |

The global reported model result selects the stronger regime result: `max(74.71245847, 94.56666412) = 94.56666412`. Within each regime, the attained value is the minimum of that regime's named terms.

## Extension-field target contract

- UDR ALI target for 128 bits: at least `139.06944977` field bits.
- LDR m=3 ALI target for 128 bits: at least `142.87680469` field bits.
- Current modeled field size: `127` bits.
- These targets are necessary for the ALI term only, not sufficient for the composite.

## Non-claims

The result is not a NIST certification, NIST Category 1 claim, QROM proof, Poseidon2-W8 cryptanalysis, complete AIR-to-proximity theorem, end-to-end unauthorized-authorization bound, or zero-knowledge proof. No production parameter change is authorized by this research report.
