# SAQAS Source-Pinned Soundness Assessment — v0.4

**Assessment ID:** `SAQAS-SPA-2026-12-04-v0.4`  
**Assessment date:** 2026-12-04  
**Model:** `p3-security = 0.8.0`, proven UDR / best-LDR composite  
**Current model result:** **94.56666412 bits** (94.57 rounded)  
**NIST Category 1:** **NOT ESTABLISHED**

> **Scope.** This is a source-derived research model report, not a NIST certificate, external audit, independent formal verification, or unconditional end-to-end security theorem for SAQAS. The number is the binding minimum named term within the stronger of the pinned model’s UDR and best-LDR regime reports, under the stated source geometry and modelling assumptions. It must not be marketed as a demonstrated 94.57-bit post-quantum security guarantee.

## 1. Executive conclusion

The currently recorded `p3-security 0.8.0` proven-model result is **94.56666412 bits**: the composite selects the stronger of the UDR and best-LDR regime reports, and within the selected LDR `m = 3` regime the batched-opening term is binding. NIST Category 1 remains **NOT ESTABLISHED**. The collision-cap value of 128 bits is an explicit model assumption; it is not a demonstrated Poseidon2-W8 collision-resistance result. The full unauthorized-authorization theorem, concrete Poseidon2 quantum analysis, Fiat–Shamir QROM reduction, hiding-PCS proof and weakest-attack resource comparison remain open.

This v0.4 separates the two trace geometries that a single `InstanceShape.log_trace_length` cannot express simultaneously:

- **AIR trace subgroup:** `N = 128`, `log2(N) = 7`. This is the domain used by the AIR/quotient identity and therefore by the DEEP–ALI trace-degree accounting.
- **Effective committed polynomial / FRI input domain:** `256 = 2^8`. This is the ZK-extended polynomial domain used for the main trace and FRI input geometry, so LDT and batching accounting retain `log_trace_length = 8`.

The DEEP terms are recorded for `log=7`; the LDT and batching terms remain at `log=8`. This correction does **not** change the binding minimum: **94.56666412 bits**.

## 2. Source-derived geometry

| Layer / object | Size | Log2 | Use in this assessment |
|---|---:|---:|---|
| Original AIR trace subgroup | 128 | 7 | AIR transition identity and DEEP–ALI trace-degree geometry |
| Effective committed polynomial domain | 256 | 8 | ZK-extended main-trace commitment and FRI input polynomial geometry |
| FRI blowup | 16× | 4 | Configured `log_blowup = 4` |
| FRI LDE domain | 4,096 | 12 | `256 × 16`; actual maximum FRI input LDE domain |
| Quotient chunks | 32 | 5 | ZK-adjusted quotient chunk count |
| Each quotient chunk domain | 128 | 7 | `4096 / 32` |
| Final FRI domain | 16 | 4 | Eight binary folds with `max_log_arity = 1` |

The main trace opens at both the out-of-domain point and its next point because the AIR reads `main.next_slice()`. Its hiding-mask budget is exactly met by the current verifier-side mask height: two points, extension degree two and 60 queries require `2 × (2 × 2 + 60) = 128` rows. This is a zero-slack budget, not an additional security margin.

The FRI LDE domain is **4,096**, not 8,192. The ZK extension has already been accounted for in the 256-element committed polynomial domain. Do not double it a second time.

## 3. Exact security breakdown

All entries are `−log2(error)` bits from the recorded `p3-security 0.8.0` model, except the DEEP entries, which are evaluated using the original AIR trace log (`7`) rather than reusing the FRI-input log (`8`).

### Unique-decoding regime (UDR)

| Term | Bits | Geometry / note |
|---|---:|---|
| ALI | 115.93055023 | AIR composition; 2,149 constraints over the modelled 127-bit extension field |
| DEEP–ALI | 114.95526437 | Term-level value recorded for original AIR trace `log=7` |
| LDT | 74.71245847 | FRI input `log=8`, 4,096-point LDE |
| Batched openings | 105.40941295 | FRI input `log=8`; 772 functions batched |
| Collision cap | 128.00000000 | Explicit assumed cap; not independently established |
| **UDR attained** | **74.71245847** | **LDT binds** |

### Best list-decoding regime (LDR, `m = 3`)

| Term | Bits | Geometry / note |
|---|---:|---|
| ALI | 112.12319531 | AIR composition; `m=3` model output |
| DEEP–ALI | 111.14790945 | Term-level value recorded for original AIR trace `log=7` |
| LDT | 104.15725117 | FRI input `log=8`, 4,096-point LDE |
| Batched openings | 94.56666412 | FRI input `log=8`; 772 functions batched |
| Collision cap | 128.00000000 | Explicit assumed cap; not independently established |
| **LDR attained** | **94.56666412** | **Batched openings bind** |

### Combined model result

\[
\max(74.71245847,\;94.56666412)=94.56666412\text{ bits.}
\]

Each regime is bounded by its weakest named term; the composite report selects the stronger (higher-bit) of the UDR and best-LDR regime results. It is not obtained by adding 20 query-PoW bits to a headline number. The configured query grinding is accounted for only in the FRI query/LDT term. OOD grinding and batch grinding are both zero, so neither changes DEEP–ALI or batched-opening terms.

## 4. Why the 772 batching count is retained

The source-derived opening count is:

\[
2(318+2) + 32(2+2) + (2+2) = 772.
\]

The terms are:

- Main trace: two opening points × (318 AIR columns + 2 hiding columns) = 640.
- Quotient: 32 chunks × (2 extension-field coordinates + 2 hiding columns) = 128.
- Randomization polynomial: one polynomial × (2 extension coordinates + 2 hiding columns) = 4.

Total: `640 + 128 + 4 = 772`. This count assumes the recorded active geometry and hiding-column layout. It is not a proof that all protocol openings or dependencies have been accounted for; that remains part of the source audit.

## 5. The single-log API limitation and the v0.4 convention

`p3-security 0.8.0` decomposes soundness by error source. Its protocol-facing shape carries trace/opening metadata, while the protocol crate must assemble the regime explicitly. The public report exposes named ALI, DEEP, LDT, batching and collision terms. The API's single `InstanceShape.log_trace_length` cannot simultaneously express:

1. the original AIR subgroup log (`7`) used by the DEEP–ALI identity; and
2. the effective ZK-extended FRI polynomial-domain log (`8`) used by FRI/LDT and batching.

Accordingly, the correct accounting convention is **not** to change the whole model shape to `7` (that would understate the committed polynomial / LDT domain), nor to leave every term at `8` (that would use the wrong AIR identity domain for DEEP–ALI). The v0.4 report records both geometries and assigns each named term to its source-defined domain. The corrected log=7 DEEP values are recorded from the term-level calculation in this assessment; the included Python generator does not re-execute the Rust DEEP routine.

The original raw `p3-security` run with the single FRI-oriented shape `log_trace_length=8` yielded DEEP values `113.95543512` (UDR) and `110.14808020` (LDR m=3). The split-geometry DEEP values recorded here are `114.95526437` and `111.14790945`, respectively. The raw log=8 model run must still be reproduced locally. The included Python generator validates that raw transcript and records the split log=7 DEEP values; it does not itself execute the Rust DEEP routine. An automated second Rust evaluation of DEEP at log=7 remains an explicit reproducibility follow-up before treating the entire split ledger as independently replayed.

## 6. Extension-field target analysis

The current p3 model uses an effective extension-field size of **127 bits** (floor of `log2(|EF|)` for the Goldilocks quadratic extension). With 2,149 AIR constraints, the UDR ALI term is:

\[
127 - \log_2(2149) = 115.93055023\text{ bits}.
\]

To make the ALI term reach 128 bits with all other factors held fixed, the field-size input would need to satisfy the **necessary** condition:

\[
\text{field bits} \ge 128 + \log_2(2149) = 139.06944977.
\]

For the current LDR `m=3` ALI result of `112.12319531`, the corresponding necessary field-size input is:

\[
127 + (128 - 112.12319531) = 142.87680469\text{ bits}.
\]

| Target | Current ALI | Required field-bit input (necessary only) | Gap from 127 |
|---|---:|---:|---:|
| UDR ALI ≥ 128 | 115.93055023 | 139.06944977 | 12.06944977 |
| LDR m=3 ALI ≥ 128 | 112.12319531 | 142.87680469 | 15.87680469 |

### Integer extension-degree comparison over Goldilocks

For the Goldilocks prime `p = 18446744069414584321`:

| Extension | Approx. `log2(p^d)` | Floor bits | Clears the necessary ALI targets? |
|---|---:|---:|---|
| `d = 1` | 63.9999999997 | 63 | No |
| `d = 2` | 127.9999999993 | 127 | No |
| `d = 3` | 191.9999999990 | 191 | Numerically yes; implementation and cryptographic review required |

The current main-trace mask height is 128. With two trace opening points and 60 queries, the hiding budget is `2 × (extension_degree × 2 + 60)`: degree 2 requires exactly 128 rows, while degree 3 requires 132 rows and exceeds the current mask height by 4. A cubic extension is therefore not a drop-in replacement; the trace/PCS masking geometry and batching model would need redesign and review first.

The first integer extension degree whose field-size floor exceeds both necessary ALI thresholds is `d = 3`. **This is only a field-size target analysis.** It does not establish that Plonky3 supports the required irreducible cubic extension in the active PCS, that a cubic extension is the right construction, or that the protocol would achieve 128 bits after batching, DEEP, LDT, collision, zero-knowledge, transcript and hash assumptions are composed. It is not a recommendation to change the production field.

## 7. Explicit model assumptions and exclusions

| Item | Recorded setting | What is / is not established |
|---|---:|---|
| `p3-security` | `0.8.0` pinned | Reproducible package model; not an external certificate |
| AIR constraints | 2,149 | Source-derived symbolic count; completeness of the authorization theorem remains open |
| Maximum AIR degree | 10 | Source-derived audit output |
| Extension-field bits | 127 | Model input, not a 128-bit guarantee |
| Collision cap | 128 | Explicit modelling assumption; Poseidon2-W8 collision bound not proven here |
| FRI query count | 60 | Source parameter |
| Query grinding | 20 bits | Applied only to the FRI query phase under the model |
| OOD grinding | 0 | No DEEP/ALI grinding uplift |
| Batch grinding | 0 | No batch-combination grinding uplift |
| Maximum log arity | 1 | Binary folding |
| Final polynomial log length | 0 | Source parameter |
| Secret encoding | 64 bytes / 16 u32 limbs | Encoding size is not proof of 512-bit min-entropy |

This report does **not** establish:

1. A complete AIR-to-proximity reduction for every invalid or unauthorized SAQAS statement.
2. A theorem that the active hiding PCS, transcript schedule, FRI and verifier are identical to every hypothesis of the cited `p3-security` models.
3. A concrete classical or quantum collision/preimage bound for deployed Poseidon2-W8, its domain separation, sponge mode and commitment usage.
4. A Fiat–Shamir QROM reduction for the complete SAQAS protocol, or quantum indifferentiability of the concrete Poseidon2 transcript.
5. A complete zero-knowledge theorem for the hiding PCS and all randomizers.
6. Minimum entropy of wallet-generated/recovered 64-byte secrets.
7. A full adaptive unauthorized-authorization game and composition of all error events.
8. A weakest-attack comparison against all NIST Category 1 resource metrics.

## 8. Production-parameter decision

**No production parameter is changed by v0.4.** The extension-field numbers above are a research target analysis only. Any future field-degree, FRI, grinding, trace, PCS or hash change requires independent cryptographic review, implementation correctness review, benchmark/performance analysis, proof-size and memory evaluation, compatibility assessment and migration plan. Do not alter the active SAQAS parameters on the basis of this report alone.

## 9. Reproduction and source integrity

Run `scripts/generate_source_manifest.py` immediately before regenerating this report. Then replay the pinned model with the helper script, which temporarily uses the production lockfile for offline dependency resolution and restores the research lockfile on exit. Finally generate and verify the v0.4 JSON report.

```bash
cd ~/sahyadri-saqas-soundness
python3 scripts/generate_source_manifest.py
bash scripts/run_saqas_proven_model_v04.sh
# Use the exact transcript path printed by the runner:
python3 scripts/generate_saqas_v04_report.py --model-output reports/<printed-run-file>.txt
python3 scripts/verify_saqas_v04.py
python3 -m json.tool reports/saqas-proven-security-v04.json >/dev/null
```

The model runner preserves `reports/saqas-model-Cargo.lock`, a byte-for-byte snapshot of the production lockfile copied into the research workspace for the successful replay. The report hashes and validates that exact model lock snapshot separately from the restored research `Cargo.lock`; both lockfiles are left unchanged after the run. The generator also hashes the research example, manifests and source-manifest snapshot. It does not recalculate the split log=7 DEEP terms; those are separately recorded in the JSON and need a second Rust-level replay before the whole split ledger can be called independently replayed. It does not modify `Cargo.lock` permanently or the production checkout.

## References

- Plonky3 `p3-security 0.8.0` crate overview and layering: <https://docs.rs/p3-security/0.8.0/p3_security/>
- `p3-security` report types and named terms: <https://docs.rs/p3-security/0.8.0/p3_security/report/>
- `p3-security` LDT interface and composition notes: <https://docs.rs/p3-security/0.8.0/p3_security/ldt/trait.LowDegreeTest.html>
- `p3-security` DEEP budget notes: <https://docs.rs/p3-security/0.8.0/p3_security/budget/>

