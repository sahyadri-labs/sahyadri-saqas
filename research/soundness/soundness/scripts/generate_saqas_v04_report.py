#!/usr/bin/env python3
"""Generate the auditable SAQAS v0.4 split-geometry JSON report."""
from __future__ import annotations
import argparse, hashlib, json, math, re, sys, tomllib
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
P = 18446744069414584321
CONSTRAINTS = 2149
EXPECTED_RAW = [
    115.93055023, 113.95543512, 74.71245847, 105.40941295,
    112.12319531, 110.14808020, 104.15725117, 94.56666412,
]
EXPECTED_SPLIT = {
    "udr": {"ali":115.93055023,"deep_ali":114.95526437,"ldt":74.71245847,"batch":105.40941295,"collision_cap":128.0,"attained":74.71245847,"binding":"ldt"},
    "ldr_m3": {"ali":112.12319531,"deep_ali":111.14790945,"ldt":104.15725117,"batch":94.56666412,"collision_cap":128.0,"attained":94.56666412,"binding":"batch"},
}

def sha256(path: Path) -> str:
    h=hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''):
            h.update(block)
    return h.hexdigest()

def require(cond, msg):
    if not cond: raise SystemExit("ERROR: " + msg)

def _p3_security_spec(doc):
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        deps = doc.get(section, {})
        if not isinstance(deps, dict):
            continue
        for alias, spec in deps.items():
            package = spec.get("package", alias) if isinstance(spec, dict) else alias
            if package == "p3-security":
                return spec
    return None

def check_pin(crate_manifest: str, root_manifest: str):
    crate_doc = tomllib.loads(crate_manifest)
    root_doc = tomllib.loads(root_manifest)
    spec = _p3_security_spec(crate_doc)
    require(spec is not None, "fri-soundness has no direct p3-security dependency")
    if isinstance(spec, dict) and spec.get("workspace") is True:
        spec = _p3_security_spec({"dependencies": root_doc.get("workspace", {}).get("dependencies", {})})
        require(spec is not None, "workspace-inherited p3-security dependency is missing from workspace.dependencies")
    version = spec if isinstance(spec, str) else spec.get("version") if isinstance(spec, dict) else None
    require(version == "=0.8.0", f"p3-security must be exactly pinned to =0.8.0; found {version!r}")

def check_lock(lock: str):
    blocks = re.split(r'\[\[package\]\]\s*', lock)
    found = any(re.search(r'(?m)^name\s*=\s*"p3-security"\s*$', b) and re.search(r'(?m)^version\s*=\s*"0\.8\.0"\s*$', b) for b in blocks)
    require(found, 'Cargo.lock must contain package p3-security version 0.8.0')

def parse_numbers(text: str):
    return [float(x) for x in re.findall(r'(?<![A-Za-z0-9_])\d+\.\d{4,}(?![A-Za-z0-9_])', text)]

def verify_model_transcript(path: Path):
    require(path.is_file(), f'model output file not found: {path}')
    nums=parse_numbers(path.read_text(encoding='utf-8',errors='replace'))
    missing=[]
    for expected in EXPECTED_RAW:
        if not any(abs(v-expected) <= 1e-6 for v in nums): missing.append(expected)
    require(not missing, 'captured p3-security output is missing expected log=8 snapshot value(s): ' + ', '.join(map(str,missing)))
    return {"path":str(path.relative_to(ROOT) if path.is_relative_to(ROOT) else path),"sha256":sha256(path),"validated_expected_raw_model_terms":True,"expected_numeric_values":EXPECTED_RAW}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--model-output', type=Path, help='captured stdout/stderr from scripts/run_saqas_proven_model_v04.sh')
    args=ap.parse_args()
    paths={
      'source_manifest':ROOT/'reports/saqas-source-manifest.json',
      'source_manifest_generator':ROOT/'scripts/generate_source_manifest.py',
      'proven_report_example':ROOT/'crates/fri-soundness/examples/saqas_proven_report.rs',
      'fri_crate_manifest':ROOT/'crates/fri-soundness/Cargo.toml',
      'root_manifest':ROOT/'Cargo.toml',
      'lockfile':ROOT/'Cargo.lock',
      'model_lockfile':ROOT/'reports/saqas-model-Cargo.lock',
    }
    for label,path in paths.items(): require(path.is_file(),f'missing {label}: {path.relative_to(ROOT)}')
    source_manifest=json.loads(paths['source_manifest'].read_text(encoding='utf-8'))
    check_pin(paths['fri_crate_manifest'].read_text(encoding='utf-8'), paths['root_manifest'].read_text(encoding='utf-8'))
    check_lock(paths['model_lockfile'].read_text(encoding='utf-8'))
    report_example=paths['proven_report_example'].read_text(encoding='utf-8')
    require('proven_security_report' in report_example or 'proven_security(' in report_example,
            'saqas_proven_report.rs does not appear to call p3-security proven model')

    model_replay={
      'status':'NOT_REPLAYED_BY_GENERATOR',
      'note':'The numbers below are the supplied successful p3-security 0.8.0 model snapshot. The Python generator does not execute Rust. Pass --model-output after running the local replay helper to validate captured console output.',
    }
    if args.model_output:
        model_path=args.model_output if args.model_output.is_absolute() else (ROOT/args.model_output)
        model_replay={"status":"REPLAY_OUTPUT_CAPTURED_AND_VALUES_CHECKED", **verify_model_transcript(model_path)}

    log2p=math.log2(P)
    ext={}
    for d in (1,2,3,4):
        bits=math.log2(P**d)
        ext[str(d)]={"extension_degree":d,"log2_cardinality":bits,"floor_bits":math.floor(bits)}
    udr_target=128.0+math.log2(CONSTRAINTS)
    ldr_target=127.0+(128.0-112.12319531)
    payload={
      "schema":"sahyadri.saqas.proven_model_split_geometry.v0.4",
      "assessment_id":"SAQAS-SPA-2026-12-04-v0.4",
      "generated_at_utc":datetime.now(timezone.utc).isoformat(),
      "verdict":{"source_derived_model_bits":94.56666412,"rounded_bits":94.57,"nist_category_1":"NOT_ESTABLISHED","end_to_end_security_claim":False},
      "model":{"crate":"p3-security","version":"0.8.0","model_kind":"proven UDR plus best-LDR composite","collision_cap_bits":128,"collision_cap_status":"EXPLICIT_ASSUMPTION_NOT_CRYPTOGRAPHICALLY_ESTABLISHED"},
      "geometry":{"air_trace_rows":128,"air_trace_log2":7,"effective_committed_polynomial_domain":256,"fri_input_log2":8,"fri_log_blowup":4,"fri_blowup":16,"fri_lde_domain":4096,"fri_lde_log2":12,"quotient_chunks":32,"quotient_chunk_domain":128,"final_fri_domain":16,"final_fri_log2":4,"max_log_arity":1,"binary_fold_rounds":8,"accounting_rule":{"deep_ali_uses_air_trace_log2":7,"ldt_and_batch_use_fri_input_log2":8,"single_instance_shape_log_trace_length_cannot_represent_both":True}},
      "air":{"width":318,"public_values":16,"constraints":CONSTRAINTS,"maximum_degree":10,"zk_constraint_degree":11},
      "fri_parameters":{"num_queries":60,"query_pow_bits":20,"ood_pow_bits":0,"batch_pow_bits":0,"commit_pow_bits":0,"extension_field":"Goldilocks quadratic extension","extension_field_floor_bits":127},
      "batched_openings":{"main_trace_points":2,"main_trace_width":318,"main_trace_hiding_columns":2,"quotient_chunks":32,"extension_field_coordinates_per_chunk":2,"quotient_hiding_columns_per_chunk":2,"randomization_polynomial_width":2,"randomization_hiding_columns":2,"formula":"2*(318+2) + 32*(2+2) + (2+2)","num_batched_functions":772},
      "raw_p3_security_run_log8":{
        "udr":{"ali":115.93055023,"deep_ali":113.95543512,"ldt":74.71245847,"batch":105.40941295,"collision_cap":128.0,"attained":74.71245847,"binding":"ldt"},
        "ldr_m3":{"ali":112.12319531,"deep_ali":110.14808020,"ldt":104.15725117,"batch":94.56666412,"collision_cap":128.0,"attained":94.56666412,"binding":"batch"}
      },
      "split_geometry_terms":EXPECTED_SPLIT,
      "split_deep_recalculation":{"air_trace_log2":7,"raw_p3_report_shape_log2":8,"raw_log8_udr_deep":113.95543512,"raw_log8_ldr_m3_deep":110.14808020,"recorded_log7_udr_deep":114.95526437,"recorded_log7_ldr_m3_deep":111.14790945,"python_generator_reexecutes_deep_formula":False,"status":"TERM_LEVEL_LOG7_VALUES_RECORDED; AUTOMATED_SECOND_RUST_EVALUATION_PENDING"},
      "combined_model_result":{"udr_attained":74.71245847,"ldr_m3_attained":94.56666412,"selected_security_bits":94.56666412,"regime_selection":"max(udr_attained, ldr_m3_attained)","binding_regime":"ldr_m3","binding_term":"batch"},
      "extension_field_target_analysis":{"base_field_name":"Goldilocks","base_field_modulus":P,"base_field_log2_cardinality":log2p,"current_extension_degree":2,"current_floor_bits":127,"constraints":CONSTRAINTS,"udr_ali_bits_current":115.93055023,"udr_ali_field_bits_target_necessary_only":udr_target,"udr_ali_gap_from_127_bits":udr_target-127.0,"ldr_m3_ali_bits_current":112.12319531,"ldr_m3_ali_field_bits_target_necessary_only":ldr_target,"ldr_m3_ali_gap_from_127_bits":ldr_target-127.0,"extension_degree_floor_bits":ext,"zk_hiding_budget_check":{"formula":"2 * (extension_degree * main_trace_opening_points + num_queries)","main_trace_opening_points":2,"num_queries":60,"current_lde_mask_height":128,"degree_2_required_budget":128,"degree_2_margin_rows":0,"degree_3_required_budget":132,"degree_3_margin_rows":-4,"degree_3_status":"INSUFFICIENT_WITH_CURRENT_MASK_GEOMETRY","interpretation":"A cubic extension cannot replace the quadratic extension with current masking geometry: it requires 132 rows while the current verifier mask height is 128. The hiding PCS/trace design must be changed and re-audited first."},"first_integer_extension_degree_that_clears_both_necessary_ali_targets":3,"warning":"Necessary ALI-only field-size targets; not sufficient for composite or end-to-end security. Degree-3 extension support, irreducibility, PCS compatibility and performance are not established."},
      "reproduction":{"model_execution":model_replay,"generator_executes_rust":False,"split_deep_recalculation_reexecuted":False,"production_parameters_changed":False,"production_repository_modified":False,"notes":"Re-run source manifest and p3-security example locally before release. The optional transcript check verifies raw log=8 values; split DEEP values are term-level AIR-log=7 accounting."},
      "model_lock_provenance":{"path":"reports/saqas-model-Cargo.lock","sha256":sha256(paths['model_lockfile']),"package":"p3-security","version":"0.8.0","source":"production Cargo.lock copied by the v0.4 runner before temporary Cargo.lock substitution"},
      "source_identity":{"sha256":{label:sha256(path) for label,path in paths.items()},"manifest_top_level_keys":sorted(source_manifest.keys())},
      "limitations":["The split log=7 DEEP values are recorded but not re-executed by the included Python generator; add a second Rust term evaluation before calling the split ledger independently replayed","AIR-to-proximity reduction is not complete","Hiding PCS zero-knowledge theorem is not complete","Concrete Poseidon2-W8 classical and quantum cryptanalysis is not complete","Fiat-Shamir QROM reduction for the complete SAQAS transcript is not complete","Wallet secret minimum entropy is not established by its 64-byte encoding","Collision cap 128 is an explicit assumption","Complete unauthorized-authorization game and error composition are not established","NIST Category 1 is not established"],
    }
    out=ROOT/'reports/saqas-proven-security-v04.json'
    out.write_text(json.dumps(payload,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    print('WROTE',out.relative_to(ROOT))
    print('Model result:',payload['verdict']['source_derived_model_bits'],'bits')
    print('AIR trace log / FRI input log:',7,'/',8)
    print('FRI LDE domain:',4096)
    print('UDR:',payload['split_geometry_terms']['udr'])
    print('LDR m=3:',payload['split_geometry_terms']['ldr_m3'])
    print('Necessary ALI field-bit targets:',f"UDR >= {udr_target:.8f}; LDR m=3 >= {ldr_target:.8f}")
    print('Captured model transcript:',model_replay['status'])
    print('NIST Category 1: NOT ESTABLISHED')

if __name__=='__main__': main()
