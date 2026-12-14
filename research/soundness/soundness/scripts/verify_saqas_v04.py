#!/usr/bin/env python3
"""Fail-closed consistency checks for the generated SAQAS v0.4 JSON report."""
import hashlib, json, math, re, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
P=18446744069414584321

def need(ok,msg):
    if not ok: raise SystemExit('FAIL: '+msg)

p=ROOT/'reports/saqas-proven-security-v04.json'
need(p.is_file(),'run scripts/generate_saqas_v04_report.py first')
r=json.loads(p.read_text())
# Verify the lockfile snapshot actually used by the p3-security model replay.
prov=r.get('model_lock_provenance')
need(isinstance(prov,dict),'missing model Cargo.lock provenance')
lock_path=ROOT/prov.get('path','')
need(lock_path.is_file(),'model Cargo.lock snapshot is missing')
lock_bytes=lock_path.read_bytes()
need(hashlib.sha256(lock_bytes).hexdigest()==prov.get('sha256'),'model Cargo.lock snapshot hash mismatch')
lock_text=lock_bytes.decode('utf-8')
blocks=re.split(r'(?m)^\[\[package\]\]\s*$',lock_text)
need(any(re.search(r'(?m)^name\s*=\s*"p3-security"\s*$',b) and re.search(r'(?m)^version\s*=\s*"0\.8\.0"\s*$',b) for b in blocks),'model lock snapshot lacks p3-security 0.8.0')
need(r['schema']=='sahyadri.saqas.proven_model_split_geometry.v0.4','wrong schema')
g=r['geometry']; need(g['air_trace_rows']==128 and g['air_trace_log2']==7,'AIR geometry mismatch')
need(g['effective_committed_polynomial_domain']==256 and g['fri_input_log2']==8,'FRI input geometry mismatch')
need(g['fri_lde_domain']==4096 and g['fri_lde_log2']==12,'FRI LDE geometry mismatch')
need(g['quotient_chunks']==32 and g['quotient_chunk_domain']==128,'quotient geometry mismatch')
b=r['batched_openings']
need(2*(318+2)+32*(2+2)+(2+2)==772 and b['num_batched_functions']==772,'batched-opening count mismatch')
terms=r['split_geometry_terms']; u=terms['udr']; l=terms['ldr_m3']
need(abs(u['deep_ali']-114.95526437)<1e-9 and abs(l['deep_ali']-111.14790945)<1e-9,'split DEEP terms mismatch')
need(abs(min(u['ali'],u['deep_ali'],u['ldt'],u['batch'],u['collision_cap'])-u['attained'])<1e-9,'UDR min mismatch')
need(abs(min(l['ali'],l['deep_ali'],l['ldt'],l['batch'],l['collision_cap'])-l['attained'])<1e-9,'LDR min mismatch')
combined=max(u['attained'],l['attained'])
need(abs(combined-94.56666412)<1e-9,'combined regime selection mismatch')
need(abs(r['verdict']['source_derived_model_bits']-combined)<1e-9,'headline mismatch')
e=r['extension_field_target_analysis']
zk=e['zk_hiding_budget_check']
need(zk['degree_2_required_budget']==128 and zk['current_lde_mask_height']==128 and zk['degree_2_margin_rows']==0,'current quadratic hiding budget mismatch')
need(zk['degree_3_required_budget']==132 and zk['degree_3_margin_rows']==-4 and zk['degree_3_status']=='INSUFFICIENT_WITH_CURRENT_MASK_GEOMETRY','cubic hiding budget feasibility mismatch')
need(abs(e['udr_ali_field_bits_target_necessary_only']-139.0694497674)<1e-8,'UDR field target mismatch')
need(abs(e['ldr_m3_ali_field_bits_target_necessary_only']-142.87680469)<1e-8,'LDR field target mismatch')
need(math.floor(math.log2(P**2))==127 and math.floor(math.log2(P**3))==191,'extension-degree arithmetic mismatch')
need(r['verdict']['nist_category_1']=='NOT_ESTABLISHED','NIST status must remain not established')
need(r['reproduction']['production_parameters_changed'] is False,'production-parameter flag must remain false')
need(r['split_deep_recalculation']['python_generator_reexecutes_deep_formula'] is False,'do not claim the Python generator recalculates Rust DEEP')
need(r['reproduction']['split_deep_recalculation_reexecuted'] is False,'split DEEP replay status must remain explicit')
print('PASS: SAQAS v0.4 split geometry, named terms, combined result, batching count and extension targets are internally consistent.')
print('Model result: 94.56666412 bits (94.57 rounded); NIST Category 1: NOT ESTABLISHED.')
