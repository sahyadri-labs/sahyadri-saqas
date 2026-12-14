#!/usr/bin/env python3
"""Generate a D3 SAQAS source-binding manifest from node source and geometry test output."""
from __future__ import annotations
import argparse, hashlib, json, re, subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path.home() / "sahyadri-final" / "sahyadri"
REPO = Path(__file__).resolve().parents[1]
OUT = REPO / "reports/saqas-d3-source-binding-manifest.json"
EXPECTED_PROFILE = "SAQAS-GOLDILOCKS-D3-POSEIDON2-AIR-SHA3-PCS-FS-V1"
FILES = [
    "Cargo.toml", "Cargo.lock", "crypto/plonky3/Cargo.toml",
    "crypto/plonky3/src/lib.rs", "crypto/plonky3/src/signatureless_auth.rs",
    "crypto/plonky3/src/config.rs", "crypto/plonky3/src/smt_stark/poseidon2_batch.rs",
    "consensus/core/src/tx.rs",
    "consensus/src/processes/transaction_validator/tx_validation_in_account_context.rs",
    "consensus/src/pipeline/virtual_processor/block_validation.rs",
    "consensus/src/pipeline/virtual_processor/processor.rs",
    "consensus/src/pipeline/virtual_processor/did_changes.rs",
    "wallet/core/src/wallet/mod.rs", "wallet/core/src/shamir_backup.rs",
    "wallet/core/src/storage/keydata/data.rs",
    "wallet/core/src/account/variants/signatureless_stark.rs",
]
REQUIRED_GEOMETRY = [
    "profile_id", "extension_degree", "base_field_modulus",
    "fri_field_log2_cardinality_floor", "trace_height", "trace_log2",
    "zk_committed_trace_height", "main_width", "public_values",
    "fri_log_blowup", "fri_num_queries", "fri_log_final_poly_len",
    "fri_max_log_arity", "fri_commit_pow_bits", "fri_query_pow_bits",
    "random_codewords", "hiding_commit_budget_rows",
    "hiding_two_point_open_budget_rows", "hiding_open_budget_margin_rows",
    "air_constraints", "air_max_constraint_degree", "quotient_chunks",
    "max_combo", "num_batched_functions", "ood_pow_bits",
    "batch_combination_pow_bits", "lookup_pow_bits",
    "collision_resistance_bits", "collision_resistance_status", "security_category",
]

def git(*args):
    p = subprocess.run(["git", "-C", str(ROOT), *args], text=True, capture_output=True)
    return p.stdout.strip() if p.returncode == 0 else None

def constants(text):
    return {k: int(v) for k, v in re.findall(
        r"\b(?:pub\s+)?const\s+([A-Z0-9_]+)\s*:[^=]+\s*=\s*(\d+)\s*;", text
    )}

def parse_geometry(path):
    raw = path.read_text(encoding="utf-8")
    begin, end = "SAQAS_SECURITY_GEOMETRY_BEGIN", "SAQAS_SECURITY_GEOMETRY_END"
    if begin not in raw or end not in raw:
        raise RuntimeError("Geometry transcript is missing its begin/end markers.")
    block = raw.split(begin, 1)[1].split(end, 1)[0]
    result = {}
    for line in block.splitlines():
        if "=" in line:
            key, value = line.strip().split("=", 1)
            result[key] = value
    missing = [k for k in REQUIRED_GEOMETRY if k not in result]
    if missing:
        raise RuntimeError("Geometry output missing keys: " + ", ".join(missing))
    for key in REQUIRED_GEOMETRY:
        if key not in ("profile_id", "extension_type", "collision_resistance_status", "security_category"):
            try:
                result[key] = int(result[key])
            except ValueError as e:
                raise RuntimeError(f"Geometry key {key} is not an integer") from e
    return result

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--geometry-output", type=Path,
                    default=Path("/tmp/saqas_d3_security_geometry.txt"))
    args = ap.parse_args()
    geometry_path = args.geometry_output.expanduser().resolve()
    if not geometry_path.is_file():
        raise RuntimeError(f"Geometry transcript not found: {geometry_path}")

    auth_path = ROOT / "crypto/plonky3/src/signatureless_auth.rs"
    config_path = ROOT / "crypto/plonky3/src/config.rs"
    auth = auth_path.read_text(encoding="utf-8")
    config = config_path.read_text(encoding="utf-8")
    consts = constants(auth)
    profile_match = re.search(
        r'SIGNATURELESS_AUTH_PROFILE_ID\s*:\s*&str\s*=\s*"([^"]+)"', auth
    )
    if not profile_match:
        raise RuntimeError("SAQAS profile ID declaration is missing.")
    profile = profile_match.group(1)
    if profile != EXPECTED_PROFILE:
        raise RuntimeError(f"Expected {EXPECTED_PROFILE}, found {profile}")
    if "type SignaturelessAuthEF = CubicTrinomialExtensionField<F>;" not in auth:
        raise RuntimeError("D3 cubic extension type alias is missing.")
    if "SAQASV3" not in auth:
        raise RuntimeError("SAQAS V3 proof envelope marker is missing.")
    if "SignaturelessAuthPcs::new" not in auth or "SIGNATURELESS_AUTH_FRI_RANDOM_CODEWORDS" not in auth:
        raise RuntimeError("D3 hiding PCS constructor/profile binding is missing.")

    fri_match = re.search(r"let\s+fri_params\s*=\s*p3_fri::FriParameters\s*\{(.*?)\};", auth, re.S)
    if not fri_match:
        raise RuntimeError("Production SAQAS FriParameters literal was not found.")
    fri_block = fri_match.group(1)
    fri_names = [
        "log_blowup", "log_final_poly_len", "max_log_arity", "num_queries",
        "commit_proof_of_work_bits", "query_proof_of_work_bits", "batch_proof_of_work_bits",
    ]
    fri = {}
    for name in fri_names:
        m = re.search(r"\b" + name + r"\s*:\s*([A-Z0-9_]+|\d+)", fri_block)
        if not m:
            raise RuntimeError(f"Production FRI parameter {name} is missing.")
        token = m.group(1)
        fri[name] = int(token) if token.isdigit() else consts.get(token)
        if fri[name] is None:
            raise RuntimeError(f"Cannot resolve production FRI parameter {name}: {token}")

    required_consts = [
        "AUTH_TRACE_HEIGHT", "NUM_AUTH_PUBLIC_VALUES",
        "SIGNATURELESS_AUTH_FRI_LOG_BLOWUP", "SIGNATURELESS_AUTH_FRI_LOG_FINAL_POLY_LEN",
        "SIGNATURELESS_AUTH_FRI_MAX_LOG_ARITY", "SIGNATURELESS_AUTH_FRI_NUM_QUERIES",
        "SIGNATURELESS_AUTH_FRI_COMMIT_POW_BITS", "SIGNATURELESS_AUTH_FRI_QUERY_POW_BITS",
        "SIGNATURELESS_AUTH_FRI_BATCH_POW_BITS", "SIGNATURELESS_AUTH_FRI_RANDOM_CODEWORDS",
    ]
    missing_consts = [k for k in required_consts if k not in consts]
    if missing_consts:
        raise RuntimeError("Missing production constants: " + ", ".join(missing_consts))

    geometry = parse_geometry(geometry_path)
    if geometry["profile_id"] != profile:
        raise RuntimeError("Geometry transcript profile does not match current node source.")
    if geometry["trace_height"] != consts["AUTH_TRACE_HEIGHT"]:
        raise RuntimeError("Geometry trace height does not match node source constant.")
    if geometry["public_values"] != consts["NUM_AUTH_PUBLIC_VALUES"]:
        raise RuntimeError("Geometry public-value count does not match node source constant.")
    if geometry["random_codewords"] != consts["SIGNATURELESS_AUTH_FRI_RANDOM_CODEWORDS"]:
        raise RuntimeError("Geometry random-codeword count does not match node source constant.")
    if geometry["extension_degree"] != geometry["random_codewords"]:
        raise RuntimeError("D3 extension dimension and hiding random-codeword count differ.")
    if "CubicTrinomial" not in geometry.get("extension_type", ""):
        raise RuntimeError("Geometry transcript does not identify the cubic trinomial extension.")
    if geometry["collision_resistance_bits"] != 0 or geometry["collision_resistance_status"] != "NOT_ESTABLISHED":
        raise RuntimeError("Refusing to import any unverified collision-resistance credit.")
    if geometry["security_category"] != "NOT_ESTABLISHED":
        raise RuntimeError("Geometry transcript must not declare a NIST category.")
    if geometry["zk_committed_trace_height"] != 2 * geometry["trace_height"]:
        raise RuntimeError("ZK committed trace height does not match hiding PCS doubling.")
    if geometry["hiding_two_point_open_budget_rows"] > geometry["trace_height"]:
        raise RuntimeError("Two-point hiding budget exceeds the trace mask height.")
    if geometry["hiding_open_budget_margin_rows"] < 0:
        raise RuntimeError("Negative hiding budget margin.")

    p = geometry["base_field_modulus"]
    d = geometry["extension_degree"]
    field_floor = (pow(p, d)).bit_length() - 1
    if geometry["fri_field_log2_cardinality_floor"] != field_floor:
        raise RuntimeError(
            "Field-cardinality floor mismatch: transcript="
            f"{geometry['fri_field_log2_cardinality_floor']}, exact={field_floor}"
        )

    if geometry["batch_combination_pow_bits"] != fri["batch_proof_of_work_bits"]:
        raise RuntimeError("Batch-combination grinding differs from production FRI batch PoW.")

    for field_name, source_name in [
        ("fri_log_blowup", "log_blowup"),
        ("fri_num_queries", "num_queries"),
        ("fri_log_final_poly_len", "log_final_poly_len"),
        ("fri_max_log_arity", "max_log_arity"),
        ("fri_commit_pow_bits", "commit_proof_of_work_bits"),
        ("fri_query_pow_bits", "query_proof_of_work_bits"),
    ]:
        if geometry[field_name] != fri[source_name]:
            raise RuntimeError(f"Geometry {field_name} differs from production source FRI value.")

    file_hashes = {}
    missing_files = []
    for rel in FILES:
        path = ROOT / rel
        if not path.is_file():
            missing_files.append(rel)
            continue
        data = path.read_bytes()
        file_hashes[rel] = {"sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}
    if missing_files:
        raise RuntimeError("Node source files missing: " + ", ".join(missing_files))

    status = git("status", "--porcelain=v1", "--untracked-files=all") or ""
    manifest = {
        "schema": "sahyadri.saqas.d3.source_binding_manifest.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_repository": {
            "path": str(ROOT), "git_head": git("rev-parse", "HEAD"),
            "git_branch": git("branch", "--show-current"),
            "working_tree_dirty": bool(status),
            "git_status": status.splitlines() if status else [],
        },
        "protocol_profile": {
            "profile_id": profile,
            "proof_envelope": "SAQASV3",
            "extension_type": "CubicTrinomialExtensionField<Goldilocks>",
            "extension_degree": d,
            "fri_parameters": fri,
            "constants": {k: consts[k] for k in required_consts},
            "base_field_declaration": re.findall(r"pub\s+type\s+F\s*=\s*([^;]+);", config),
        },
        "geometry": geometry,
        "geometry_transcript": {
            "path": str(geometry_path),
            "sha256": hashlib.sha256(geometry_path.read_bytes()).hexdigest(),
        },
        "source_files": file_hashes,
        "source_checks": {
            "missing_files": [],
            "profile_matches_geometry": True,
            "fri_parameters_match_production": True,
            "extension_dimension_matches_random_codewords": True,
            "hiding_budget_passes": True,
            "field_cardinality_floor_matches_exact_integer_arithmetic": True,
        },
        "security_assessment": {
            "collision_resistance_status": "NOT_ESTABLISHED",
            "collision_resistance_credit_bits": None,
            "fiat_shamir_qrom_status": "NOT_ESTABLISHED",
            "air_to_proximity_reduction_status": "NOT_ESTABLISHED",
            "end_to_end_security_claim": False,
            "nist_category_1": "NOT_ESTABLISHED",
            "nist_category_3": "NOT_ESTABLISHED",
        },
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("Manifest:", OUT)
    print("Node HEAD:", manifest["source_repository"]["git_head"])
    print("Profile:", profile)
    print("Source files pinned:", len(file_hashes))
    print("Geometry transcript SHA256:", manifest["geometry_transcript"]["sha256"])
    print("Field cardinality floor:", field_floor)
    print("AIR constraints / quotient chunks / batched functions:",
          geometry["air_constraints"], geometry["quotient_chunks"], geometry["num_batched_functions"])
    print("Collision resistance: NOT ESTABLISHED")
    print("NIST Category 1: NOT ESTABLISHED")

if __name__ == "__main__":
    main()
