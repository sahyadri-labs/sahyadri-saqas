#!/usr/bin/env python3
import hashlib
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path.home() / "sahyadri-final" / "sahyadri"
OUT = Path("reports/saqas-source-manifest.json")

FILES = [
    "crypto/plonky3/src/signatureless_auth.rs",
    "crypto/plonky3/src/config.rs",
    "crypto/plonky3/src/smt_stark/poseidon2_batch.rs",
    "Cargo.toml",
    "Cargo.lock",
]
if (ROOT / "crypto/plonky3/Cargo.toml").is_file():
    FILES.append("crypto/plonky3/Cargo.toml")

def git(*args):
    try:
        return subprocess.check_output(
            ["git", "-C", str(ROOT), *args],
            text=True, stderr=subprocess.DEVNULL
        ).strip()
    except Exception:
        return None

def const_value(src, name):
    pattern = r"\bconst\s+" + re.escape(name) + r"\s*:[^=]+\s*=\s*(0x[0-9a-fA-F_]+|\d+)"
    m = re.search(pattern, src)
    return int(m.group(1).replace("_", ""), 0) if m else None

def fri_values(src):
    m = re.search(
        r"let\s+fri_params\s*=\s*p3_fri::FriParameters\s*\{(.*?)\};",
        src, re.S
    )
    if not m:
        return {}
    block = m.group(1)
    names = [
        "log_blowup", "log_final_poly_len", "max_log_arity",
        "num_queries", "commit_proof_of_work_bits",
        "query_proof_of_work_bits", "batch_proof_of_work_bits",
    ]
    result = {}
    for name in names:
        v = re.search(r"\b" + name + r"\s*:\s*(\d+)", block)
        result[name] = int(v.group(1)) if v else None
    return result

auth_path = ROOT / FILES[0]
config_path = ROOT / FILES[1]

if not auth_path.is_file() or not config_path.is_file():
    raise SystemExit("ERROR: production source files not found; check ROOT path")

auth = auth_path.read_text()
config = config_path.read_text()

hashes = {}
missing = []
for name in FILES:
    path = ROOT / name
    if path.is_file():
        hashes[name] = {
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "size_bytes": path.stat().st_size,
        }
    else:
        missing.append(name)

constants = {
    name: const_value(auth, name)
    for name in [
        "WIDTH", "NUM_AUTH_PUBLIC_VALUES", "AUTH_TRACE_HEIGHT",
        "AUTH_SECRET_WORDS_PER_ROW", "AUTH_SECRET_BITS_PER_WORD",
        "AUTH_SECRET_RANGE_BITS_COLUMNS",
    ]
}

# If this constant is expressed as the product of the two source
# dimensions, compute it from those already extracted constants.
if constants.get("AUTH_SECRET_RANGE_BITS_COLUMNS") is None and re.search(
    r"AUTH_SECRET_WORDS_PER_ROW\s*\*\s*AUTH_SECRET_BITS_PER_WORD", auth
):
    words = constants.get("AUTH_SECRET_WORDS_PER_ROW")
    bits = constants.get("AUTH_SECRET_BITS_PER_WORD")
    if words is not None and bits is not None:
        constants["AUTH_SECRET_RANGE_BITS_COLUMNS"] = words * bits

fri = fri_values(auth)

markers = {
    "hiding_merkle_mmcs": "MerkleTreeHidingMmcs" in auth,
    "hiding_fri_pcs": "HidingFriPcs" in auth,
    "os_rng": "SysRng" in auth,
    "fresh_rng": "fresh_signatureless_auth_rng" in auth,
    "air_constraints": "impl<AB> Air<AB> for SignaturelessAuthAir" in auth,
    "secret_bit_constraints": "bit.clone() * (bit.clone() - AB::Expr::ONE)" in auth,
    "secret_witness_augmentation": "append_secret_range_witnesses" in auth,
}

expected_fri = {
    "log_blowup": 4,
    "log_final_poly_len": 0,
    "max_log_arity": 1,
    "num_queries": 60,
    "commit_proof_of_work_bits": 0,
    "query_proof_of_work_bits": 20,
    "batch_proof_of_work_bits": 0,
}
drift = [
    f"{k}: expected {v}, found {fri.get(k)}"
    for k, v in expected_fri.items() if fri.get(k) != v
]

status = git("status", "--porcelain=v1", "--untracked-files=all")
manifest = {
    "schema": "sahyadri.saqas.source-manifest.v1",
    "assessment": "PRELIMINARY_SOURCE_PINNED_REVIEW",
    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    "source_repository": {
        "path": str(ROOT),
        "git_head": git("rev-parse", "HEAD"),
        "git_branch": git("branch", "--show-current"),
        "working_tree_dirty": bool(status),
        "git_status": status.splitlines() if status else [],
    },
    "source_files": hashes,
    "missing_source_files": missing,
    "implementation": {
        "constants": constants,
        "fri_parameters": fri,
        "shared_config_generic_values": {
            "LOG_BLOWUP": const_value(config, "LOG_BLOWUP"),
            "NUM_QUERIES": const_value(config, "NUM_QUERIES"),
            "PROOF_OF_WORK_BITS": const_value(config, "PROOF_OF_WORK_BITS"),
        },
        "field_types": {
            "F": "Goldilocks",
            "EF": "BinomialExtensionField<Goldilocks, 2>",
        },
        "public_input_layout": {
            "sender_address_fields": 4,
            "transaction_hash_u32_limbs": 8,
            "authorization_tag_fields": 4,
            "total_public_values": 16,
        },
        "secret_encoding": {
            "bytes": 64,
            "u32_limbs": 16,
            "bits_per_limb": 32,
            "entropy_claim": "Not inferred from serialized key length.",
        },
        "source_markers": markers,
    },
    "source_checks": {
        "fri_parameter_drift": drift,
        "missing_source_files": missing,
        "missing_markers": [k for k, v in markers.items() if not v],
    },
    "security_verdict": {
        "nist_category_1": "NOT_ESTABLISHED",
        "proven_fri_security_bits": None,
        "quantum_security_bits": None,
        "reason": "Implementation parameters alone do not establish FRI, QROM, hash, or end-to-end authorization security.",
    },
}

OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps(manifest, indent=2) + "\n")

print("Manifest:", OUT)
print("Source HEAD:", manifest["source_repository"]["git_head"])
print("Dirty source tree:", manifest["source_repository"]["working_tree_dirty"])
print("Hashed files:", len(hashes))
print("Missing files:", missing)
print("SAQAS FRI:", fri)
print("FRI parameter drift:", drift)
print("Missing markers:", manifest["source_checks"]["missing_markers"])
print("NIST Category 1: NOT ESTABLISHED")
