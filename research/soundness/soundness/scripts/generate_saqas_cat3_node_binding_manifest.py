#!/usr/bin/env python3

import hashlib
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path.home() / "sahyadri-final" / "sahyadri"
OUT = Path("reports/saqas-cat3-node-binding-manifest.json")

FILES = [
    "Cargo.toml",
    "Cargo.lock",
    "crypto/plonky3/Cargo.toml",
    "crypto/plonky3/src/lib.rs",
    "crypto/plonky3/src/signatureless_auth.rs",
    "crypto/plonky3/src/config.rs",
    "crypto/plonky3/src/smt_stark/poseidon2_batch.rs",
    "consensus/core/src/tx.rs",
    "consensus/src/processes/transaction_validator/tx_validation_in_account_context.rs",
    "consensus/src/pipeline/virtual_processor/block_validation.rs",
    "consensus/src/pipeline/virtual_processor/processor.rs",
    "consensus/src/pipeline/virtual_processor/did_changes.rs",
    "wallet/core/src/wallet/mod.rs",
    "wallet/core/src/shamir_backup.rs",
    "wallet/core/src/storage/keydata/data.rs",
    "wallet/core/src/account/variants/signatureless_stark.rs",
]

def git(*args):
    try:
        result = subprocess.run(
            ["git", "-C", str(ROOT), *args],
            text=True,
            capture_output=True,
            check=False,
        )
        return result.stdout.strip() if result.returncode == 0 else None
    except Exception:
        return None

def read(relative):
    path = ROOT / relative
    return path.read_text(encoding="utf-8") if path.is_file() else ""

def const_values(source):
    result = {}
    pattern = (
        r"\b(?:pub\s+)?const\s+([A-Z0-9_]+)\s*:"
        r"[^=]+\s*=\s*(\d+)\s*;"
    )
    for name, value in re.findall(pattern, source):
        result[name] = int(value)
    return result

auth = read("crypto/plonky3/src/signatureless_auth.rs")
validator = read(
    "consensus/src/processes/transaction_validator/tx_validation_in_account_context.rs"
)
block_validation = read(
    "consensus/src/pipeline/virtual_processor/block_validation.rs"
)
processor = read("consensus/src/pipeline/virtual_processor/processor.rs")
did = read("consensus/src/pipeline/virtual_processor/did_changes.rs")
wallet = read("wallet/core/src/wallet/mod.rs")
backup = read("wallet/core/src/shamir_backup.rs")
keydata = read("wallet/core/src/storage/keydata/data.rs")
tx = read("consensus/core/src/tx.rs")
config = read("crypto/plonky3/src/config.rs")

constants = const_values(auth)

def resolve(value):
    if value is None:
        return None
    if value.isdigit():
        return int(value)
    return constants.get(value)

fri_block_match = re.search(
    r"let\s+fri_params\s*=\s*p3_fri::FriParameters\s*\{(.*?)\};",
    auth,
    re.S,
)

fri_parameters = {}
if fri_block_match:
    block = fri_block_match.group(1)
    names = [
        "log_blowup",
        "log_final_poly_len",
        "max_log_arity",
        "num_queries",
        "commit_proof_of_work_bits",
        "query_proof_of_work_bits",
        "batch_proof_of_work_bits",
    ]
    for name in names:
        match = re.search(
            r"\b" + name + r"\s*:\s*([A-Z0-9_]+|\d+)",
            block,
        )
        fri_parameters[name] = resolve(match.group(1)) if match else None

profile_match = re.search(
    r'SIGNATURELESS_AUTH_PROFILE_ID\s*:\s*&str\s*=\s*"([^"]+)"',
    auth,
)

source_hashes = {}
missing = []

for relative in FILES:
    path = ROOT / relative
    if not path.is_file():
        missing.append(relative)
        continue

    data = path.read_bytes()
    source_hashes[relative] = {
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
    }

status = git("status", "--porcelain=v1", "--untracked-files=all") or ""

markers = {
    "profile_id_declared": bool(profile_match),
    "named_fri_constants": all(
        name in constants
        for name in [
            "SIGNATURELESS_AUTH_FRI_LOG_BLOWUP",
            "SIGNATURELESS_AUTH_FRI_LOG_FINAL_POLY_LEN",
            "SIGNATURELESS_AUTH_FRI_MAX_LOG_ARITY",
            "SIGNATURELESS_AUTH_FRI_NUM_QUERIES",
            "SIGNATURELESS_AUTH_FRI_COMMIT_POW_BITS",
            "SIGNATURELESS_AUTH_FRI_QUERY_POW_BITS",
            "SIGNATURELESS_AUTH_FRI_BATCH_POW_BITS",
        ]
    ),
    "consensus_transaction_verifier": "verify_signatureless_auth" in validator,
    "block_validation_calls_deterministic_filter":
        "filter_stark_flash_deterministic" in block_validation,
    "virtual_processor_filters_stark_transactions":
        "filter_stark_flash_deterministic" in processor,
    "did_signatureless_verifier": "verify_signatureless_auth" in did,
    "generated_secret_uses_os_rng":
        "OsRng.fill_bytes" in wallet and "Zeroizing::new([0u8; 64])" in wallet,
    "mnemonic_derivation_uses_pbkdf2": "pbkdf2::<Hmac<Sha512>>" in backup,
    "mnemonic_derivation_uses_hkdf": "Hkdf::<Sha512>" in backup,
    "transaction_hash_binds_network_domain":
        "network_prefix" in tx and "SAHYADRI_SFT_STARK_V1" in tx,
    "signatureless_secret_is_zeroized": "Zeroize" in keydata,
    "poseidon2_configuration_present":
        "fixed_goldilocks_poseidon2_8" in auth and "Goldilocks" in config,
}

manifest = {
    "schema": "sahyadri.saqas.cat3-node-binding-manifest.v1",
    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    "source_repository": {
        "path": str(ROOT),
        "git_head": git("rev-parse", "HEAD"),
        "git_branch": git("branch", "--show-current"),
        "working_tree_dirty": bool(status),
        "git_status": status.splitlines() if status else [],
    },
    "protocol_profile": {
        "profile_id": profile_match.group(1) if profile_match else None,
        "fri_parameters": fri_parameters,
        "constants": {
            name: constants.get(name)
            for name in [
                "AUTH_TRACE_HEIGHT",
                "NUM_AUTH_PUBLIC_VALUES",
                "SIGNATURELESS_AUTH_FRI_LOG_BLOWUP",
                "SIGNATURELESS_AUTH_FRI_LOG_FINAL_POLY_LEN",
                "SIGNATURELESS_AUTH_FRI_MAX_LOG_ARITY",
                "SIGNATURELESS_AUTH_FRI_NUM_QUERIES",
                "SIGNATURELESS_AUTH_FRI_COMMIT_POW_BITS",
                "SIGNATURELESS_AUTH_FRI_QUERY_POW_BITS",
                "SIGNATURELESS_AUTH_FRI_BATCH_POW_BITS",
            ]
        },
        "base_field_declaration": re.findall(
            r"pub\s+type\s+F\s*=\s*([^;]+);", config
        ),
        "extension_field_declaration": re.findall(
            r"pub\s+type\s+EF\s*=\s*([^;]+);", config
        ),
    },
    "source_files": source_hashes,
    "missing_source_files": missing,
    "implementation_markers": markers,
    "source_checks": {
        "missing_files": missing,
        "missing_markers": [
            name for name, value in markers.items() if not value
        ],
        "fri_parameters_complete": (
            len(fri_parameters) == 7
            and all(value is not None for value in fri_parameters.values())
        ),
    },
    "security_verdict": {
        "category_1": "NOT_ESTABLISHED",
        "category_3": "NOT_ESTABLISHED",
        "category_5": "NOT_ESTABLISHED",
        "current_historical_model_bits": 94.56666412,
        "cat3_target": "AES-192 key-search reference",
        "end_to_end_security_claim": False,
    },
}

OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps(manifest, indent=2) + "\n")

print("Manifest:", OUT)
print("Node HEAD:", manifest["source_repository"]["git_head"])
print("Dirty tree:", manifest["source_repository"]["working_tree_dirty"])
print("Profile:", manifest["protocol_profile"]["profile_id"])
print("FRI:", fri_parameters)
print("Source files pinned:", len(source_hashes))
print("Missing files:", missing)
print("Missing implementation markers:",
      manifest["source_checks"]["missing_markers"])
print("Category 3: NOT ESTABLISHED")
