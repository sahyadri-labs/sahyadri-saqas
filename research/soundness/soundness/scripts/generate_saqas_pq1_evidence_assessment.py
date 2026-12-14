#!/usr/bin/env python3
"""Create a source-bound, explicitly non-certifying SAQAS PQ1 evidence record."""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
NODE = Path.home() / "sahyadri-final" / "sahyadri"
MANIFEST = REPO / "reports/saqas-d3-source-binding-manifest.json"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def require(cond: bool, message: str) -> None:
    if not cond:
        raise RuntimeError(message)


def newest_model_transcript() -> Path:
    paths = sorted(
        (REPO / "reports").glob("saqas-d3-source-bound-model-*.txt"),
        key=lambda p: p.stat().st_mtime,
    )
    require(bool(paths), "No D3 source-bound model transcript was found.")
    return paths[-1]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--test-output", type=Path, required=True,
                    help="Saved full signatureless_auth test output")
    ap.add_argument("--model-output", type=Path,
                    help="D3 model transcript; defaults to newest report")
    ap.add_argument("--manifest", type=Path, default=MANIFEST)
    args = ap.parse_args()

    manifest_path = args.manifest.expanduser().resolve()
    test_path = args.test_output.expanduser().resolve()
    model_path = (args.model_output.expanduser().resolve()
                  if args.model_output else newest_model_transcript())
    for path in (manifest_path, test_path, model_path):
        require(path.is_file(), f"Required evidence file missing: {path}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    require(manifest.get("schema") == "sahyadri.saqas.d3.source_binding_manifest.v1",
            "Unexpected D3 manifest schema.")
    profile = manifest.get("protocol_profile", {}).get("profile_id")
    require(profile == "SAQAS-GOLDILOCKS-D3-POSEIDON2-W8-FRI-V3",
            f"Unexpected SAQAS profile: {profile!r}")

    # Verify the currently pinned node files still match the source manifest.
    file_map = manifest.get("source_files", {})
    require(len(file_map) == 16, "Expected 16 source-pinned SAQAS files.")
    stale = []
    for relative, metadata in file_map.items():
        node_path = NODE / relative
        if not node_path.is_file() or sha256(node_path) != metadata.get("sha256"):
            stale.append(relative)
    require(not stale,
            "Node source changed since manifest generation; regenerate D3 manifest: "
            + ", ".join(stale))

    geometry = manifest.get("geometry", {})
    require(geometry.get("extension_degree") == 3, "Manifest is not D3.")
    require(geometry.get("fri_field_log2_cardinality_floor") == 191,
            "D3 Goldilocks field floor must be exactly 191.")
    require(geometry.get("collision_resistance_bits") == 0,
            "Refusing unverified collision-resistance credit.")
    require(geometry.get("collision_resistance_status") == "NOT_ESTABLISHED",
            "Collision-resistance status must remain NOT_ESTABLISHED.")

    tests = test_path.read_text(encoding="utf-8", errors="replace")
    test_names = [
        "test_native_poseidon2_matches_fixed_builtin_vectors",
        "test_valid_signatureless_auth_roundtrip",
        "test_repeated_proofs_use_fresh_hiding_randomness",
    ]
    missing_tests = [name for name in test_names if name not in tests or "... ok" not in tests[tests.find(name):tests.find(name) + 180]]
    test_summary = re.search(r"test result:\s*ok\.\s*(\d+) passed;\s*0 failed", tests)
    require(not missing_tests, "Required test(s) not confirmed passing: " + ", ".join(missing_tests))
    require(test_summary is not None, "Full test output lacks a passing zero-failure summary.")

    model = model_path.read_text(encoding="utf-8", errors="replace")
    require("SAQAS D3 SOURCE-BOUND PROVEN MODEL" in model,
            "Model transcript does not identify the D3 source-bound runner.")
    require("FULL SAQAS SECURITY: NOT ESTABLISHED" in model,
            "Model transcript does not contain the fail-closed verdict.")
    require("NIST CATEGORY 1: NOT ESTABLISHED" in model,
            "Model transcript does not contain the Cat-1 verdict.")
    composite_match = re.search(
        r"P3-security composite with zero collision credit:\s*([0-9.]+) bits", model
    )
    require(composite_match is not None, "Composite model result was not found.")
    composite_bits = float(composite_match.group(1))
    require(composite_bits == 0.0,
            "Unexpected nonzero composite with zero collision credit; inspect model semantics.")

    # Inventory the actual deployed cryptographic construction from pinned files.
    auth = (NODE / "crypto/plonky3/src/signatureless_auth.rs").read_text(encoding="utf-8")
    config = (NODE / "crypto/plonky3/src/config.rs").read_text(encoding="utf-8")
    poseidon_air = (NODE / "crypto/plonky3/src/smt_stark/poseidon2_batch.rs").read_text(encoding="utf-8")
    crypto_inventory = {
        "profile_id": profile,
        "proof_envelope_v3_present": "SAQASV3" in auth,
        "native_poseidon2_w8_present": "fn native_poseidon2_w8" in auth,
        "air_round_constants_builder_present": "fn build_round_constants" in poseidon_air,
        "fixed_builtin_poseidon2_present": "fixed_goldilocks_poseidon2_8" in auth,
        "merkle_leaf_hasher": "PaddingFreeSponge<MmcsPerm, 8, 4, 4>",
        "merkle_compression": "TruncatedPermutation<MmcsPerm, 2, 4, 8>",
        "challenger": "DuplexChallenger<F, Perm, 8, 4>",
        "sbox_degree_7_declared": "GOLDILOCKS_S_BOX_DEGREE" in auth,
        "full_rounds_per_half_declared": "GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS" in auth,
        "partial_rounds_width8_declared": "GOLDILOCKS_POSEIDON2_PARTIAL_ROUNDS_8" in auth,
        "shared_node_config_remains_d2": "BinomialExtensionField<Goldilocks, 2>" in config,
        "runtime_profile_source_sha256": sha256(NODE / "crypto/plonky3/src/signatureless_auth.rs"),
    }
    require(all([
        crypto_inventory["proof_envelope_v3_present"],
        crypto_inventory["native_poseidon2_w8_present"],
        crypto_inventory["air_round_constants_builder_present"],
        crypto_inventory["fixed_builtin_poseidon2_present"],
        crypto_inventory["sbox_degree_7_declared"],
        crypto_inventory["full_rounds_per_half_declared"],
        crypto_inventory["partial_rounds_width8_declared"],
        crypto_inventory["shared_node_config_remains_d2"],
    ]), "Cryptographic source inventory is incomplete or shared config drifted.")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_json = REPO / "reports" / f"saqas-pq1-evidence-assessment-{stamp}.json"
    out_md = REPO / "certificates" / f"SAQAS-PQ1-ASSESSMENT-NOT-ESTABLISHED-{stamp}.md"
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_md.parent.mkdir(parents=True, exist_ok=True)

    record = {
        "schema": "sahyadri.saqas.pq1_evidence_assessment.v1",
        "assessment_id": f"SAQAS-PQ1-D3-{stamp}",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "document_status": "NON_CERTIFYING_RESEARCH_ASSESSMENT",
        "overall_verdict": "NOT_ESTABLISHED",
        "nist_pq_category_1": "NOT_ESTABLISHED",
        "not_a_nist_certificate": True,
        "profile": manifest["protocol_profile"],
        "geometry": geometry,
        "p3_security_model": {
            "transcript_sha256": sha256(model_path),
            "zero_collision_credit_composite_bits": composite_bits,
            "interpretation": "Zero is the model output with zero collision credit; it is not a claim that real-world security is zero.",
        },
        "tests": {
            "transcript_sha256": sha256(test_path),
            "signatureless_auth_tests_passed": int(test_summary.group(1)),
            "zero_failed": True,
            "native_fixed_poseidon2_parity": "PASS",
        },
        "cryptographic_inventory": crypto_inventory,
        "source_manifest": {
            "sha256": sha256(manifest_path),
            "node_git_head": manifest.get("source_repository", {}).get("git_head"),
            "source_file_count": len(file_map),
        },
        "unresolved_security_obligations": [
            "Independent classical and quantum collision/preimage analysis of the exact deployed Poseidon2-W8 Merkle leaf hash and compression construction.",
            "Proof that the Fiat-Shamir transcript and its Poseidon2 challenger satisfy the required quantum random-oracle-model reduction for this exact protocol.",
            "A complete AIR-to-proximity reduction linking every invalid authorization to the proximity condition used by the FRI theorem.",
            "A complete hiding/zero-knowledge proof for the deployed HidingFriPcs and MerkleTreeHidingMmcs composition.",
            "End-to-end key-entropy analysis, including the 12-word and 24-word mnemonic backup derivation routes and the generated-key route.",
            "Independent review of error composition, domain separation, implementation and consensus verification paths.",
        ],
        "scope_exclusions": [
            "No O(1) DAG, Ashwa, DAGKnight, chain-recursion or shared node config source is modified by this patch.",
            "This assessment does not constitute NIST validation, certification, or independent cryptographic review.",
        ],
    }
    out_json.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    md = f"""# Sahyadri SAQAS PQ Category 1 Assessment — D3

**Assessment ID:** {record['assessment_id']}  
**Date:** {record['generated_at_utc']}  
**Profile:** `{profile}`  
**Status:** **NOT ESTABLISHED — NON-CERTIFYING RESEARCH ASSESSMENT**

## Verdict

This record does **not** certify SAQAS as NIST Post-Quantum Category 1. The current evidence is insufficient to make that claim. It records the tested D3 implementation, source identity, model replay and remaining proof obligations without assigning unverified cryptographic strength.

The reported `p3-security` composite of `{composite_bits:.8f}` bits is computed with **zero collision-resistance credit**. It must not be interpreted as the real-world security level being zero. It means the model refuses to credit the unestablished hash assumption.

## Source-bound implementation

- Node Git HEAD: `{record['source_manifest']['node_git_head']}`
- Source files pinned: `{len(file_map)}`
- D3 extension degree: `{geometry['extension_degree']}`
- Goldilocks extension field floor: `{geometry['fri_field_log2_cardinality_floor']}` bits
- AIR constraints / quotient chunks / batched functions: `{geometry['air_constraints']}` / `{geometry['quotient_chunks']}` / `{geometry['num_batched_functions']}`
- FRI queries / blowup log2: `{geometry['fri_num_queries']}` / `{geometry['fri_log_blowup']}`
- Trace height / committed trace height: `{geometry['trace_height']}` / `{geometry['zk_committed_trace_height']}`

## Test evidence

- Signatureless authentication tests passed: `{test_summary.group(1)}`; zero failures.
- Native SAQAS Poseidon2 W8 vs fixed Plonky3 builtin parity test: **PASS**.
- Test transcript SHA-256: `{sha256(test_path)}`
- Source-bound model transcript SHA-256: `{sha256(model_path)}`
- Source manifest SHA-256: `{sha256(manifest_path)}`

The permutation parity test checks implementation equivalence for deterministic vectors. It does not prove Poseidon2 cryptographic security or AIR round-constant equivalence.

## Cryptographic construction inventory

- W8 Poseidon2 permutation over Goldilocks.
- S-box degree 7; round constants and round counts are taken from the pinned Plonky3 Goldilocks implementation.
- Merkle leaf hashing uses a padding-free Poseidon2 sponge; Merkle compression uses a truncated Poseidon2 permutation.
- Fiat–Shamir uses a Poseidon2-based duplex challenger.
- SAQAS uses the D3 extension for STARK challenges; the shared node `config::EF` remains D2.

## Unresolved obligations

""" + "".join(f"- {item}\n" for item in record["unresolved_security_obligations"]) + """
## Scope

No O(1) DAG, Ashwa, DAGKnight, chain-recursion or shared node configuration files were changed by this patch. This document is not a NIST certificate, not an independent audit, and not a post-quantum security guarantee.

## NIST reference

NIST IR 8547 (final, October 2026) describes the post-quantum security categories and symmetric-cryptography reference strengths. A custom STARK construction cannot be assigned a NIST category merely from its extension-field size or a single `p3-security` output. See https://csrc.nist.gov/pubs/ir/8547/final.
"""
    out_md.write_text(md, encoding="utf-8")

    print("Assessment JSON:", out_json)
    print("Assessment document:", out_md)
    print("Document status: NON-CERTIFYING RESEARCH ASSESSMENT")
    print("PQ Category 1: NOT ESTABLISHED")
    print("Signatureless tests passed:", test_summary.group(1))
    print("D3 field floor:", geometry["fri_field_log2_cardinality_floor"])
    print("No security credit assigned to unverified collision resistance.")

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
