#!/usr/bin/env python3
"""Source-bound inventory of cryptographic hash and transcript roles in SAQAS.

This report is descriptive. It does not certify Poseidon2, prove a quantum bound,
or establish a NIST security category. Generic birthday calculations are ceilings
implied by output-space cardinality, not lower bounds on actual hash security.
"""
from __future__ import annotations
import argparse, glob, hashlib, json, re, sys
from datetime import datetime, timezone
from decimal import Decimal, getcontext
from pathlib import Path

getcontext().prec = 80
DEFAULT_NODE = Path.home() / "sahyadri-final" / "sahyadri"
CERT_ROOT = Path(__file__).resolve().parents[1]
P = 18_446_744_069_414_584_321

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def require(cond: bool, message: str) -> None:
    if not cond:
        raise RuntimeError(message)

def read(root: Path, rel: str) -> str:
    p = root / rel
    require(p.is_file(), f"missing source file: {p}")
    return p.read_text(encoding="utf-8")

def parse_const_int(source: str, name: str) -> int:
    m = re.search(r"(?m)^\s*pub\s+const\s+" + re.escape(name) + r"\s*:\s*usize\s*=\s*(\d+)\s*;", source)
    require(m is not None, f"could not derive {name} from source")
    return int(m.group(1))

def cargo_source_file(crate: str, version: str, suffix: str) -> Path:
    pattern = str(Path.home() / ".cargo" / "registry" / "src" / "*" / f"{crate}-{version}" / suffix)
    matches = [Path(x) for x in glob.glob(pattern)]
    require(bool(matches), f"Cargo registry source not found: {pattern}")
    return matches[0]

def extract_type(source: str, name: str) -> str:
    m = re.search(r"(?m)^\s*(?:pub\s+)?type\s+" + re.escape(name) + r"\s*=\s*([^;]+);", source)
    require(m is not None, f"type alias {name} not found")
    return " ".join(m.group(1).split())

def latest_file(root: Path, pattern: str) -> Path | None:
    items = sorted(root.glob(pattern), key=lambda p: p.stat().st_mtime, reverse=True)
    return items[0] if items else None

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--node-root", type=Path, default=DEFAULT_NODE)
    ap.add_argument("--geometry-output", type=Path, default=Path("/tmp/saqas_d3_security_geometry.txt"))
    ap.add_argument("--test-output", type=Path, default=Path("/tmp/saqas_d3_full_tests.log"))
    args = ap.parse_args()
    node = args.node_root.expanduser().resolve()
    require(node.is_dir(), f"node repository not found: {node}")

    rels = [
        "Cargo.toml", "Cargo.lock",
        "crypto/plonky3/src/config.rs",
        "crypto/plonky3/src/signatureless_auth.rs",
        "crypto/plonky3/src/smt_stark/poseidon2_batch.rs",
    ]
    sources = {rel: read(node, rel) for rel in rels}
    config = sources["crypto/plonky3/src/config.rs"]
    auth = sources["crypto/plonky3/src/signatureless_auth.rs"]
    air_src = sources["crypto/plonky3/src/smt_stark/poseidon2_batch.rs"]
    lock = sources["Cargo.lock"]

    lock_blocks = re.split(r"\[\[package\]\]\s*", lock)
    goldilocks_pinned = any(
        re.search(r"(?m)^name\s*=\s*\"p3-goldilocks\"\s*$", block)
        and re.search(r"(?m)^version\s*=\s*\"0\.8\.0\"\s*$", block)
        for block in lock_blocks
    )
    require(goldilocks_pinned,
            "production Cargo.lock does not pin p3-goldilocks 0.8.0")

    aliases = {
        "F": extract_type(config, "F"),
        "Perm": extract_type(config, "Perm"),
        "MmcsPerm": extract_type(config, "MmcsPerm"),
        "MyHash": extract_type(config, "MyHash"),
        "MyCompress": extract_type(config, "MyCompress"),
        "Challenger": extract_type(config, "Challenger"),
    }
    ext_match = re.search(r"(?m)^\s*type\s+SignaturelessAuthEF\s*=\s*([^;]+);", auth)
    require(ext_match is not None, "D3 SAQAS extension alias not found")
    aliases["SignaturelessAuthEF"] = " ".join(ext_match.group(1).split())

    require("PaddingFreeSponge" in aliases["MyHash"], "SAQAS MMCS hash is not the expected sponge alias")
    require("TruncatedPermutation" in aliases["MyCompress"], "SAQAS MMCS compression alias not found")
    require("DuplexChallenger" in aliases["Challenger"], "SAQAS challenger alias not found")
    require("Poseidon2Goldilocks<8>" in aliases["Perm"], "challenger permutation is not pinned to Goldilocks Poseidon2 W8")
    require("Poseidon2Goldilocks<8>" in aliases["MmcsPerm"], "MMCS permutation is not pinned to Goldilocks Poseidon2 W8")

    mmcs_match = re.search(r"type\s+SignaturelessAuthValMmcs\s*=\s*p3_merkle_tree::MerkleTreeHidingMmcs\s*<(.+?)>;", auth, re.S)
    require(mmcs_match is not None, "signatureless hiding-MMCS type not found")
    # Rust permits a trailing comma in generic type aliases.
    # Ignore empty segments created by that comma.
    mmcs_args = [
        " ".join(x.split())
        for x in mmcs_match.group(1).split(",")
        if x.strip()
    ]
    require(
        len(mmcs_args) == 8,
        f"expected 8 hiding-MMCS generic arguments, found {len(mmcs_args)}: {mmcs_args!r}",
    )
    salt_elems = int(mmcs_args[-1])
    digest_elems = int(mmcs_args[-2])
    mmcs_arity = int(mmcs_args[-3])

    codewords = parse_const_int(auth, "SIGNATURELESS_AUTH_FRI_RANDOM_CODEWORDS")
    ext_degree = 3 if "CubicTrinomialExtensionField" in aliases["SignaturelessAuthEF"] else None
    require(ext_degree == 3, "this assessment expects the current D3 cubic profile")
    require(codewords == ext_degree, "hiding random-codeword count does not match extension degree")

    p2_path = cargo_source_file("p3-goldilocks", "0.8.0", "src/poseidon2.rs")
    p1_path = cargo_source_file("p3-goldilocks", "0.8.0", "src/poseidon1.rs")
    p2_src = p2_path.read_text(encoding="utf-8")
    p1_src = p1_path.read_text(encoding="utf-8")
    rf = parse_const_int(p2_src, "GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS")
    rp = parse_const_int(p2_src, "GOLDILOCKS_POSEIDON2_PARTIAL_ROUNDS_8")
    sbox_m = re.search(r"(?m)^pub\s+const\s+GOLDILOCKS_S_BOX_DEGREE\s*:\s*u64\s*=\s*(\d+)\s*;", p1_src)
    require(sbox_m is not None, "Goldilocks S-box degree not found in pinned crate")
    sbox_degree = int(sbox_m.group(1))

    require("native_poseidon2_w8" in auth, "native SAQAS Poseidon2 function absent")
    require("fixed_goldilocks_poseidon2_8" in auth, "fixed Poseidon2 constructor absent")
    require("build_round_constants" in auth and "Poseidon2W8Air" in auth,
            "SAQAS Poseidon2 AIR path missing")
    parity_test_name = "test_native_poseidon2_matches_fixed_builtin_vectors"
    parity_test_present = parity_test_name in auth

    geometry_text = args.geometry_output.expanduser().read_text(encoding="utf-8", errors="replace") if args.geometry_output.expanduser().is_file() else ""
    test_text = args.test_output.expanduser().read_text(encoding="utf-8", errors="replace") if args.test_output.expanduser().is_file() else ""
    geometry_match = re.search(r"SAQAS_SECURITY_GEOMETRY_BEGIN\s*(.*?)\s*SAQAS_SECURITY_GEOMETRY_END", geometry_text, re.S)
    geometry = {}
    if geometry_match:
        for line in geometry_match.group(1).splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                geometry[k.strip()] = v.strip()

    test_summary = None
    parity_test_passed = bool(re.search(
        r"test\s+signatureless_auth::tests::" + re.escape(parity_test_name) + r"\s+\.\.\.\s+ok",
        test_text,
    ))
    test_m = re.search(r"test result:\s*ok\.\s*(\d+) passed;\s*(\d+) failed;\s*(\d+) ignored", test_text)
    if test_m:
        test_summary = {"passed": int(test_m.group(1)), "failed": int(test_m.group(2)), "ignored": int(test_m.group(3))}

    # The output space of one four-element Goldilocks digest is p^4.
    # Its birthday exponent is log2(p^4)/2 = 2*log2(p).
    # This is a generic ceiling, NOT an established lower bound on Poseidon2.
    log2p = Decimal(P).ln() / Decimal(2).ln()
    digest_log2_cardinality = Decimal(digest_elems) * log2p
    birthday_ceiling = digest_log2_cardinality / Decimal(2)

    source_hashes = {}
    for rel, text in sources.items():
        source_hashes[rel] = {"sha256": sha256_bytes(text.encode()), "size_bytes": len(text.encode())}
    source_hashes["cargo_registry/p3-goldilocks-0.8.0/src/poseidon2.rs"] = {"sha256": sha256_file(p2_path), "size_bytes": p2_path.stat().st_size}
    source_hashes["cargo_registry/p3-goldilocks-0.8.0/src/poseidon1.rs"] = {"sha256": sha256_file(p1_path), "size_bytes": p1_path.stat().st_size}

    profile_match = re.search(r'SIGNATURELESS_AUTH_PROFILE_ID\s*:\s*&str\s*=\s*"([^"]+)"', auth)
    require(profile_match is not None, "profile identifier absent")
    manifest_path = CERT_ROOT / "reports" / "saqas-d3-source-binding-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else None
    manifest_sha = sha256_file(manifest_path) if manifest_path.is_file() else None

    roles = [
        {
            "role": "secret commitment, address derivation, transaction authorization tag",
            "primitive": "Goldilocks Poseidon2 W8",
            "evidence": ["native_poseidon2_w8", "SignaturelessAuthAir / Poseidon2W8Air", "domain-separated SAQAS stages"],
            "security_status": "NOT_ESTABLISHED",
        },
        {
            "role": "main-trace Merkle leaf hashing",
            "primitive": aliases["MyHash"],
            "evidence": ["SignaturelessAuthValMmcs", "MerkleTreeHidingMmcs", "OS-seeded StdRng", f"SALT_ELEMS={salt_elems}"],
            "security_status": "NOT_ESTABLISHED",
        },
        {
            "role": "main-trace and FRI Merkle internal-node compression",
            "primitive": aliases["MyCompress"],
            "evidence": ["SignaturelessAuthValMmcs", "MerkleTreeHidingMmcs"],
            "security_status": "NOT_ESTABLISHED",
        },
        {
            "role": "FRI Fiat-Shamir transcript challenger",
            "primitive": aliases["Challenger"],
            "evidence": ["DuplexChallenger over Goldilocks", "Poseidon2Goldilocks W8"],
            "security_status": "NOT_ESTABLISHED",
        },
    ]

    out = {
        "schema": "sahyadri.saqas.hash-surface-assessment.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "profile_id": profile_match.group(1),
        "node_root": str(node),
        "source_hashes": source_hashes,
        "source_types": aliases,
        "poseidon2_parameters": {
            "width": 8,
            "sbox_degree": sbox_degree,
            "full_rounds_total": 2 * rf,
            "full_rounds_per_half": rf,
            "partial_rounds_width_8": rp,
            "round_constants_source": "p3-goldilocks 0.8.0; SAQAS AIR uses build_round_constants()",
            "native_fixed_vector_parity_test_present": parity_test_present,
            "parity_test_result": "PASS" if parity_test_present and parity_test_passed and test_summary and test_summary["failed"] == 0 else "NOT_VERIFIED_FROM_SUPPLIED_TEST_LOG",
        },
        "merkle_geometry": {
            "digest_field_elements": digest_elems,
            "leaf_hasher_type": aliases["MyHash"],
            "compression_type": aliases["MyCompress"],
            "mmcs_arity": mmcs_arity,
            "salt_field_elements": salt_elems,
            "fri_random_codewords": codewords,
            "fri_extension_degree": ext_degree,
        },
        "generic_output_space_analysis": {
            "base_field_modulus": P,
            "digest_codomain_cardinality": f"{P}^{digest_elems}",
            "log2_digest_codomain_cardinality": str(digest_log2_cardinality),
            "generic_birthday_collision_work_exponent_ceiling": str(birthday_ceiling),
            "interpretation": "Generic birthday ceiling only. It is not a lower bound on actual Poseidon2 collision resistance and gives no assurance against structural or quantum attacks.",
            "collision_resistance_credited_to_certificate": 0,
            "specialized_classical_security": "NOT_ESTABLISHED",
            "quantum_collision_security": "NOT_ESTABLISHED",
        },
        "roles": roles,
        "d3_geometry_transcript": {
            "path": str(args.geometry_output.expanduser()),
            "sha256": sha256_file(args.geometry_output.expanduser()) if args.geometry_output.expanduser().is_file() else None,
            "selected_values": geometry,
        },
        "test_summary": test_summary,
        "existing_d3_manifest": {"path": str(manifest_path), "sha256": manifest_sha},
        "nist_assessment": {
            "category_1": "NOT_ESTABLISHED",
            "category_3": "NOT_ESTABLISHED",
            "reason": "The output-space ceiling is not an attack analysis. Full-round Poseidon2 W8 classical/quantum collision security, the complete authorization soundness reduction, and Fiat-Shamir QROM security remain unproven.",
            "reference_baselines": {
                "category_1": "AES-128 key-search resources",
                "category_2": "SHA-256/SHA3-256 collision-search resources",
                "category_3": "AES-192 key-search resources",
            },
        },
        "scope": {
            "node_runtime_modified": False,
            "o1_dag_modified": False,
            "ashwa_modified": False,
            "dagknight_modified": False,
            "chain_recursion_modified": False,
        },
    }

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    report_path = CERT_ROOT / "reports" / f"saqas-hash-surface-assessment-{stamp}.json"
    doc_path = CERT_ROOT / "certificates" / f"SAQAS-HASH-SURFACE-ASSESSMENT-NOT-ESTABLISHED-{stamp}.md"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    doc_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    md = [
        "# SAQAS Cryptographic Hash-Surface Assessment",
        "",
        f"- Generated: {out['generated_at_utc']}",
        f"- Profile: `{out['profile_id']}`",
        "- Status: **NON-CERTIFYING RESEARCH ASSESSMENT**",
        "- NIST PQ Category 1: **NOT ESTABLISHED**",
        "",
        "## Hash and transcript roles",
        "",
    ]
    for role in roles:
        md += [f"### {role['role']}", f"Primitive: `{role['primitive']}`", f"Status: **{role['security_status']}**", "Evidence: " + "; ".join(role["evidence"]), ""]
    md += [
        "## Poseidon2-W8 parameters",
        "",
        f"- S-box: `x^{sbox_degree}`",
        f"- Full rounds: `{2 * rf}` total ({rf} per half)",
        f"- Partial rounds: `{rp}`",
        f"- Native/fixed vector parity test: `{out['poseidon2_parameters']['parity_test_result']}`",
        "",
        "## Output-space ceiling (not an achieved security bound)",
        "",
        f"- Digest codomain: `{P}^{digest_elems}`",
        f"- `log2(|digest space|)`: `{digest_log2_cardinality}`",
        f"- Generic birthday-work exponent ceiling: `{birthday_ceiling}`",
        "- Actual collision resistance credited: **0 bits**",
        "- Specialized classical collision security: **NOT ESTABLISHED**",
        "- Quantum collision security: **NOT ESTABLISHED**",
        "",
        "The birthday figure is only a generic output-space ceiling. It does not prove that Poseidon2 behaves as a random function, and it does not bound the best structural, algebraic, or quantum attack.",
        "",
        "## Remaining certification obligations",
        "",
        "1. Independent cryptanalysis of the deployed full-round Goldilocks Poseidon2 W8 instantiation, including its sponge and compression constructions.",
        "2. A complete reduction from every invalid SAQAS authorization to the assumed proximity/soundness statement.",
        "3. Fiat-Shamir security in the quantum random-oracle model for the exact deployed transcript and challenger.",
        "4. End-to-end composition of commitment, hiding, FRI, secret entropy, and authorization-game failure probabilities.",
        "",
        "## Provenance",
        "",
        f"- Node source: `{node}`",
        f"- D3 source manifest SHA256: `{manifest_sha or 'not found'}`",
        f"- Geometry transcript SHA256: `{out['d3_geometry_transcript']['sha256'] or 'not found'}`",
        "",
        "This document is not a NIST certificate, independent audit, or claim of PQ Category 1 security.",
    ]
    doc_path.write_text("\n".join(md) + "\n", encoding="utf-8")

    print("Hash-surface JSON:", report_path)
    print("Assessment document:", doc_path)
    print("Profile:", out["profile_id"])
    print("Poseidon2 W8: width=8, S-box=x^%d, full=%d, partial=%d" % (sbox_degree, 2 * rf, rp))
    print("MMCS digest elements / salt elements:", digest_elems, "/", salt_elems)
    print("Generic birthday ceiling (not a security claim):", birthday_ceiling)
    print("Actual collision resistance credited: 0")
    print("PQ Category 1: NOT ESTABLISHED")
    if test_summary:
        print("Tests: %d passed, %d failed, %d ignored" % (test_summary["passed"], test_summary["failed"], test_summary["ignored"]))
    else:
        print("Tests: no parseable test summary in supplied log")
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise
