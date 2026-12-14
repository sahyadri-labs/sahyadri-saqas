#!/usr/bin/env python3
"""Run the D3 source-bound p3-security model with the production lock, then restore research lock."""
from __future__ import annotations
import re, shutil, stat, subprocess, sys, tempfile
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PROD_LOCK = Path.home() / "sahyadri-final" / "sahyadri" / "Cargo.lock"
RESEARCH_LOCK = REPO / "Cargo.lock"
MANIFEST = REPO / "reports/saqas-d3-source-binding-manifest.json"
EXAMPLE = REPO / "crates/fri-soundness/examples/saqas_d3_source_bound_report.rs"
STAMP = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
OUTPUT = REPO / "reports" / f"saqas-d3-source-bound-model-{STAMP}.txt"
SNAPSHOT = REPO / "reports" / f"saqas-d3-production-Cargo-lock-{STAMP}.lock"

for path in (PROD_LOCK, RESEARCH_LOCK, MANIFEST, EXAMPLE):
    if not path.is_file():
        print(f"ERROR: missing required file: {path}")
        raise SystemExit(2)

production_lock = PROD_LOCK.read_text(encoding="utf-8")
blocks = re.split(r"\[\[package\]\]\s*", production_lock)
if not any(re.search(r'(?m)^name = "p3-security"$', b) and
           re.search(r'(?m)^version = "0\.8\.0"$', b) for b in blocks):
    print("ERROR: production Cargo.lock does not pin p3-security 0.8.0")
    raise SystemExit(2)

SNAPSHOT.write_bytes(PROD_LOCK.read_bytes())
original = RESEARCH_LOCK.read_bytes()
original_mode = RESEARCH_LOCK.stat().st_mode
result = None
try:
    RESEARCH_LOCK.write_bytes(PROD_LOCK.read_bytes())
    result = subprocess.run(
        ["cargo", "run", "--offline", "-p", "fri-soundness", "--example",
         "saqas_d3_source_bound_report", "--", str(MANIFEST)],
        cwd=REPO, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    OUTPUT.write_text(result.stdout, encoding="utf-8")
finally:
    RESEARCH_LOCK.write_bytes(original)
    RESEARCH_LOCK.chmod(stat.S_IMODE(original_mode))

print(result.stdout if result else "No Cargo result was produced.")
print("Model transcript:", OUTPUT)
print("Production lock snapshot:", SNAPSHOT)
print("Research Cargo.lock restored byte-for-byte:", RESEARCH_LOCK.read_bytes() == original)
if result and result.returncode != 0:
    print("Cargo model run failed with status:", result.returncode)
    raise SystemExit(result.returncode)
