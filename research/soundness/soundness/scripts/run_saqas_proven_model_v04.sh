#!/usr/bin/env bash
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROD_LOCK="${SAQAS_PROD_LOCK:-$HOME/sahyadri-final/sahyadri/Cargo.lock}"
RESEARCH_LOCK="$REPO/Cargo.lock"
MODEL_LOCK_SNAPSHOT="$REPO/reports/saqas-model-Cargo.lock"
EXAMPLE="saqas_proven_report"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$REPO/reports/saqas-proven-model-run-v04-${STAMP}.txt"
if [[ -e "$OUT" ]]; then OUT="$REPO/reports/saqas-proven-model-run-v04-${STAMP}-$$.txt"; fi

[[ -f "$PROD_LOCK" ]] || { echo "Missing production Cargo.lock: $PROD_LOCK" >&2; exit 2; }
[[ -f "$RESEARCH_LOCK" ]] || { echo "Missing research Cargo.lock: $RESEARCH_LOCK" >&2; exit 2; }
[[ -f "$REPO/crates/fri-soundness/examples/${EXAMPLE}.rs" ]] || { echo "Missing pinned model example" >&2; exit 2; }
mkdir -p "$REPO/reports"
# Preserve the exact dependency lock used for the model replay. The research
# lock is still restored byte-for-byte after cargo exits.
cp -a "$PROD_LOCK" "$MODEL_LOCK_SNAPSHOT"
if ! grep -Eq '^name = "p3-security"$' "$MODEL_LOCK_SNAPSHOT" || ! grep -Eq '^version = "0\.8\.0"$' "$MODEL_LOCK_SNAPSHOT"; then
  echo "Production lock snapshot does not contain p3-security 0.8.0" >&2
  rm -f "$MODEL_LOCK_SNAPSHOT"
  exit 2
fi
BACKUP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/saqas-v04-lock.XXXXXX")"
cp -a "$RESEARCH_LOCK" "$BACKUP_DIR/Cargo.lock.original"
restore_lock() {
  if [[ -f "$BACKUP_DIR/Cargo.lock.original" ]]; then
    cp -a "$BACKUP_DIR/Cargo.lock.original" "$RESEARCH_LOCK"
  fi
  rm -rf "$BACKUP_DIR"
}
trap restore_lock EXIT HUP INT TERM

# The production lockfile was previously used to resolve the pinned offline
# dependency graph. It is copied only temporarily; the original is restored by
# the trap on success, failure, interruption or termination.
cp -a "$MODEL_LOCK_SNAPSHOT" "$RESEARCH_LOCK"
cd "$REPO"
set +e
cargo run --offline -p fri-soundness --example "$EXAMPLE" 2>&1 | tee "$OUT"
STATUS=${PIPESTATUS[0]}
set -e

echo
echo "Captured model transcript: reports/$(basename "$OUT")"
echo "Research Cargo.lock will now be restored from its byte-preserving backup."
exit "$STATUS"
