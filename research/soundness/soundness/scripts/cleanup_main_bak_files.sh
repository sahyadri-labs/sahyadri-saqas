#!/usr/bin/env bash
set -euo pipefail

ROOT="$HOME/sahyadri-final/sahyadri"
[ -d "$ROOT/.git" ] || { echo "ERROR: expected Sahyadri Git repo not found: $ROOT" >&2; exit 1; }
ARCHIVE_DIR="$HOME/sahyadri-backup-archives"
STAMP="$(date +%Y%m%d-%H%M%S)"
ARCHIVE="$ARCHIVE_DIR/sahyadri-bak-files-$STAMP.tar.gz"
LIST="$(mktemp)"
trap 'rm -f "$LIST"' EXIT
mkdir -p "$ARCHIVE_DIR"
cd "$ROOT"
find . -path './.git' -prune -o -type f -name '*.bak*' -print0 > "$LIST"
COUNT="$(python3 -c 'import sys; print(open(sys.argv[1], "rb").read().count(b"\0"))' "$LIST")"
if [ "$COUNT" -eq 0 ]; then
  echo "No *.bak* files found in $ROOT"
  exit 0
fi

echo "Found $COUNT files whose names match *.bak* in $ROOT"
echo "Creating recovery archive outside the repository: $ARCHIVE"
tar -czf "$ARCHIVE" --null -C "$ROOT" -T "$LIST"
while IFS= read -r -d '' file; do
  rm -- "$file"
done < "$LIST"
echo "Removed $COUNT original *.bak* files."
echo "Recovery archive: $ARCHIVE"
echo "Note: .backup-* directories are not *.bak* files and were left untouched."
