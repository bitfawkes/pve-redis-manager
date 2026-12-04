#!/usr/bin/env bash
# Verifica l'integrità del payload rispetto a manifest/checksums.sha256.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ ! -f manifest/checksums.sha256 ]; then
    echo "ERRORE: manifest/checksums.sha256 mancante" >&2
    exit 1
fi
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
find payload -type f ! -name '*.pyc' | sort | while read -r f; do
    sha256sum "$f"
done > "$tmp"
if diff -u manifest/checksums.sha256 "$tmp"; then
    echo "checksum OK: tutti i file del payload corrispondono al manifest"
else
    echo "ERRORE: discrepanza checksum" >&2
    exit 1
fi
