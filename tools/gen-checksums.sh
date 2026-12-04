#!/usr/bin/env bash
# Rigenera manifest/checksums.sha256 sui file del payload.
set -euo pipefail
cd "$(dirname "$0")/.."
find payload -type f ! -name '*.pyc' | sort | while read -r f; do
    sha256sum "$f"
done > manifest/checksums.sha256
echo "manifest/checksums.sha256 rigenerato ($(wc -l < manifest/checksums.sha256) file)"
