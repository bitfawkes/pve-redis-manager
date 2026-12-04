#!/usr/bin/env bash
# ============================================================================
# Test di regressione per la verifica checksum (P1 — manifest integrità).
#
# Costruisce un payload-fixture minimo in una directory temporanea e verifica
# che il verificatore (tests/verify-checksums.sh, parametrizzabile tramite
# CHECKSUM_ROOT) FALLISCA per ognuna delle quattro classi di errore:
#   1. file richiesto mancante;
#   2. checksum errato (file modificato);
#   3. file sorgente non incluso nel manifest;
#   4. manifest con riferimenti a file inesistenti.
#
# Il verificatore deve invece PASSARE con manifest e payload coerenti.
# ============================================================================
set -u
FAIL=0
ok()  { echo "  [OK]   $1"; }
ko()  { echo "  [FAIL] $1"; FAIL=$((FAIL + 1)); }

# verificatore: lo script reale, con root parametrica via CHECKSUM_ROOT
VERIFIER="$(cd "$(dirname "$0")/.." && pwd)/tests/verify-checksums.sh"

run_verify() { CHECKSUM_ROOT="$1" bash "$VERIFIER" >/dev/null 2>&1; }

echo "=== test di regressione checksum manifest ==="

TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT

build_fixture() { # $1 = dir
    mkdir -p "$1/payload" "$1/manifest"
    echo "alfa" > "$1/payload/a.txt"
    echo "beta" > "$1/payload/b.txt"
    ( cd "$1" && find payload -type f | sort | while read -r f; do
          sha256sum "$f"; done > manifest/checksums.sha256 )
}

# 0. baseline: payload e manifest coerenti -> PASS
build_fixture "$TMPD/f0"
if run_verify "$TMPD/f0"; then ok "manifest coerente: PASS atteso"; else ko "manifest coerente: PASS atteso"; fi

# 1. file richiesto mancante
cp -a "$TMPD/f0" "$TMPD/f1"
rm "$TMPD/f1/payload/a.txt"
if run_verify "$TMPD/f1"; then ko "file mancante: FAIL atteso"; else ok "file mancante: FAIL rilevato"; fi

# 2. checksum errato (file modificato)
cp -a "$TMPD/f0" "$TMPD/f2"
echo "modificato" >> "$TMPD/f2/payload/a.txt"
if run_verify "$TMPD/f2"; then ko "checksum errato: FAIL atteso"; else ok "checksum errato: FAIL rilevato"; fi

# 3. file sorgente non incluso nel manifest
cp -a "$TMPD/f0" "$TMPD/f3"
echo "gamma" > "$TMPD/f3/payload/c.txt"
if run_verify "$TMPD/f3"; then ko "sorgente non incluso: FAIL atteso"; else ok "sorgente non incluso: FAIL rilevato"; fi

# 4. manifest con riferimenti inesistenti
cp -a "$TMPD/f0" "$TMPD/f4"
echo "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f  payload/ghost.txt" \
    >> "$TMPD/f4/manifest/checksums.sha256"
if run_verify "$TMPD/f4"; then ko "riferimento inesistente: FAIL atteso"; else ok "riferimento inesistente: FAIL rilevato"; fi

echo ""
echo "=== RISULTATO regressione checksum: $((4 - FAIL))/4 scenari corretti ==="
[ "$FAIL" = 0 ]
