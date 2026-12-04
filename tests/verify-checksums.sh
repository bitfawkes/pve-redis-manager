#!/usr/bin/env bash
# ============================================================================
# Verifica l'integrità del payload rispetto a manifest/checksums.sha256.
#
# Copre quattro classi di errore:
#   1. un file richiesto dal manifest manca dal payload;
#   2. un checksum non corrisponde (file modificato);
#   3. un file sorgente del payload non è incluso nel manifest;
#   4. il manifest contiene riferimenti a file inesistenti.
#
# La verifica è un confronto ESATTO: l'insieme dei file protetti deve
# coincidere con l'insieme dei file del payload (nessuna esclusione
# indiscriminata, nessun file temporaneo nel manifest).
# ============================================================================
set -euo pipefail
cd "${CHECKSUM_ROOT:-$(dirname "$0")/..}"

MANIFEST="manifest/checksums.sha256"
rc=0

if [ ! -f "$MANIFEST" ]; then
    echo "ERRORE: $MANIFEST mancante" >&2
    exit 1
fi

TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT

# checksum effettivi dei file del payload (ordinati, senza .pyc)
find payload -type f ! -name '*.pyc' | sort > "$TMPD/files.txt"
while read -r f; do
    sha256sum "$f"
done < "$TMPD/files.txt" > "$TMPD/actual.sums"
awk '{print $1, $2}' "$TMPD/actual.sums" | sort -k2 > "$TMPD/actual.sorted"

# normalizza il manifest (ordina, un solo spazio tra checksum e percorso)
awk '{print $1, $2}' "$MANIFEST" | sort -k2 > "$TMPD/manifest.sorted"

# 1+2+3+4: confronto esatto degli insiemi (file mancanti, checksum errati,
# sorgenti non inclusi, riferimenti inesistenti emergono tutti come diff)
if diff -u "$TMPD/manifest.sorted" "$TMPD/actual.sorted"; then
    echo "checksum OK: tutti i file del payload corrispondono al manifest"
else
    echo "ERRORE: discrepanza tra manifest e payload" >&2
    rc=1
fi

# messaggi diagnostici espliciti per classe di errore
comm -23 "$TMPD/manifest.sorted" "$TMPD/actual.sorted" \
    | awk '{print $2}' | while read -r f; do
        [ -n "$f" ] && echo "  - il manifest riferisce un file assente o diverso: $f" >&2
    done
comm -13 "$TMPD/manifest.sorted" "$TMPD/actual.sorted" \
    | awk '{print $2}' | while read -r f; do
        [ -n "$f" ] && echo "  - file del payload NON protetto dal manifest: $f" >&2
    done

# percorsi duplicati nel manifest (sarebbero ambigui per sha256sum -c)
if awk '{print $2}' "$TMPD/manifest.sorted" | sort | uniq -d | grep -q .; then
    echo "ERRORE: il manifest contiene percorsi duplicati" >&2
    rc=1
fi

exit "$rc"
