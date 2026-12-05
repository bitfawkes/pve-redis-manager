#!/usr/bin/env bash
# ============================================================================
# pve-redis-integration — pre-upgrade backup VERIFICABILE
#
# Crea un archivio completo e ripristinabile dello stato dell'installazione
# PRIMA dell'upgrade, con verifica dei checksum e test di estrazione.
#
#   bash tools/pre-upgrade-backup.sh [--out DIR]
#
# Contenuto: codice manager, config, segreti, store (ACL/binding), var runtime,
# unit systemd, proxy.secret, configurazioni e dati delle istanze Redis.
# Non modifica nulla: sola lettura dell'installazione.
#
# Sviluppato e mantenuto da bitfawkes.
# ============================================================================
set -euo pipefail

PRM_HOME="${PRM_HOME:-/root/pve-redis-manager}"
[ -d "$PRM_HOME" ] || { echo "ERRORE: $PRM_HOME non esiste" >&2; exit 1; }
OUT=""
[ "${1:-}" = "--out" ] && OUT="${2:-}"
[ -n "$OUT" ] || OUT="/root/backups/pve-redis-pre-upgrade-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
chmod 0700 "$OUT"

VER="$(cat "$PRM_HOME/VERSION" 2>/dev/null || echo unknown)"
echo "[backup] installazione: $PRM_HOME (versione $VER)"
echo "[backup] destinazione:  $OUT"

# --- 1. inventario e checksum dello stato attuale --------------------------
echo "[backup] 1/5 inventario"
{
    echo "data:      $(date -Iseconds)"
    echo "host:      $(hostname)"
    echo "versione:  $VER"
    echo "prm_home:  $PRM_HOME"
    echo "pve:       $(pveversion 2>/dev/null || echo n/d)"
    echo "debian:    $(cat /etc/debian_version 2>/dev/null || echo n/d)"
    echo "kernel:    $(uname -r)"
    echo
    echo "--- servizi ---"
    for u in pve-redis-manager.service pve-redis-ui.path pve-redis-cert.path \
             pve-redis-api2.path pveredis-cache-test.service; do
        printf '%-32s %s\n' "$u" "$(systemctl is-active "$u" 2>/dev/null || echo n/d)"
    done
    echo
    echo "--- istanze Redis ---"
    ls -1 /etc/pve-redis 2>/dev/null || true
} > "$OUT/MANIFEST.txt"

# --- 2. archivio dell'installazione ---------------------------------------
echo "[backup] 2/5 archivio installazione"
tar -C "$(dirname "$PRM_HOME")" -czf "$OUT/manager.tgz" \
    --exclude='*/venv/lib/*/site-packages/*/__pycache__' \
    --exclude='*/venv/*/__pycache__' \
    --exclude='*/prm/__pycache__' \
    "$(basename "$PRM_HOME")"

# --- 3. unit systemd ------------------------------------------------------
echo "[backup] 3/5 unit systemd"
tar -czf "$OUT/units.tgz" -C / \
    $(for f in /etc/systemd/system/pve-redis-*.service \
               /etc/systemd/system/pve-redis-*.path \
               /etc/systemd/system/pveredis-*.service \
               /etc/systemd/system/pveredis-*.timer; do
          [ -e "$f" ] && echo "${f#/}"
      done) 2>/dev/null || tar -czf "$OUT/units.tgz" -T /dev/null

# --- 4. configurazioni, segreti e DATI delle istanze ----------------------
echo "[backup] 4/5 configurazioni e dati istanze Redis"
PATHS=""
for d in /etc/pve-redis /var/lib/pve-redis /etc/sysctl.d/99-redis-overcommit.conf; do
    [ -e "$d" ] && PATHS="$PATHS ${d#/}"
done
if [ -n "$PATHS" ]; then
    # shellcheck disable=SC2086
    tar -czf "$OUT/instances.tgz" -C / $PATHS
else
    tar -czf "$OUT/instances.tgz" -T /dev/null
fi

# --- 5. verifica: checksum + estrazione di prova --------------------------
echo "[backup] 5/5 verifica"
( cd "$OUT" && sha256sum MANIFEST.txt manager.tgz units.tgz instances.tgz \
    > SHA256SUMS )
( cd "$OUT" && sha256sum -c SHA256SUMS --quiet ) \
    || { echo "[backup][ERRORE] checksum non corrispondenti" >&2; exit 1; }

VERIFD="$(mktemp -d)"
trap 'rm -rf "$VERIFD"' EXIT
for a in manager.tgz units.tgz instances.tgz; do
    tar -tzf "$OUT/$a" >/dev/null 2>&1 \
        || { echo "[backup][ERRORE] $a illeggibile" >&2; exit 1; }
    tar -xzf "$OUT/$a" -C "$VERIFD" >/dev/null 2>&1 \
        || { echo "[backup][ERRORE] $a non estraibile" >&2; exit 1; }
done

# verifiche di contenuto: il ripristino deve essere concretamente possibile
check() {
    # $1 descrizione, $2 percorso relativo dentro l'archivio
    local what="$1" path="$2"
    if [ -e "$VERIFD/$path" ]; then
        echo "  [OK]   $what"
    else
        echo "  [FAIL] $what (manca $path)" >&2
        FAILED=1
    fi
}
FAILED=0
echo "  verifica contenuto archivio:"
check "VERSION"                  "$(basename "$PRM_HOME")/VERSION"
check "backend prm/"             "$(basename "$PRM_HOME")/prm/__init__.py"
check "CLI prm"                  "$(basename "$PRM_HOME")/bin/prm"
check "secret.key"               "$(basename "$PRM_HOME")/etc/secret.key"
check "store del manager"        "$(basename "$PRM_HOME")/var/store.json"
check "GUI sorgente"             "$(basename "$PRM_HOME")/share/pve-redis.js"
check "proxy sorgente"           "$(basename "$PRM_HOME")/share/API2/Redis.pm"
check "originali PVE (pve-ui)"   "$(basename "$PRM_HOME")/var/pve-ui/index.html.tpl.orig"
check "proxy.secret"             "etc/pve-redis/proxy.secret"
check "config istanza cache-test" "etc/pve-redis/cache-test/redis.conf"

# integrità del pacchetto Python ripristinato
if [ -d "$VERIFD/${PRM_HOME#/}/prm" ]; then
    if python3 -c "
import ast, pathlib, sys
bad = []
for p in pathlib.Path('$VERIFD/${PRM_HOME#/}/prm').rglob('*.py'):
    try:
        ast.parse(p.read_text(encoding='utf-8'))
    except SyntaxError as e:
        bad.append(f'{p}: {e}')
print('\n'.join(bad))
sys.exit(1 if bad else 0)
" 2>/dev/null; then
        echo "  [OK]   moduli Python ripristinabili (sintassi valida)"
    else
        echo "  [FAIL] moduli Python non validi nell'archivio" >&2
        exit 1
    fi
fi

# il backup NON deve contenere dati Redis attivi modificabili per errore:
# vengono archiviati per ripristino ma non sono mai toccati dall'upgrade
RDBS="$(find "$VERIFD" -name 'dump.rdb' 2>/dev/null | wc -l)"
echo "  [..]   dump.rdb presenti nell'archivio: $RDBS (solo per ripristino)"

if [ "$FAILED" != 0 ]; then
    echo "[backup][ERRORE] archivio incompleto: ripristino non garantito" >&2
    exit 1
fi

SIZE="$(du -sh "$OUT" | cut -f1)"
echo "[backup] completato e verificato: $OUT ($SIZE)"
echo "$OUT" > "$PRM_HOME/var/LAST_PRE_UPGRADE_BACKUP" 2>/dev/null || true
echo "[backup] riferimento: $PRM_HOME/var/LAST_PRE_UPGRADE_BACKUP"
