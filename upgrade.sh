#!/usr/bin/env bash
# ============================================================================
# pve-redis-integration — upgrade.sh
# Aggiorna un'installazione esistente all'ultima versione disponibile.
# L'installazione è idempotente: lo stesso flusso di install.sh conserva
# dati, segreti e configurazioni esistenti.
#
#   upgrade.sh              aggiorna e verifica (con rollback automatico)
#   upgrade.sh --check      mostra versione installata/disponibile e i backup
#   upgrade.sh --rollback   ripristina l'ultimo upgrade eseguito
#   upgrade.sh --dry-run    piano completo, nessuna modifica
#
# Prima di ogni upgrade viene creato un backup completo e ispezionabile in
#   $PRM_HOME/var/upgrade-backups/<timestamp>
# Se l'upgrade fallisce, il rollback ripristina automaticamente quello stato.
# I dati Redis (/etc/pve-redis, /var/lib/pve-redis, unit pveredis-*) non
# vengono MAI toccati né da upgrade.sh né dal rollback.
#
# Sviluppato e mantenuto da bitfawkes.
# ============================================================================
set -euo pipefail

if [ -n "${PRM_HOME:-}" ]; then
    :
elif [ -d /root/pve-redis-manager ]; then
    PRM_HOME="/root/pve-redis-manager"
else
    PRM_HOME="/opt/pve-redis-manager"
fi
REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"
MODE="${1:-upgrade}"
UPG_BKUP_BASE="$PRM_HOME/var/upgrade-backups"
UPGRADE_FAILED=0

info() { echo "[pve-redis] $*"; }
err()  { echo "[pve-redis][ERRORE] $*" >&2; }

CURRENT="$(cat "$PRM_HOME/VERSION" 2>/dev/null || echo 'non installata')"
AVAILABLE="$(cat "$REPO_ROOT/payload/VERSION" 2>/dev/null || echo '?')"

case "$MODE" in
    --check)
        echo "versione installata: $CURRENT"
        echo "versione disponibile: $AVAILABLE"
        if [ -d "$UPG_BKUP_BASE" ]; then
            echo "backup di upgrade disponibili:"
            ls -1d "$UPG_BKUP_BASE"/*/ 2>/dev/null \
                | sed 's|.*/\([^/]*\)/$|  - \1|' || true
        fi
        [ "$CURRENT" = "$AVAILABLE" ] && exit 0 || exit 1
        ;;
    --rollback)
        bash "$REPO_ROOT/install.sh" --rollback
        exit $?
        ;;
    --dry-run)
        info "upgrade simulato: $CURRENT -> $AVAILABLE"
        bash "$REPO_ROOT/install.sh" --dry-run
        exit $?
        ;;
esac

if [ ! -d "$PRM_HOME" ]; then
    info "nessuna installazione esistente (caso A): eseguo install.sh"
    bash "$REPO_ROOT/install.sh"
    exit $?
fi

info "aggiornamento pve-redis-integration: $CURRENT -> $AVAILABLE"
info "(install.sh rileva il caso: B=upgrade conservativo, C=verifica se già aggiornata)"
bash "$REPO_ROOT/preflight.sh"

# --- rollback automatico in caso di errore --------------------------------
on_error() {
    UPGRADE_FAILED=1
    err "upgrade fallito: avvio rollback automatico"
    local d
    d="$(cat "$PRM_HOME/var/LAST_UPGRADE_BACKUP" 2>/dev/null || true)"
    if [ -n "$d" ] && [ -d "$d" ]; then
        bash "$REPO_ROOT/install.sh" --rollback \
            || err "rollback manuale necessario: $d"
        err "rollback completato: ripristinata la versione $(cat "$PRM_HOME/VERSION" 2>/dev/null || echo '?')"
    else
        err "nessun backup disponibile: verificare manualmente"
    fi
    exit 1
}
trap 'rc=$?; if [ "$rc" -ne 0 ] && [ "$UPGRADE_FAILED" = "0" ]; then on_error; fi' EXIT

# install.sh è idempotente e conserva var/ (store, metriche), etc/ (segreti),
# le istanze pveredis-* e tutti i dati Redis; crea anche il backup pre-upgrade.
bash "$REPO_ROOT/install.sh"

info "verifica post-aggiornamento"
# verifica interna: mantiene l'isolamento dei test eventualmente in uso
if ! PRM_INTERNAL_VERIFY=1 bash "$REPO_ROOT/install.sh" --verify; then
    err "verifica post-aggiornamento fallita"
    exit 1
fi

# --- integrità dei dati preesistenti --------------------------------------
info "verifica integrità dati e configurazioni conservate"
data_ok=1
if [ -d /etc/pve-redis ]; then
    for conf in /etc/pve-redis/*/redis.conf; do
        [ -e "$conf" ] || continue
        [ -r "$conf" ] || { err "  $conf non leggibile"; data_ok=0; }
    done
else
    info "  /etc/pve-redis assente (nessuna istanza configurata)"
fi
if [ -f /etc/pve-redis/proxy.secret ]; then
    [ "$(stat -c %a /etc/pve-redis/proxy.secret)" = "640" ] \
        || { err "  proxy.secret permessi errati"; data_ok=0; }
fi
if [ -f "$PRM_HOME/var/LAST_UPGRADE_BACKUP" ]; then
    info "  backup pre-upgrade: $(cat "$PRM_HOME/var/LAST_UPGRADE_BACKUP")"
fi
if [ "$data_ok" = 1 ]; then
    info "  dati e configurazioni conservati"
else
    err "  integrità dei dati compromessa"
    exit 1
fi

trap - EXIT
info "aggiornamento completato: $(cat "$PRM_HOME/VERSION" 2>/dev/null || echo "$AVAILABLE")"
info "rollback disponibile con: $0 --rollback"
