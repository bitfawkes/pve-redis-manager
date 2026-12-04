#!/usr/bin/env bash
# ============================================================================
# pve-redis-integration — upgrade.sh
# Aggiorna un'installazione esistente all'ultima versione disponibile.
# L'installazione è idempotente: lo stesso flusso di install.sh conserva
# dati, segreti e configurazioni esistenti.
#
#   upgrade.sh              aggiorna e verifica
#   upgrade.sh --check      mostra solo le versioni installata/disponibile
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

info() { echo "[pve-redis] $*"; }

CURRENT="$(cat "$PRM_HOME/VERSION" 2>/dev/null || echo 'non installata')"
AVAILABLE="$(cat "$REPO_ROOT/payload/VERSION" 2>/dev/null || echo '?')"

if [ "$MODE" = "--check" ]; then
    echo "versione installata: $CURRENT"
    echo "versione disponibile: $AVAILABLE"
    [ "$CURRENT" = "$AVAILABLE" ] && exit 0 || exit 1
fi

if [ ! -d "$PRM_HOME" ]; then
    info "nessuna installazione esistente (caso A): eseguo install.sh"
    bash "$REPO_ROOT/install.sh"
    exit $?
fi

info "aggiornamento pve-redis-integration: $CURRENT -> $AVAILABLE"
info "(install.sh rileva il caso: B=upgrade conservativo, C=verifica se già aggiornata)"
bash "$REPO_ROOT/preflight.sh"

# install.sh è idempotente e conserva var/ (store, metriche), etc/ (segreti),
# le istanze pveredis-* e tutti i dati Redis
bash "$REPO_ROOT/install.sh"

info "verifica post-aggiornamento"
bash "$REPO_ROOT/install.sh" --verify
info "aggiornamento completato: $(cat "$PRM_HOME/VERSION" 2>/dev/null || echo "$AVAILABLE")"
