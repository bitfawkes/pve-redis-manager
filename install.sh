#!/usr/bin/env bash
# ============================================================================
# pve-redis-integration — install.sh
# Installa l'integrazione nativa Redis (Proxmox Redis Integration) su un nodo
# Proxmox VE standard. Idempotente: rieseguirlo non duplica nulla.
#
#   install.sh               installazione/aggiornamento completo
#   install.sh --dry-run     solo verifiche e piano dei passi, nessuna modifica
#   install.sh --verify      verifica un'installazione esistente
#   install.sh --patch-only  riapplica solo UI + proxy API2 (come le path unit)
#   install.sh --uninstall   rimozione completa (equivale a uninstall.sh)
#
# Sviluppato e mantenuto da bitfawkes.
# ============================================================================
set -euo pipefail

# --- variabili di ambiente sovrascrivibili ---------------------------------
if [ -n "${PRM_HOME:-}" ]; then
    :
elif [ -d /root/pve-redis-manager ]; then
    PRM_HOME="/root/pve-redis-manager"
else
    PRM_HOME="/opt/pve-redis-manager"
fi
MANAGER_PORT="${MANAGER_PORT:-8443}"
PRM_REPO_URL="${PRM_REPO_URL:-https://codeload.github.com/bitfawkes/Proxmox-Redis-Integration/tar.gz/refs/heads}"
PRM_BRANCH="${PRM_BRANCH:-main}"
# F-014: per installazioni standalone si consiglia di fissare un tag
# verificato (PRM_BRANCH=v1.0.3) e, in ogni caso, il payload scaricato viene
# validato con il manifest checksum PRIMA di qualsiasi modifica.
PRM_DRYRUN="${PRM_DRYRUN:-0}"

MODE="${1:-install}"
[ "$MODE" = "--dry-run" ] && PRM_DRYRUN=1

# --- log e helper -----------------------------------------------------------
LOG="${PRM_LOG:-/var/log/pve-redis-install.log}"
mkdir -p "$(dirname "$LOG")" 2>/dev/null || true
exec > >(tee -a "$LOG") 2>&1

info() { echo "[pve-redis] $*"; }
err()  { echo "[pve-redis][ERRORE] $*" >&2; }

# journal per il rollback automatico (azioni di QUESTA esecuzione)
JOURNAL="$(mktemp)"
rollback() {
    info "ROLLBACK automatico per installazione fallita"
    # servizi creati in questa esecuzione
    systemctl disable --now pve-redis-manager.service \
        pve-redis-ui.path pve-redis-cert.path pve-redis-api2.path \
        2>/dev/null || true
    # file creati in questa esecuzione (registrati nel journal)
    while read -r f; do
        if [ -n "$f" ] && [ -f "$f" ]; then
            rm -f "$f" && info "rollback: rimosso $f"
        fi
    done < "$JOURNAL"
    # ripristina gli originali PVE se la patch è stata applicata in questa esecuzione
    if [ -f "$PRM_HOME/var/pve-ui/index.html.tpl.orig" ] && grep -q "^patched$" "$JOURNAL.tpl" 2>/dev/null; then
        cp -a "$PRM_HOME/var/pve-ui/index.html.tpl.orig" /usr/share/pve-manager/index.html.tpl
        info "rollback: index.html.tpl ripristinato"
    fi
    if [ -f "$PRM_HOME/var/pve-ui/API2.pm.orig" ] && grep -q "^patched$" "$JOURNAL.api2" 2>/dev/null; then
        cp -a "$PRM_HOME/var/pve-ui/API2.pm.orig" /usr/share/perl5/PVE/API2.pm
        info "rollback: API2.pm ripristinato"
    fi
    systemctl daemon-reload
    systemctl try-reload-or-restart pveproxy 2>/dev/null || true
    info "rollback completato. I dati Redis NON sono stati toccati."
}
trap 'rc=$?; if [ "$rc" -ne 0 ] && [ "$PRM_DRYRUN" = "0" ] && [ "$MODE" != "--uninstall" ]; then rollback; fi; exit "$rc"' EXIT

# --- download del repository in modalità standalone (curl|bash) -------------
REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"
if [ ! -d "$REPO_ROOT/payload" ]; then
    info "modalità standalone: scarico il repository $PRM_BRANCH"
    TMPD="$(mktemp -d)"
    curl -fsSL "$PRM_REPO_URL/$PRM_BRANCH.tar.gz" -o "$TMPD/repo.tgz"
    tar -xzf "$TMPD/repo.tgz" -C "$TMPD"
    REPO_ROOT="$TMPD/Proxmox-Redis-Integration-$PRM_BRANCH"
    [ -d "$REPO_ROOT/payload" ] || { err "archivio del repository non valido"; exit 1; }
    info "repository scaricato in $REPO_ROOT"
fi

# --- checksum del payload ----------------------------------------------------
verify_payload() {
    info "verifica checksum del payload"
    # senza --ignore-missing: il manifest DEVE corrispondere esattamente al
    # payload (nessun riferimento a file assenti, nessun file non protetto)
    ( cd "$REPO_ROOT" && sha256sum -c manifest/checksums.sha256 ) >/dev/null
}

# --- piano dei passi ---------------------------------------------------------
print_plan() {
    info "PIANO DI INSTALLAZIONE (${MODE})"
    info "  1. preflight (verifiche PVE/versioni/ancore)"
    info "  2. dipendenze apt: redis-server redis-tools python3-venv openssl"
    info "  3. backend in $PRM_HOME (prm/, bin/, share/, VERSION, requirements)"
    info "  4. virtualenv Python dedicato + pip -r requirements.txt"
    info "  5. secret.key JWT locale (generato, 0600)"
    info "  6. /etc/pve-redis/proxy.secret (generato, 0640 root:www-data)"
    info "  7. UI: /usr/share/pve-manager/js/pve-redis.js"
    info "  8. proxy: /usr/share/perl5/PVE/API2/Redis.pm"
    info "  9. patch deterministiche a index.html.tpl e API2.pm (con backup)"
    info " 10. unit systemd (manager + 3 path unit di auto-ripristino)"
    info " 11. attivazione servizi e restart pveproxy"
    info " 12. verifica finale (API loopback, proxy API2, script in WebUI)"
}

# --- passi di installazione --------------------------------------------------
step_preflight() {
    info "--- preflight ---"
    bash "$REPO_ROOT/preflight.sh"
}

step_apt() {
    info "--- dipendenze apt ---"
    [ "$PRM_DRYRUN" = 1 ] && { info "(dry-run) apt-get install -y redis-server redis-tools python3-venv openssl"; return; }
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        redis-server redis-tools python3-venv openssl
    info "pacchetti apt installati"
}

step_backend() {
    info "--- backend in $PRM_HOME ---"
    [ "$PRM_DRYRUN" = 1 ] && { info "(dry-run) copia backend"; return; }
    mkdir -p "$PRM_HOME"
    # copia esatta e idempotente (non tocca var/ né etc/)
    rm -rf "$PRM_HOME/prm"
    cp -a "$REPO_ROOT/payload/backend/prm" "$PRM_HOME/prm"
    install -d -m 0755 "$PRM_HOME/bin" "$PRM_HOME/share" \
        "$PRM_HOME/share/API2" "$PRM_HOME/share/patches"
    install -m 0755 "$REPO_ROOT/payload/backend/bin/prm" "$PRM_HOME/bin/prm"
    install -m 0755 "$REPO_ROOT/payload/backend/bin/prm-ui-patch" \
        "$PRM_HOME/bin/prm-ui-patch"
    install -m 0644 "$REPO_ROOT/payload/VERSION" "$PRM_HOME/VERSION"
    install -m 0644 "$REPO_ROOT/payload/backend/requirements.txt" \
        "$PRM_HOME/requirements.txt"
    install -m 0644 "$REPO_ROOT/payload/gui/pve-redis.js" \
        "$PRM_HOME/share/pve-redis.js"
    install -m 0644 "$REPO_ROOT/payload/perl/PVE/Redis.pm" \
        "$PRM_HOME/share/API2/Redis.pm"
    install -m 0644 "$REPO_ROOT"/payload/patches/*.py \
        "$PRM_HOME/share/patches/"
    # eccetto __pycache__ (mai distribuita)
    find "$PRM_HOME/prm" -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
    info "backend copiato ($(cat "$PRM_HOME/VERSION"))"
}

step_venv() {
    info "--- virtualenv Python ---"
    [ "$PRM_DRYRUN" = 1 ] && { info "(dry-run) creazione venv + pip"; return; }
    if [ ! -x "$PRM_HOME/venv/bin/python" ]; then
        python3 -m venv "$PRM_HOME/venv"
        info "virtualenv creato"
    fi
    "$PRM_HOME/venv/bin/pip" install --quiet --no-input \
        -r "$PRM_HOME/requirements.txt"
    info "dipendenze Python installate (fastapi, uvicorn, pydantic)"
}

step_secrets() {
    info "--- segreti locali ---"
    [ "$PRM_DRYRUN" = 1 ] && { info "(dry-run) generazione secret.key e proxy.secret"; return; }
    install -d -m 0750 "$PRM_HOME/etc"
    if [ ! -f "$PRM_HOME/etc/secret.key" ]; then
        umask 077
        openssl rand -hex 32 > "$PRM_HOME/etc/secret.key"
        chmod 0600 "$PRM_HOME/etc/secret.key"
        echo "secret" >> "$JOURNAL"
        info "secret.key generato (JWT locale, 0600)"
    else
        info "secret.key già presente (conservato)"
    fi
    mkdir -p /etc/pve-redis
    if [ ! -f /etc/pve-redis/proxy.secret ]; then
        umask 077
        openssl rand -hex 24 > /etc/pve-redis/proxy.secret
        chown root:www-data /etc/pve-redis/proxy.secret
        chmod 0640 /etc/pve-redis/proxy.secret
        echo "/etc/pve-redis/proxy.secret" >> "$JOURNAL"
        info "proxy.secret generato (0640 root:www-data)"
    else
        # i worker di pveproxy girano come www-data e devono leggerlo
        chown root:www-data /etc/pve-redis/proxy.secret
        chmod 0640 /etc/pve-redis/proxy.secret
        info "proxy.secret già presente (permessi riallineati)"
    fi
}

step_pve_files() {
    info "--- componenti UI e proxy PVE ---"
    [ "$PRM_DRYRUN" = 1 ] && { info "(dry-run) copia pve-redis.js e Redis.pm + patch"; return; }
    install -m 0644 "$PRM_HOME/share/pve-redis.js" \
        /usr/share/pve-manager/js/pve-redis.js
    install -m 0644 "$PRM_HOME/share/API2/Redis.pm" \
        /usr/share/perl5/PVE/API2/Redis.pm
    info "pve-redis.js e Redis.pm installati"

    VERSION="$(cat "$PRM_HOME/VERSION")"
    mkdir -p "$PRM_HOME/var/pve-ui"
    out=$(python3 "$PRM_HOME/share/patches/patch-index-html.py" \
        /usr/share/pve-manager/index.html.tpl "$VERSION" \
        "$PRM_HOME/var/pve-ui/index.html.tpl.orig" 2>&1) || {
        err "patch index.html.tpl fallita: $out"; exit 2; }
    echo "$out" > "$JOURNAL.tpl"
    info "index.html.tpl: $out"
    out=$(python3 "$PRM_HOME/share/patches/patch-api2.pm.py" \
        /usr/share/perl5/PVE/API2.pm \
        "$PRM_HOME/var/pve-ui/API2.pm.orig" 2>&1) || {
        err "patch API2.pm fallita: $out"; exit 2; }
    echo "$out" > "$JOURNAL.api2"
    info "API2.pm: $out"
}

step_units() {
    info "--- unit systemd ---"
    [ "$PRM_DRYRUN" = 1 ] && { info "(dry-run) scrittura unit systemd"; return; }
    local tpl
    for tpl in pve-redis-manager.service pve-redis-ui.path pve-redis-ui.service \
               pve-redis-cert.path pve-redis-cert.service \
               pve-redis-api2.path pve-redis-api2.service; do
        sed -e "s|@@PRM_HOME@@|$PRM_HOME|g" \
            -e "s|@@MANAGER_PORT@@|$MANAGER_PORT|g" \
            "$REPO_ROOT/payload/services/$tpl" \
            > "/etc/systemd/system/$tpl"
        chmod 0644 "/etc/systemd/system/$tpl"
    done
    systemctl daemon-reload
    info "unit systemd scritte"
}

step_activate() {
    info "--- attivazione ---"
    [ "$PRM_DRYRUN" = 1 ] && { info "(dry-run) enable servizi + restart pveproxy"; return; }
    systemctl enable --now pve-redis-manager.service
    systemctl enable --now pve-redis-ui.path pve-redis-cert.path \
        pve-redis-api2.path
    systemctl restart pveproxy
    info "servizi attivati, pveproxy riavviato"
}

step_verify() {
    info "--- verifica finale ---"
    [ "$PRM_DRYRUN" = 1 ] && { info "(dry-run) verifica saltata"; return 0; }
    local ok=1
    sleep 2
    curl -sk -o /dev/null -w "  API loopback -> %{http_code} (401 = OK)\n" \
        "https://127.0.0.1:$MANAGER_PORT/api/v1/auth/check" || ok=0
    if pvesh get /redis/instances --output-format json >/dev/null 2>&1; then
        info "  pvesh get /redis/instances -> OK (proxy API2 attivo)"
    else
        err "  pvesh get /redis/instances -> fallito"
        ok=0
    fi
    if curl -sk "https://127.0.0.1:8006/" | grep -q 'pve-redis.js'; then
        info "  WebUI su 8006 -> script pve-redis.js caricato"
    else
        err "  WebUI su 8006 -> script non ancora presente"
        ok=0
    fi
    if ss -ltn | grep -qE "(0\.0\.0\.0|\*):$MANAGER_PORT "; then
        err "  porta $MANAGER_PORT in ascolto su 0.0.0.0 (deve essere solo loopback)"
        ok=0
    else
        info "  porta $MANAGER_PORT in ascolto SOLO su loopback"
    fi
    return $((1 - ok))
}

step_report() {
    info "==========================================================="
    info "INSTALLAZIONE COMPLETATA — pve-redis-integration $(cat "$PRM_HOME/VERSION" 2>/dev/null || echo '?')"
    info "  - backend:        $PRM_HOME (API HTTPS su 127.0.0.1:$MANAGER_PORT)"
    info "  - proxy API2:     /api2/json/redis/* (auth e permessi PVE)"
    info "  - WebUI:          menu del nodo pve -> Redis (tra Ceph e Replication)"
    info "  - servizi:        pve-redis-manager + 3 path unit di auto-ripristino"
    info "  - dati istanze:   /etc/pve-redis, /var/lib/pve-redis (gestiti dal manager)"
    info "  - log:            $LOG"
    info "==========================================================="
}

# --- modalità ----------------------------------------------------------------
case "$MODE" in
    --dry-run)
        print_plan
        step_preflight
        info "dry-run completato: nessuna modifica applicata"
        ;;
    --verify)
        step_verify
        ;;
    --patch-only)
        step_pve_files
        systemctl restart pveproxy
        info "patch-only completato"
        ;;
    --uninstall)
        bash "$REPO_ROOT/uninstall.sh"
        ;;
    install)
        print_plan
        verify_payload
        step_preflight
        step_apt
        step_backend
        step_venv
        step_secrets
        step_pve_files
        step_units
        step_activate
        step_verify
        step_report
        ;;
    *)
        echo "uso: $0 [install|--dry-run|--verify|--patch-only|--uninstall]" >&2
        exit 2
        ;;
esac
