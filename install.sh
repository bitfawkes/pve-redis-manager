#!/usr/bin/env bash
# ============================================================================
# pve-redis-integration — install.sh
# Installa l'integrazione nativa Redis (Proxmox Redis Integration) su un nodo
# Proxmox VE standard. Rileva automaticamente lo stato e applica il caso:
#
#   A. Proxmox standard senza integrazione  -> installazione completa
#   B. integrazione precedente o incompleta -> aggiornamento conservativo
#      (dati, segreti, store, istanze e unit pveredis-* mai toccati)
#   C. integrazione già aggiornata          -> verifica di integrità,
#      nessuna modifica e nessun riavvio non necessario
#
#   install.sh               installazione/aggiornamento con rilevamento A/B/C
#   install.sh --dry-run     solo verifiche e piano dei passi, nessuna modifica
#   install.sh --verify      verifica un'installazione esistente (read-only)
#   install.sh --patch-only  riapplica solo UI + proxy API2 (come le path unit)
#   install.sh --uninstall   rimozione completa (equivale a uninstall.sh)
#   install.sh --rollback    ripristina l'ultimo upgrade (backup in var/upgrade-backups)
#
# Variabili d'ambiente:
#   PRM_HOME          directory del manager (default /opt/pve-redis-manager;
#                     /root/pve-redis-manager se già presente)
#   MANAGER_PORT      porta dell'API del manager (default 8443)
#   PRM_REPO_URL / PRM_BRANCH   sorgente del download in modalità standalone
#   PRM_SKIP_PVE_CHECKS=1  SOLO per test in ambiente isolato senza
#                          pveproxy/pvesh: salta i check esterni PVE
#   PRM_OVERCOMMIT_FILE    SOLO per test in ambiente isolato (container senza
#                          /proc/sys scrivibile): file simulato per
#                          vm.overcommit_memory invece del sysctl reale
#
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
MANAGER_PORT="${MANAGER_PORT:-8443}"PRM_REPO_URL="${PRM_REPO_URL:-https://codeload.github.com/bitfawkes/Proxmox-Redis-Integration/tar.gz/refs/heads}"
PRM_BRANCH="${PRM_BRANCH:-main}"
# Per installazioni standalone si consiglia di fissare un tag verificato
# (PRM_BRANCH=v1.1.0); in ogni caso il payload scaricato viene validato con
# il manifest checksum PRIMA di qualsiasi modifica.
PRM_DRYRUN="${PRM_DRYRUN:-0}"
SKIP_PVE_CHECKS="${PRM_SKIP_PVE_CHECKS:-0}"
OM_FILE="${PRM_OVERCOMMIT_FILE:-/proc/sys/vm/overcommit_memory}"
# Percorsi PVE e systemd: sovrascrivibili SOLO per test isolati in container
# (default: percorsi reali del nodo). Su un nodo reale restano invariati.
PVE_MANAGER_DIR="${PRM_PVE_MANAGER_DIR:-/usr/share/pve-manager}"
PVE_PERL_DIR="${PRM_PVE_PERL_DIR:-/usr/share/perl5/PVE}"
SYSTEMD_DIR="${PRM_SYSTEMD_DIR:-/etc/systemd/system}"
# directory di configurazione di sistema (sovrascrivibile solo per test isolati)
PVE_SYS_CONF_DIR="${PRM_SYS_CONF_DIR:-/etc/pve-redis}"
SYSCTL_DIR="${PRM_SYSCTL_DIR:-/etc/sysctl.d}"
# directory (dentro PRM_HOME) dei backup pre-upgrade conservati e ispezionabili
UPG_BKUP_BASE="$PRM_HOME/var/upgrade-backups"
KEEP_UPGRADE_BACKUPS="${PRM_KEEP_UPGRADE_BACKUPS:-5}"

MODE="${1:-install}"
[ "$MODE" = "--dry-run" ] && PRM_DRYRUN=1

# --- presidio read-only -----------------------------------------------------
# --verify e --dry-run NON devono MAI scrivere: nessun comando che modifichi
# file, servizi o configurazioni puo' essere eseguito in queste modalita'.
# PRM_READONLY_MODE=1 e' esportata alle funzioni di scrittura come barriera.
case "$MODE" in
    --verify|--dry-run|--check)
        READONLY=1
        PRM_READONLY_MODE=1
        ;;
    *) READONLY=0 ;;
esac
export PRM_READONLY_MODE

# --- barriera sui servizi ---------------------------------------------------
# I comandi systemctl operano SEMPRE sul sistema reale, a prescindere da
# $SYSTEMD_DIR. Se la directory delle unit non e' quella di sistema, questa
# NON e' un'installazione reale (sandbox di test): nessun servizio va toccato.
# In modalita' read-only nessun servizio va mai modificato.
if [ "$SYSTEMD_DIR" = "/etc/systemd/system" ] && [ "$READONLY" != 1 ] \
    && [ "${PRM_TEST_SKIP_UNITS:-0}" != 1 ]; then
    MANAGE_SERVICES=1
else
    MANAGE_SERVICES=0
fi
export MANAGE_SERVICES

# --- log e helper -----------------------------------------------------------
LOG="${PRM_LOG:-/var/log/pve-redis-install.log}"
mkdir -p "$(dirname "$LOG")" 2>/dev/null || true
exec > >(tee -a "$LOG") 2>&1

info() { echo "[pve-redis] $*"; }
err()  { echo "[pve-redis][ERRORE] $*" >&2; }

# in read-only gli interruttori di TEST vengono ignorati SOLO quando la
# verifica è invocata direttamente dall'utente. Le verifiche interne ad altre
# modalità (upgrade.sh chiama install.sh --verify) mantengono l'isolamento dei
# test, impostando PRM_INTERNAL_VERIFY=1.
if [ "$READONLY" = 1 ]; then
    if [ "${PRM_INTERNAL_VERIFY:-0}" = 1 ]; then
        info "nota: verifica interna (PRM_INTERNAL_VERIFY=1): interruttori di test attivi"
    else
        for v in PRM_TEST_SKIP_APT PRM_TEST_SKIP_UNITS PRM_TEST_FORCE_VERIFY_FAIL; do
            if [ -n "${!v:-}" ]; then
                info "nota: $v ignorata in modalita' $MODE"
                unset "$v"
            fi
        done
    fi
fi

# --- journal e backup per il rollback automatico (solo azioni di QUESTA
#     esecuzione; i dati Redis e le istanze pveredis-* non sono mai toccati) --
JOURNAL="$(mktemp)"
BKUP_ROOT=""
journal_add() { echo "$1" >> "$JOURNAL"; }
backup_file() {
    # $1 = percorso assoluto esistente (file o directory): salvato prima di
    # essere modificato; in rollback viene ripristinato al posto del nuovo
    [ "$PRM_DRYRUN" = 1 ] && return 0
    [ -e "$1" ] || return 0
    if [ -z "$BKUP_ROOT" ]; then
        BKUP_ROOT="$(mktemp -d)/root"
        mkdir -p "$BKUP_ROOT"
    fi
    mkdir -p "$BKUP_ROOT/$(dirname "$1")"
    cp -a "$1" "$BKUP_ROOT/$1"
    journal_add "$1"
}
install_file() {
    # $1 src, $2 dst, $3 mode, [$4 owner]
    if [ "$PRM_DRYRUN" = 1 ]; then
        info "(dry-run) install $2"
        return 0
    fi
    if [ -e "$2" ] && ! cmp -s "$1" "$2" 2>/dev/null; then
        backup_file "$2"
    elif [ -e "$2" ]; then
        return 0
    fi
    mkdir -p "$(dirname "$2")"
    install -m "$3" ${4:+-o "$4"} "$1" "$2"
    journal_add "$2"
}

# --- backup pre-upgrade CONSERVATO (sopravvive all'esecuzione) --------------
# Prima di ogni upgrade/repair si salva una copia completa dello stato
# dell'integrazione (codice, GUI, proxy, unit, patch PVE originali e VERSION)
# in $UPG_BKUP_BASE/<timestamp>. Non contiene MAI dati Redis: /etc/pve-redis e
# /var/lib/pve-redis non vengono toccati.
UPG_DIR=""
pre_upgrade_snapshot() {
    # $1 = motivo (upgrade|repair)
    [ "$PRM_DRYRUN" = 1 ] && return 0
    [ -d "$PRM_HOME" ] || return 0
    local ts dest f
    ts="$(date +%Y%m%d-%H%M%S)"
    dest="$UPG_BKUP_BASE/$ts"
    mkdir -p "$dest"
    UPG_DIR="$dest"
    install -d -m 0750 "$UPG_BKUP_BASE"
    chmod 0700 "$dest"
    printf '%s\n' "${1:-upgrade}" > "$dest/REASON"
    printf '%s\n' "$(id -un)" > "$dest/USER"
    printf '%s\n' "$PRM_HOME" > "$dest/PRM_HOME"
    [ -f "$PRM_HOME/VERSION" ] && cp -a "$PRM_HOME/VERSION" "$dest/VERSION.old"
    [ -f "$REPO_ROOT/payload/VERSION" ] && cp -a "$REPO_ROOT/payload/VERSION" "$dest/VERSION.new"
    for f in prm bin share requirements.txt VERSION; do
        [ -e "$PRM_HOME/$f" ] && cp -a "$PRM_HOME/$f" "$dest/$f"
    done
    # originali PVE salvati dall'installer (base del rollback UI/proxy)
    [ -d "$PRM_HOME/var/pve-ui" ] && cp -a "$PRM_HOME/var/pve-ui" "$dest/pve-ui"
    # unit systemd dell'integrazione
    mkdir -p "$dest/units"
    for f in $SYSTEMD_DIR/pve-redis-*.service \
             $SYSTEMD_DIR/pve-redis-*.path; do
        [ -e "$f" ] && cp -a "$f" "$dest/units/"
    done
    # file PVE correnti (per ripristino preciso)
    mkdir -p "$dest/pve"
    [ -f "$PVE_MANAGER_DIR/index.html.tpl" ] && \
        cp -a "$PVE_MANAGER_DIR/index.html.tpl" "$dest/pve/"
    [ -f "$PVE_PERL_DIR/API2.pm" ] && \
        cp -a "$PVE_PERL_DIR/API2.pm" "$dest/pve/"
    [ -f "$PVE_MANAGER_DIR/js/pve-redis.js" ] && \
        cp -a "$PVE_MANAGER_DIR/js/pve-redis.js" "$dest/pve/"
    [ -f "$PVE_PERL_DIR/API2/Redis.pm" ] && \
        cp -a "$PVE_PERL_DIR/API2/Redis.pm" "$dest/pve/"
    info "backup pre-upgrade: $dest"
    # retention: conserva solo gli ultimi N backup di upgrade
    local n=0 d
    for d in $(ls -1d "$UPG_BKUP_BASE"/*/ 2>/dev/null | sort -r); do
        n=$((n + 1))
        [ "$n" -gt "$KEEP_UPGRADE_BACKUPS" ] || continue
        [ "$(cd "$d" && pwd)" = "$dest" ] && continue
        rm -rf "$d"
    done
    printf '%s\n' "$UPG_DIR" > "$PRM_HOME/var/LAST_UPGRADE_BACKUP"
}

upgrade_rollback() {
    # $1 = directory di backup; ripristina ESATTAMENTE lo stato salvato.
    local d="$1" f
    [ -d "$d" ] || { err "backup non trovato: $d"; return 1; }
    info "ROLLBACK da $d"
    for f in prm bin share requirements.txt VERSION; do
        [ -e "$d/$f" ] || continue
        rm -rf "$PRM_HOME/$f"
        cp -a "$d/$f" "$PRM_HOME/$f"
    done
    if [ -d "$d/units" ]; then
        cp -a "$d/units/." "$SYSTEMD_DIR/"
    fi
    if [ -d "$d/pve" ]; then
        [ -f "$d/pve/index.html.tpl" ] && \
            cp -a "$d/pve/index.html.tpl" "$PVE_MANAGER_DIR/index.html.tpl"
        [ -f "$d/pve/API2.pm" ] && \
            cp -a "$d/pve/API2.pm" "$PVE_PERL_DIR/API2.pm"
        [ -f "$d/pve/pve-redis.js" ] && \
            cp -a "$d/pve/pve-redis.js" "$PVE_MANAGER_DIR/js/pve-redis.js"
        [ -f "$d/pve/Redis.pm" ] && \
            cp -a "$d/pve/Redis.pm" "$PVE_PERL_DIR/API2/Redis.pm"
    fi
    if [ -d "$d/pve-ui" ]; then
        mkdir -p "$PRM_HOME/var"
        rm -rf "$PRM_HOME/var/pve-ui"
        cp -a "$d/pve-ui" "$PRM_HOME/var/pve-ui"
    fi
    systemctl daemon-reload || true
    info "rollback completato: versione $(cat "$PRM_HOME/VERSION" 2>/dev/null || echo '?')"
    info "i dati Redis (/etc/pve-redis, /var/lib/pve-redis) NON sono stati toccati"
    return 0
}

rollback() {
    info "ROLLBACK automatico per installazione fallita"
    # 1. servizi: ripristina lo stato enable precedente (solo se la fase di
    #    attivazione è stata raggiunta in questa esecuzione)
    if [ -f "$JOURNAL.units" ]; then
        while read -r u st; do
            if [ "$st" = "enabled" ]; then
                systemctl enable "$u" 2>/dev/null || true
            else
                systemctl disable --now "$u" 2>/dev/null || true
            fi
        done < "$JOURNAL.units"
    else
        info "rollback: attivazione non raggiunta, nessuno stato unit da ripristinare"
    fi
    # 2. file: ripristina i backup o rimuove i file creati in questa esecuzione
    while read -r f; do
        [ -n "$f" ] || continue
        if [ -n "$BKUP_ROOT" ] && [ -e "$BKUP_ROOT/$f" ]; then
            rm -rf "$f"
            mkdir -p "$(dirname "$f")"
            mv "$BKUP_ROOT/$f" "$f"
            info "rollback: ripristinato $f"
        elif [ -e "$f" ]; then
            rm -rf "$f"
            info "rollback: rimosso $f"
        fi
    done < "$JOURNAL"
    # 3. sysctl overcommit: ripristina il valore precedente
    if [ -f "$JOURNAL.sysctl" ]; then
        if [ "$OM_FILE" = "/proc/sys/vm/overcommit_memory" ]; then
            sysctl -w "vm.overcommit_memory=$(cat "$JOURNAL.sysctl")" >/dev/null 2>&1 || true
        else
            echo "$(cat "$JOURNAL.sysctl")" > "$OM_FILE"
        fi
        rm -f $SYSCTL_DIR/99-redis-overcommit.conf
        info "rollback: vm.overcommit_memory ripristinato"
    fi
    # 4. originali PVE se la patch è stata applicata in questa esecuzione
    if [ -f "$PRM_HOME/var/pve-ui/index.html.tpl.orig" ] && grep -q "^patched$" "$JOURNAL.tpl" 2>/dev/null; then
        cp -a "$PRM_HOME/var/pve-ui/index.html.tpl.orig" "$PVE_MANAGER_DIR/index.html.tpl"
        info "rollback: index.html.tpl ripristinato"
    fi
    if [ -f "$PRM_HOME/var/pve-ui/API2.pm.orig" ] && grep -q "^patched$" "$JOURNAL.api2" 2>/dev/null; then
        cp -a "$PRM_HOME/var/pve-ui/API2.pm.orig" "$PVE_PERL_DIR/API2.pm"
        info "rollback: API2.pm ripristinato"
    fi
    # Il daemon-reload e il reload di pveproxy hanno senso solo se i servizi
    # di questo nodo sono gestiti: in sandbox (MANAGE_SERVICES=0) non si deve
    # toccare la WebGUI di produzione.
    if [ "$MANAGE_SERVICES" = 1 ]; then
        systemctl daemon-reload
        systemctl try-reload-or-restart pveproxy 2>/dev/null || true
    fi
    info "rollback completato. I dati Redis NON sono stati toccati."
}
trap 'rc=$?; if [ "$rc" -ne 0 ] && [ "$PRM_DRYRUN" = "0" ] \
    && [ "$MODE" != "--uninstall" ] && [ "$MODE" != "--verify" ] \
    && [ "$MODE" != "--rollback" ]; then rollback; fi; exit "$rc"' EXIT

# --- rilevamento dello stato (casi A/B/C) -----------------------------------
hash_tree_matches() {
    # vero se ogni file (eccetto __pycache__) di $1 esiste identico in $2
    local src="$1" dst="$2" rel
    [ -d "$dst" ] || return 1
    while IFS= read -r rel; do
        [ -f "$dst/$rel" ] || return 1
        cmp -s "$src/$rel" "$dst/$rel" || return 1
    done < <(cd "$src" && find . -type f ! -path '*/__pycache__/*' | sort)
}

integrity_current() {
    # vera se l'installazione corrisponde già esattamente al payload 1.1.0
    [ -x "$PRM_HOME/venv/bin/python" ] || return 1
    hash_tree_matches "$REPO_ROOT/payload/backend/prm" "$PRM_HOME/prm" || return 1
    cmp -s "$REPO_ROOT/payload/backend/bin/prm" "$PRM_HOME/bin/prm" || return 1
    cmp -s "$REPO_ROOT/payload/backend/bin/prm-ui-patch" "$PRM_HOME/bin/prm-ui-patch" || return 1
    cmp -s "$REPO_ROOT/payload/backend/requirements.txt" "$PRM_HOME/requirements.txt" || return 1
    cmp -s "$REPO_ROOT/payload/gui/pve-redis.js" "$PRM_HOME/share/pve-redis.js" || return 1
    cmp -s "$REPO_ROOT/payload/perl/PVE/Redis.pm" "$PRM_HOME/share/API2/Redis.pm" || return 1
    local p
    for p in "$REPO_ROOT"/payload/patches/*.py; do
        cmp -s "$p" "$PRM_HOME/share/patches/$(basename "$p")" || return 1
    done
    [ -f "$PRM_HOME/etc/secret.key" ] || return 1
    [ -f "$PVE_SYS_CONF_DIR/proxy.secret" ] || return 1
    cmp -s "$PRM_HOME/share/pve-redis.js" "$PVE_MANAGER_DIR/js/pve-redis.js" || return 1
    cmp -s "$PRM_HOME/share/API2/Redis.pm" "$PVE_PERL_DIR/API2/Redis.pm" || return 1
    grep -q "pve-redis.js?ver=$(cat "$PRM_HOME/VERSION")" "$PVE_MANAGER_DIR/index.html.tpl" || return 1
    grep -q 'use PVE::API2::Redis;' "$PVE_PERL_DIR/API2.pm" || return 1
    local tpl
    for tpl in pve-redis-manager.service pve-redis-ui.path pve-redis-ui.service \
               pve-redis-cert.path pve-redis-cert.service \
               pve-redis-api2.path pve-redis-api2.service; do
        # nei test isolati le unit non vengono scritte (PRM_TEST_SKIP_UNITS)
        [ "${PRM_TEST_SKIP_UNITS:-0}" = 1 ] && continue
        sed -e "s|@@PRM_HOME@@|$PRM_HOME|g" -e "s|@@MANAGER_PORT@@|$MANAGER_PORT|g" \
            "$REPO_ROOT/payload/services/$tpl" | cmp -s - "$SYSTEMD_DIR/$tpl" || return 1
    done
    systemctl is-active pve-redis-manager.service >/dev/null 2>&1 || \
        [ "${PRM_TEST_SKIP_UNITS:-0}" = 1 ] || return 1
    return 0
}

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
    if ! ( cd "$REPO_ROOT" && sha256sum -c manifest/checksums.sha256 ) >/dev/null; then
        err "checksum del payload NON corrispondente: installazione interrotta prima di qualsiasi modifica"
        return 1
    fi
}

# --- piano dei passi ---------------------------------------------------------
print_plan() {
    info "PIANO DI INSTALLAZIONE (${MODE})"
    info "  0. rilevamento stato: A=fresh, B=upgrade/repair, C=current"
    info "  1. preflight (PVE/versione Debian/architettura/ancore)"
    info "  2. dipendenze apt: redis-server redis-tools python3-venv openssl"
    info "  3. backend in $PRM_HOME (prm/, bin/, share/, VERSION, requirements)"
    info "  4. virtualenv Python dedicato + pip -r requirements.txt"
    info "  5. secret.key JWT locale (generato, 0600)"
    info "  6. $PVE_SYS_CONF_DIR/proxy.secret (generato, 0640 root:www-data)"
    info "  7. sysctl vm.overcommit_memory=1 (persistente, ripristinabile)"
    info "  8. UI: $PVE_MANAGER_DIR/js/pve-redis.js"
    info "  9. proxy: $PVE_PERL_DIR/API2/Redis.pm"
    info " 10. patch deterministiche a index.html.tpl e API2.pm (con backup)"
    info " 11. unit systemd (manager + 3 path unit di auto-ripristino)"
    info " 12. attivazione servizi e restart pveproxy"
    info " 13. verifica finale (API loopback, persistenza, proxy, WebUI)"
    info " 14. report in $PRM_HOME/var/install-report.txt"
    if [ -f "$PRM_HOME/VERSION" ]; then
        info "     (caso B: prima delle modifiche viene creato un backup"
        info "      completo in $UPG_BKUP_BASE/<timestamp>)"
    fi
}

# --- passi di installazione --------------------------------------------------
step_preflight() {
    info "--- preflight ---"
    bash "$REPO_ROOT/preflight.sh"
}

step_apt() {
    info "--- dipendenze apt ---"
    [ "$PRM_DRYRUN" = 1 ] && { info "(dry-run) apt-get install -y redis-server redis-tools python3-venv openssl"; return; }
    # SOLO per test isolati in container: le dipendenze sono gia' presenti
    if [ "${PRM_TEST_SKIP_APT:-0}" = 1 ]; then
        info "[test] apt saltato (PRM_TEST_SKIP_APT=1): verifica presenza pacchetti"
        for p in redis-server redis-tools python3-venv openssl; do
            dpkg -s "$p" >/dev/null 2>&1 || info "[test] $p non installato (accettato in test)"
        done
        return 0
    fi
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        redis-server redis-tools python3-venv openssl
    info "pacchetti apt installati"
}

step_backend() {
    info "--- backend in $PRM_HOME ---"
    [ "$PRM_DRYRUN" = 1 ] && { info "(dry-run) copia backend"; return; }
    mkdir -p "$PRM_HOME"
    # copia in staging: il pacchetto precedente resta intatto se la copia
    # fallisce a metà (nessuna finestra senza backend funzionante)
    rm -rf "$PRM_HOME/prm.new"
    cp -a "$REPO_ROOT/payload/backend/prm" "$PRM_HOME/prm.new"
    find "$PRM_HOME/prm.new" -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
    if [ -d "$PRM_HOME/prm" ]; then
        backup_file "$PRM_HOME/prm"
        rm -rf "$PRM_HOME/prm"
    else
        journal_add "$PRM_HOME/prm"
    fi
    mv "$PRM_HOME/prm.new" "$PRM_HOME/prm"
    install -d -m 0755 "$PRM_HOME/bin" "$PRM_HOME/share" \
        "$PRM_HOME/share/API2" "$PRM_HOME/share/patches"
    install_file "$REPO_ROOT/payload/backend/bin/prm" "$PRM_HOME/bin/prm" 0755
    install_file "$REPO_ROOT/payload/backend/bin/prm-ui-patch" \
        "$PRM_HOME/bin/prm-ui-patch" 0755
    install_file "$REPO_ROOT/payload/VERSION" "$PRM_HOME/VERSION" 0644
    install_file "$REPO_ROOT/payload/backend/requirements.txt" \
        "$PRM_HOME/requirements.txt" 0644
    install_file "$REPO_ROOT/payload/gui/pve-redis.js" \
        "$PRM_HOME/share/pve-redis.js" 0644
    install_file "$REPO_ROOT/payload/perl/PVE/Redis.pm" \
        "$PRM_HOME/share/API2/Redis.pm" 0644
    for p in "$REPO_ROOT"/payload/patches/*.py; do
        install_file "$p" "$PRM_HOME/share/patches/$(basename "$p")" 0644
    done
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
    install -d -m 0755 "$PVE_SYS_CONF_DIR"
    install -d -m 0750 "$PRM_HOME/etc"
    if [ ! -f "$PRM_HOME/etc/secret.key" ]; then
        ( umask 077; openssl rand -hex 32 > "$PRM_HOME/etc/secret.key" )
        chmod 0600 "$PRM_HOME/etc/secret.key"
        journal_add "$PRM_HOME/etc/secret.key"
        info "secret.key generato (JWT locale, 0600)"
    else
        info "secret.key già presente (conservato)"
    fi
    if [ ! -f $PVE_SYS_CONF_DIR/proxy.secret ]; then
        ( umask 077; openssl rand -hex 24 > $PVE_SYS_CONF_DIR/proxy.secret )
        chown root:www-data $PVE_SYS_CONF_DIR/proxy.secret
        chmod 0640 $PVE_SYS_CONF_DIR/proxy.secret
        journal_add $PVE_SYS_CONF_DIR/proxy.secret
        info "proxy.secret generato (0640 root:www-data)"
    else
        # i worker di pveproxy girano come www-data e devono leggerlo
        chown root:www-data $PVE_SYS_CONF_DIR/proxy.secret
        chmod 0640 $PVE_SYS_CONF_DIR/proxy.secret
        info "proxy.secret già presente (permessi riallineati)"
    fi
}

step_sysctl() {
    info "--- memoria overcommit (vm.overcommit_memory) ---"
    [ "$PRM_DRYRUN" = 1 ] && { info "(dry-run) sysctl vm.overcommit_memory=1"; return; }
    local cur
    cur="$(cat "$OM_FILE" 2>/dev/null || echo 0)"
    if [ "$cur" = "1" ]; then
        info "vm.overcommit_memory già = 1 (nessuna modifica)"
        return 0
    fi
    mkdir -p "$PVE_SYS_CONF_DIR"
    # stato per l'uninstaller: valore precedente da ripristinare
    echo "$cur" > $PVE_SYS_CONF_DIR/sysctl-overcommit.prev
    journal_add $PVE_SYS_CONF_DIR/sysctl-overcommit.prev
    echo "$cur" > "$JOURNAL.sysctl"    mkdir -p "$SYSCTL_DIR"    cat > $SYSCTL_DIR/99-redis-overcommit.conf <<'EOF'
# pve-redis-integration: memory overcommit necessario per
# BGSAVE/BGREWRITEAOF/replica senza warning (fork RDB)
vm.overcommit_memory = 1
EOF
    journal_add $SYSCTL_DIR/99-redis-overcommit.conf
    if [ "$OM_FILE" = "/proc/sys/vm/overcommit_memory" ]; then
        sysctl -p $SYSCTL_DIR/99-redis-overcommit.conf >/dev/null
    else
        # SOLO per test in ambiente isolato (PRM_OVERCOMMIT_FILE)
        echo "1" > "$OM_FILE"
    fi
    info "vm.overcommit_memory: $cur -> 1 (persistente, ripristinabile)"
}

step_pve_files() {
    info "--- componenti UI e proxy PVE ---"
    [ "$PRM_DRYRUN" = 1 ] && { info "(dry-run) copia pve-redis.js e Redis.pm + patch"; return; }
    mkdir -p "$PVE_MANAGER_DIR/js" "$PVE_PERL_DIR/API2"
    install_file "$PRM_HOME/share/pve-redis.js" \
        "$PVE_MANAGER_DIR/js/pve-redis.js" 0644
    install_file "$PRM_HOME/share/API2/Redis.pm" \
        "$PVE_PERL_DIR/API2/Redis.pm" 0644
    info "pve-redis.js e Redis.pm installati"

    VERSION="$(cat "$PRM_HOME/VERSION")"
    mkdir -p "$PRM_HOME/var/pve-ui"
    out=$(python3 "$PRM_HOME/share/patches/patch-index-html.py" \
        "$PVE_MANAGER_DIR/index.html.tpl" "$VERSION" \
        "$PRM_HOME/var/pve-ui/index.html.tpl.orig" 2>&1) || {
        err "patch index.html.tpl fallita: $out"; exit 2; }
    echo "$out" > "$JOURNAL.tpl"
    info "index.html.tpl: $out"
    out=$(python3 "$PRM_HOME/share/patches/patch-api2.pm.py" \
        "$PVE_PERL_DIR/API2.pm" \
        "$PRM_HOME/var/pve-ui/API2.pm.orig" 2>&1) || {
        err "patch API2.pm fallita: $out"; exit 2; }
    echo "$out" > "$JOURNAL.api2"
    info "API2.pm: $out"
}

step_units() {
    info "--- unit systemd ---"
    [ "$PRM_DRYRUN" = 1 ] && { info "(dry-run) scrittura unit systemd"; return; }
    if [ "${PRM_TEST_SKIP_UNITS:-0}" = 1 ]; then
        info "[test] scrittura unit saltata (PRM_TEST_SKIP_UNITS=1)"
        return 0
    fi
    mkdir -p "$SYSTEMD_DIR"
    local tpl
    for tpl in pve-redis-manager.service pve-redis-ui.path pve-redis-ui.service \
               pve-redis-cert.path pve-redis-cert.service \
               pve-redis-api2.path pve-redis-api2.service; do
        sed -e "s|@@PRM_HOME@@|$PRM_HOME|g" \
            -e "s|@@MANAGER_PORT@@|$MANAGER_PORT|g" \
            "$REPO_ROOT/payload/services/$tpl" \
            > "$SYSTEMD_DIR/$tpl.new"
        if [ -f "$SYSTEMD_DIR/$tpl" ] && \
            cmp -s "$SYSTEMD_DIR/$tpl.new" "$SYSTEMD_DIR/$tpl"; then
            rm -f "$SYSTEMD_DIR/$tpl.new"
            continue
        fi
        if [ -f "$SYSTEMD_DIR/$tpl" ]; then
            backup_file "$SYSTEMD_DIR/$tpl"
        fi
        mv "$SYSTEMD_DIR/$tpl.new" "$SYSTEMD_DIR/$tpl"
        chmod 0644 "$SYSTEMD_DIR/$tpl"
        journal_add "$SYSTEMD_DIR/$tpl"
    done
    [ "$MANAGE_SERVICES" = 1 ] && systemctl daemon-reload || true
    info "unit systemd scritte"
}

step_activate() {
    info "--- attivazione ---"
    [ "$PRM_DRYRUN" = 1 ] && { info "(dry-run) enable servizi + restart pveproxy"; return; }
    if [ "${PRM_TEST_SKIP_UNITS:-0}" = 1 ]; then
        info "[test] attivazione servizi saltata (PRM_TEST_SKIP_UNITS=1)"
        : > "$JOURNAL.units"
        return 0
    fi
    : > "$JOURNAL.units"
    local u
    for u in pve-redis-manager.service pve-redis-ui.path \
             pve-redis-cert.path pve-redis-api2.path; do
        if systemctl is-enabled "$u" >/dev/null 2>&1; then
            echo "$u enabled" >> "$JOURNAL.units"
        else
            echo "$u disabled" >> "$JOURNAL.units"
        fi
    done
    if [ "$MANAGE_SERVICES" != 1 ]; then
        info "[sicurezza] servizi non gestiti (systemd dir di test o modalita' read-only)"
        : > "$JOURNAL.units"
        return 0
    fi
    systemctl enable --now pve-redis-manager.service
    systemctl enable --now pve-redis-ui.path pve-redis-cert.path \
        pve-redis-api2.path
    systemctl restart pveproxy
    info "servizi attivati, pveproxy riavviato"
}

step_verify() {
    # $1 = "with-restart" (dopo installazione) oppure vuoto (read-only)
    info "--- verifica finale ---"
    [ "$PRM_DRYRUN" = 1 ] && { info "(dry-run) verifica saltata"; return 0; }
    # SOLO per test: guasto indotto per esercitare il rollback automatico
    if [ "${PRM_TEST_FORCE_VERIFY_FAIL:-0}" = 1 ]; then
        err "[test] guasto indotto in verifica (PRM_TEST_FORCE_VERIFY_FAIL=1)"
        return 1
    fi
    local ok=1
    if [ "${PRM_TEST_SKIP_UNITS:-0}" = 1 ]; then
        info "  [test] verifica servizi/API saltata (PRM_TEST_SKIP_UNITS=1)"
        info "  [test] verifica struttura file dell'installazione"
        local miss=0
        for f in "$PRM_HOME/VERSION" "$PRM_HOME/prm/__init__.py" \
                 "$PRM_HOME/share/pve-redis.js" \
                 "$PRM_HOME/share/API2/Redis.pm" \
                 "$PVE_MANAGER_DIR/js/pve-redis.js" \
                 "$PVE_PERL_DIR/API2/Redis.pm" \
                 "$PVE_SYS_CONF_DIR/proxy.secret" \
                 "$PRM_HOME/etc/secret.key"; do
            [ -e "$f" ] || { err "  mancante: $f"; miss=1; }
        done
        grep -q 'pve-redis.js?ver=' "$PVE_MANAGER_DIR/index.html.tpl" \
            || { err "  tag GUI assente in index.html.tpl"; miss=1; }
        grep -q 'use PVE::API2::Redis;' "$PVE_PERL_DIR/API2.pm" \
            || { err "  route API2 assente"; miss=1; }
        [ "$miss" = 0 ] && info "  struttura installazione completa" || ok=0
        return $((1 - ok))
    fi
    if [ "${1:-}" = "with-restart" ]; then
        info "  persistenza: riavvio pve-redis-manager..."
        systemctl restart pve-redis-manager.service
        sleep 3
        if systemctl is-active pve-redis-manager.service >/dev/null 2>&1; then
            info "  manager riattivo dopo restart (persistenza OK)"
        else
            err "  manager non riattivo dopo restart"
            ok=0
        fi
    fi
    curl -sk -o /dev/null -w "  API loopback -> %{http_code} (401 = OK)\n" \
        "https://127.0.0.1:$MANAGER_PORT/api/v1/auth/check" || ok=0
    if [ "$SKIP_PVE_CHECKS" = 1 ]; then
        info "  [skip] pvesh e WebUI (PRM_SKIP_PVE_CHECKS=1, ambiente di test)"
    else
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
    local case_label="${INSTALL_CASE:-install}" ver rpt
    ver="$(cat "$PRM_HOME/VERSION" 2>/dev/null || echo '?')"
    rpt="$PRM_HOME/var/install-report.txt"
    mkdir -p "$PRM_HOME/var"
    # caso C (già aggiornata): nessuna modifica non necessaria: il report
    # viene aggiornato solo se assente (conserva quello dell'installazione)
    if [ "$INSTALL_CASE" != "current" ] || [ ! -f "$rpt" ]; then
        {
            echo "=== pve-redis-integration — report installazione ==="
            echo "data:        $(date '+%Y-%m-%d %H:%M:%S')"
            echo "versione:    $ver"
            echo "caso:        $case_label (A=fresh, B=upgrade/repair, C=current)"
            echo "pve:         $(pveversion 2>/dev/null || echo 'n/d')"
            echo "debian:      $(cat /etc/debian_version 2>/dev/null || echo 'n/d')"
            echo "PRM_HOME:    $PRM_HOME"
            echo "porta API:   $MANAGER_PORT (solo loopback)"
            echo "overcommit:  $(cat "$OM_FILE" 2>/dev/null || echo 'n/d')"
            echo "log:         $LOG"
        } > "$rpt"
    fi
    info "==========================================================="
    info "INSTALLAZIONE COMPLETATA — pve-redis-integration $ver (caso: $case_label)"
    info "  - backend:        $PRM_HOME (API HTTPS su 127.0.0.1:$MANAGER_PORT)"
    info "  - proxy API2:     /api2/json/redis/* (auth e permessi PVE)"
    info "  - WebUI:          menu del nodo pve -> Redis (tra Ceph e Replication)"
    info "  - servizi:        pve-redis-manager + 3 path unit di auto-ripristino"
    info "  - dati istanze:   /etc/pve-redis, /var/lib/pve-redis (gestiti dal manager)"
    info "  - report:         $rpt"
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
        [ "$MANAGE_SERVICES" = 1 ] && systemctl restart pveproxy
        info "patch-only completato"
        ;;
    --uninstall)
        bash "$REPO_ROOT/uninstall.sh"
        ;;
    --rollback)
        # ripristina l'ultimo upgrade (o la directory indicata con PRM_ROLLBACK_FROM)
        d="${PRM_ROLLBACK_FROM:-}"
        if [ -z "$d" ] && [ -f "$PRM_HOME/var/LAST_UPGRADE_BACKUP" ]; then
            d="$(cat "$PRM_HOME/var/LAST_UPGRADE_BACKUP")"
        fi
        if [ -z "$d" ] && [ -d "$UPG_BKUP_BASE" ]; then
            d="$(ls -1d "$UPG_BKUP_BASE"/*/ 2>/dev/null | sort -r | head -1)"
        fi
        [ -n "$d" ] || { err "nessun backup di upgrade disponibile in $UPG_BKUP_BASE"; exit 1; }
        upgrade_rollback "${d%/}"
        ;;
    install)
        print_plan
        verify_payload
        step_preflight
        # rilevamento automatico del caso (A/B/C)
        INSTALL_CASE="fresh"
        if [ -f "$PRM_HOME/VERSION" ]; then
            if [ "$(cat "$PRM_HOME/VERSION")" = "$(cat "$REPO_ROOT/payload/VERSION")" ]; then
                if integrity_current; then
                    INSTALL_CASE="current"
                else
                    INSTALL_CASE="repair"
                fi
            else
                INSTALL_CASE="upgrade"
            fi
        fi
        info "stato rilevato: $INSTALL_CASE (A=fresh, B=upgrade/repair, C=current)"
        if [ "$INSTALL_CASE" = "upgrade" ] || [ "$INSTALL_CASE" = "repair" ]; then
            # fix 1.2.0: LAST_BACKUP obsoleto (puntava a directory di rollback
            # del deploy, non a un backup istanza) viene scartato: il puntatore
            # è ora gestito esclusivamente dal modulo backup del manager.
            if [ -f "$PRM_HOME/var/LAST_BACKUP" ]; then
                rel="$(cat "$PRM_HOME/var/LAST_BACKUP" 2>/dev/null || true)"
                case "$rel" in
                    backups/*/*)
                        [ -d "$PRM_HOME/var/$rel" ] || { info "LAST_BACKUP obsoleto ($rel): rimosso"; rm -f "$PRM_HOME/var/LAST_BACKUP"; } ;;
                    *)
                        info "LAST_BACKUP non valido ($rel): rimosso"
                        rm -f "$PRM_HOME/var/LAST_BACKUP" ;;
                esac
            fi
        fi
        if [ "$INSTALL_CASE" = "current" ]; then
            info "integrazione già aggiornata ($(cat "$PRM_HOME/VERSION")): solo verifica di integrità"
            step_sysctl
            step_verify
            step_report
            rm -f "$JOURNAL" "$JOURNAL.tpl" "$JOURNAL.api2" "$JOURNAL.units" "$JOURNAL.sysctl"
            [ -n "$BKUP_ROOT" ] && rm -rf "$(dirname "$BKUP_ROOT")" || true
            exit 0
        fi
        # backup pre-upgrade conservato e ispezionabile (solo casi B)
        pre_upgrade_snapshot "$INSTALL_CASE"
        step_apt
        step_backend
        step_venv
        step_secrets
        step_sysctl
        step_pve_files
        step_units
        step_activate
        step_verify with-restart
        step_report
        rm -f "$JOURNAL" "$JOURNAL.tpl" "$JOURNAL.api2" "$JOURNAL.units" "$JOURNAL.sysctl"
        [ -n "$BKUP_ROOT" ] && rm -rf "$(dirname "$BKUP_ROOT")" || true
        ;;
    *)
        echo "uso: $0 [install|--dry-run|--verify|--patch-only|--uninstall|--rollback]" >&2
        exit 2
        ;;
esac
