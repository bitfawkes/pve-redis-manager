#!/usr/bin/env bash
# ============================================================================
# pve-redis-integration — uninstall.sh
# Rimuove SOLO i componenti dell'integrazione Redis e ripristina i file PVE.
#
#   uninstall.sh           rimozione completa (conserva TUTTI i dati Redis)
#   uninstall.sh --purge   rimuove anche $PRM_HOME (codice, venv, store del
#                          manager). I dati delle istanze Redis
#                          (/etc/pve-redis, /var/lib/pve-redis, unit
#                          pveredis-*) NON vengono mai toccati.
#
# Ripristina inoltre vm.overcommit_memory al valore precedente
# l'installazione, SOLO se è stato modificato dall'installer (stato in
# $PVE_SYS_CONF_DIR/sysctl-overcommit.prev).
#
# ============================================================================
set -euo pipefail

if [ -n "${PRM_HOME:-}" ]; then
    :
elif [ -d /root/pve-redis-manager ]; then
    PRM_HOME="/root/pve-redis-manager"
else
    PRM_HOME="/opt/pve-redis-manager"
fi
MODE="${1:-uninstall}"
OM_FILE="${PRM_OVERCOMMIT_FILE:-/proc/sys/vm/overcommit_memory}"
# directory di configurazione di sistema (sovrascrivibile solo per test isolati)
PVE_SYS_CONF_DIR="${PRM_SYS_CONF_DIR:-/etc/pve-redis}"
PVE_MANAGER_DIR="${PRM_PVE_MANAGER_DIR:-/usr/share/pve-manager}"
PVE_PERL_DIR="${PRM_PVE_PERL_DIR:-/usr/share/perl5/PVE}"
SYSTEMD_DIR="${PRM_SYSTEMD_DIR:-/etc/systemd/system}"
SKIP_UNITS="${PRM_TEST_SKIP_UNITS:-0}"
SYSCTL_DIR="${PRM_SYSCTL_DIR:-/etc/sysctl.d}"

info() { echo "[pve-redis] $*"; }

# 1. arresto e rimozione servizi
info "arresto servizi dell'integrazione"
# BARRIERA DI SICUREZZA: i comandi systemctl operano SEMPRE sul sistema reale,
# indipendentemente da $SYSTEMD_DIR. Se la directory delle unit non e' quella
# di sistema, questa NON e' un'installazione reale (sandbox di test) e i
# servizi non devono essere toccati.
if [ "$SYSTEMD_DIR" = "/etc/systemd/system" ]; then
    MANAGE_SERVICES=1
else
    MANAGE_SERVICES=0
    info "directory unit $SYSTEMD_DIR non di sistema: servizi NON gestiti (sandbox di test)"
fi
if [ "${PRM_TEST_SKIP_UNITS:-0}" = 1 ]; then
    MANAGE_SERVICES=0
    info "[test] arresto servizi saltato (PRM_TEST_SKIP_UNITS=1)"
fi
if [ "$MANAGE_SERVICES" = 1 ]; then
    systemctl disable --now pve-redis-manager.service \
        pve-redis-ui.path pve-redis-ui.service \
        pve-redis-cert.path pve-redis-cert.service \
        pve-redis-api2.path pve-redis-api2.service \
        2>/dev/null || true
    systemctl stop pve-redis-manager.service \
        pve-redis-ui.path pve-redis-ui.service \
        pve-redis-cert.path pve-redis-cert.service \
        pve-redis-api2.path pve-redis-api2.service \
        2>/dev/null || true
fi
rm -f "$SYSTEMD_DIR"/pve-redis-manager.service \
    "$SYSTEMD_DIR"/pve-redis-ui.path \
    "$SYSTEMD_DIR"/pve-redis-ui.service \
    "$SYSTEMD_DIR"/pve-redis-cert.path \
    "$SYSTEMD_DIR"/pve-redis-cert.service \
    "$SYSTEMD_DIR"/pve-redis-api2.path \
    "$SYSTEMD_DIR"/pve-redis-api2.service
[ "$MANAGE_SERVICES" = 1 ] && systemctl daemon-reload || true

# 1b. timer di backup automatici delle istanze (le istanze e i loro dati
# restano: si rimuove solo la schedulazione, che dipende dal manager)
info "rimozione timer di backup automatici (pveredis-backup-*)"
for t in "$SYSTEMD_DIR"/pveredis-backup-*.timer; do
    [ -e "$t" ] || continue
    [ "$MANAGE_SERVICES" = 1 ] && \
        systemctl disable --now "$(basename "$t")" 2>/dev/null || true
    rm -f "$t"
done
rm -f "$SYSTEMD_DIR"/pveredis-backup-*.service

# 2. rimozione file PVE dell'integrazione
# BARRIERA: la rimozione avviene SOLO se i percorsi sono quelli reali del nodo.
# In una sandbox di test (percorsi rediretti) i file reali non devono mai
# essere toccati, nemmeno per errore di configurazione delle variabili.
if [ "$PVE_MANAGER_DIR" = "/usr/share/pve-manager" ] \
    && [ "$PVE_PERL_DIR" = "/usr/share/perl5/PVE" ] \
    && [ "$PVE_SYS_CONF_DIR" = "/etc/pve-redis" ]; then
    info "rimozione componenti UI e proxy"
    rm -f "$PVE_MANAGER_DIR/js/pve-redis.js"
    rm -f "$PVE_PERL_DIR/API2/Redis.pm"
    rm -f "$PVE_SYS_CONF_DIR/proxy.secret"
else
    info "percorsi non di sistema (sandbox): i file PVE reali NON vengono rimossi"
    rm -f "$PVE_MANAGER_DIR/js/pve-redis.js" 2>/dev/null || true
    rm -f "$PVE_PERL_DIR/API2/Redis.pm" 2>/dev/null || true
    rm -f "$PVE_SYS_CONF_DIR/proxy.secret" 2>/dev/null || true
fi

# 3. ripristino dei file PVE originali
TPL="$PVE_MANAGER_DIR/index.html.tpl"
API2="$PVE_PERL_DIR/API2.pm"
if [ -f "$PRM_HOME/var/pve-ui/index.html.tpl.orig" ]; then
    cp -a "$PRM_HOME/var/pve-ui/index.html.tpl.orig" "$TPL"
    info "index.html.tpl ripristinato dal backup originale"
elif grep -q 'pve-redis\.js' "$TPL" 2>/dev/null; then
    # nessun backup: rimozione deterministica della sola riga inserita
    sed -i '/<script[^>]*pve-redis\.js[^>]*><\/script>/d' "$TPL"
    info "index.html.tpl: riga pve-redis.js rimossa (nessun backup disponibile)"
else
    info "index.html.tpl: nessuna modifica presente"
fi

if [ -f "$PRM_HOME/var/pve-ui/API2.pm.orig" ]; then
    cp -a "$PRM_HOME/var/pve-ui/API2.pm.orig" "$API2"
    info "API2.pm ripristinato dal backup originale"
else
    # rimozione deterministica delle due modifiche
    python3 - "$API2" <<'PY'
import re
import sys

p = sys.argv[1]
with open(p) as f:
    content = f.read()
orig = content
content = content.replace('\nuse PVE::API2::Redis;\n', '\n')
content = re.sub(
    r"\n__PACKAGE__->register_method\(\{\n"
    r"    subclass => \"PVE::API2::Redis\",\n"
    r"    path => 'redis',\n"
    r"    # l'intera URI residua \(anche annidata\) va al proxy\n"
    r"    fragmentDelimiter => '',\n"
    r"\}\);\n", "\n", content)
if content != orig:
    with open(p, "w") as f:
        f.write(content)
    print("API2.pm: modifiche rimosse (nessun backup disponibile)")
else:
    print("API2.pm: nessuna modifica presente")
PY
fi

# 4. ripristino vm.overcommit_memory (solo se modificato dall'installer)
STATEF="$PVE_SYS_CONF_DIR/sysctl-overcommit.prev"
if [ -f "$STATEF" ]; then
    prev="$(cat "$STATEF")"
    case "$prev" in
        0|1|2)
            if [ "$OM_FILE" = "/proc/sys/vm/overcommit_memory" ]; then
                sysctl -w "vm.overcommit_memory=$prev" >/dev/null 2>&1 \
                    && info "vm.overcommit_memory ripristinato a $prev"
            else
                echo "$prev" > "$OM_FILE"
                info "vm.overcommit_memory ripristinato a $prev (simulato)"
            fi
            ;;
        *)
            info "stato sysctl non valido: nessuna modifica"
            ;;
    esac
    rm -f "$STATEF"
    rm -f $SYSCTL_DIR/99-redis-overcommit.conf
    info "configurazione sysctl pve-redis rimossa"
else
    info "vm.overcommit_memory: nessuna modifica dell'installer da ripristinare"
fi

# 5. pveproxy
#
# Il reload serve solo quando i file PVE sono stati davvero toccati su questo
# nodo. In una sandbox di test (percorsi rediretti, MANAGE_SERVICES=0) NON va
# eseguito: un reload non richiesto della WebGUI di produzione non ha alcun
# senso e, ripetuto, e' proprio la sequenza che in passato ha declassato
# pveproxy.service.
if [ "$MANAGE_SERVICES" = 1 ] \
    && [ "$PVE_MANAGER_DIR" = "/usr/share/pve-manager" ] \
    && [ "$PVE_PERL_DIR" = "/usr/share/perl5/PVE" ]; then
    systemctl try-reload-or-restart pveproxy 2>/dev/null || true
    info "pveproxy ricaricato"
else
    info "pveproxy NON ricaricato (sandbox o servizi non gestiti)"
fi

# 6. codice del manager
if [ "$MODE" = "--purge" ]; then
    rm -rf "$PRM_HOME"
    info "directory $PRM_HOME rimossa (--purge)"
else
    info "directory $PRM_HOME conservata (dati e configurazioni del manager)"
fi

info "==========================================================="
info "DISINSTALLAZIONE COMPLETATA"
info "  - servizi e unit systemd rimossi"
info "  - $PVE_MANAGER_DIR/js/pve-redis.js rimosso"
info "  - $PVE_PERL_DIR/API2/Redis.pm rimosso"
info "  - index.html.tpl e API2.pm ripristinati agli originali"
info "  - $PVE_SYS_CONF_DIR/proxy.secret rimosso"
info "  - vm.overcommit_memory ripristinato (se modificato dall'installer)"
info "  - DATI REDIS CONSERVATI: /etc/pve-redis/<istanza>,"
info "    /var/lib/pve-redis/<istanza>, unit pveredis-<istanza>"
info "==========================================================="
