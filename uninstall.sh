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
# /etc/pve-redis/sysctl-overcommit.prev).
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
MODE="${1:-uninstall}"
OM_FILE="${PRM_OVERCOMMIT_FILE:-/proc/sys/vm/overcommit_memory}"

info() { echo "[pve-redis] $*"; }

# 1. arresto e rimozione servizi
info "arresto servizi dell'integrazione"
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
rm -f /etc/systemd/system/pve-redis-manager.service \
    /etc/systemd/system/pve-redis-ui.path \
    /etc/systemd/system/pve-redis-ui.service \
    /etc/systemd/system/pve-redis-cert.path \
    /etc/systemd/system/pve-redis-cert.service \
    /etc/systemd/system/pve-redis-api2.path \
    /etc/systemd/system/pve-redis-api2.service
systemctl daemon-reload

# 1b. timer di backup automatici delle istanze (le istanze e i loro dati
# restano: si rimuove solo la schedulazione, che dipende dal manager)
info "rimozione timer di backup automatici (pveredis-backup-*)"
for t in /etc/systemd/system/pveredis-backup-*.timer; do
    [ -e "$t" ] || continue
    systemctl disable --now "$(basename "$t")" 2>/dev/null || true
    rm -f "$t"
done
rm -f /etc/systemd/system/pveredis-backup-*.service

# 2. rimozione file PVE dell'integrazione
info "rimozione componenti UI e proxy"
rm -f /usr/share/pve-manager/js/pve-redis.js
rm -f /usr/share/perl5/PVE/API2/Redis.pm
rm -f /etc/pve-redis/proxy.secret

# 3. ripristino dei file PVE originali
TPL="/usr/share/pve-manager/index.html.tpl"
API2="/usr/share/perl5/PVE/API2.pm"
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
STATEF="/etc/pve-redis/sysctl-overcommit.prev"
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
    rm -f /etc/sysctl.d/99-redis-overcommit.conf
    info "configurazione sysctl pve-redis rimossa"
else
    info "vm.overcommit_memory: nessuna modifica dell'installer da ripristinare"
fi

# 5. pveproxy
systemctl try-reload-or-restart pveproxy 2>/dev/null || systemctl restart pveproxy
info "pveproxy riavviato"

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
info "  - /usr/share/pve-manager/js/pve-redis.js rimosso"
info "  - /usr/share/perl5/PVE/API2/Redis.pm rimosso"
info "  - index.html.tpl e API2.pm ripristinati agli originali"
info "  - /etc/pve-redis/proxy.secret rimosso"
info "  - vm.overcommit_memory ripristinato (se modificato dall'installer)"
info "  - DATI REDIS CONSERVATI: /etc/pve-redis/<istanza>,"
info "    /var/lib/pve-redis/<istanza>, unit pveredis-<istanza>"
info "==========================================================="
