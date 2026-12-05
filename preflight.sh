#!/usr/bin/env bash
# preflight.sh — verifiche preliminari senza modificare nulla.
#
# Esce con:
#   0 = sistema compatibile, pronta per l'installazione
#   1 = dipendenze mancanti
#   2 = struttura PVE incompatibile (anchors non trovati) o non è PVE
#
# Uso: preflight.sh [--json]
set -euo pipefail

JSON=0
[ "${1:-}" = "--json" ] && JSON=1

ok()   { [ "$JSON" = 1 ] && echo "{\"check\":\"$1\",\"status\":\"ok\"}" || echo "  [OK]   $1"; }
warn() { [ "$JSON" = 1 ] && echo "{\"check\":\"$1\",\"status\":\"warn\"}" || echo "  [WARN] $1"; }
fail() { [ "$JSON" = 1 ] && echo "{\"check\":\"$1\",\"status\":\"FAIL\"}" || echo "  [FAIL] $1"; exit 1; }
fatal() { [ "$JSON" = 1 ] && echo "{\"check\":\"$1\",\"status\":\"FATAL\"}" || echo "  [FATAL] $1"; exit 2; }

echo "=== preflight pve-redis-integration ==="
[ "$JSON" = 1 ] || true

# 1. utente root
[ "$(id -u)" = 0 ] || fatal "richiesto utente root"
ok "esecuzione come root"

# 2. è davvero Proxmox VE?
[ -d /etc/pve ] || fatal "directory /etc/pve assente: non è un nodo Proxmox VE"
[ -x /usr/bin/pveversion ] || fatal "/usr/bin/pveversion assente"
PVEVER="$(pveversion 2>/dev/null || true)"
[ -n "$PVEVER" ] || fatal "pveversion non disponibile"
ok "Proxmox VE rilevato: $PVEVER"

# 3. versione pve-manager / debian / architettura
MGRVER="$(echo "$PVEVER" | sed -n 's|^pve-manager/\([0-9.]*\)/.*|\1|p')"
[ -n "$MGRVER" ] || fatal "impossibile determinare la versione di pve-manager"
MAJOR="${MGRVER%%.*}"
DEBVER="$(cat /etc/debian_version 2>/dev/null || echo unknown)"
ARCH="$(uname -m)"
ok "pve-manager $MGRVER (major $MAJOR) | Debian $DEBVER | arch $ARCH"

# architettura: verificata personalmente solo x86_64
[ "$ARCH" = "x86_64" ] \
    || fatal "architettura $ARCH non verificata (verificata: x86_64). Installazione interrotta prima di qualsiasi modifica"
ok "architettura x86_64 verificata"

# Debian: la serie PVE 9 richiede trixie (13); nessuna altra base verificata
[ "${DEBVER%%.*}" = "13" ] \
    || fatal "Debian $DEBVER non verificato per pve-manager $MGRVER (verificato: 13/trixie). Installazione interrotta prima di qualsiasi modifica"
ok "Debian trixie (13) verificato"

# 4. compatibilità: la serie verificata è la 9.x (testata di persona: 9.3.1)
if [ "$MAJOR" != "9" ]; then
    fatal "serie pve-manager $MAJOR non verificata (supportata: 9.x). Installazione interrotta prima di qualsiasi modifica"
fi
ok "serie pve-manager $MAJOR compatibile (verificata: 9.3.1)"

# 5. ancore per le patch (il vero vincolo di compatibilità)
TPL="${PRM_PVE_MANAGER_DIR:-/usr/share/pve-manager}/index.html.tpl"
API2="${PRM_PVE_PERL_DIR:-/usr/share/perl5/PVE}/API2.pm"
[ -f "$TPL" ] || fatal "index.html.tpl non trovato"
[ -f "$API2" ] || fatal "API2.pm non trovato"
grep -q "if (typeof(PVE) === 'undefined') PVE = {};" "$TPL" \
    || fatal "ancora nativa non trovata in index.html.tpl: struttura pve-manager incompatibile"
grep -q 'use PVE::API2::Plugins;' "$API2" \
    || fatal "sezione use non trovata in API2.pm: struttura pve-manager incompatibile"
grep -q "path => 'plugins'," "$API2" \
    || fatal "blocco di registrazione non trovato in API2.pm: struttura incompatibile"
ok "ancore di patch presenti in index.html.tpl e API2.pm"

# 6. dipendenze di sistema
for c in python3 apt-get systemctl openssl curl tar sha256sum; do
    command -v "$c" >/dev/null 2>&1 || fail "comando mancante: $c"
done
ok "comandi di base presenti"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
    || warn "python3 < 3.11 (il backend richiede Python >= 3.11)"
ok "python3 disponibile"

# moduli Perl del proxy (forniti da pve-manager su PVE standard)
for m in HTTP::Request JSON LWP::UserAgent URI::Escape; do
    perl -M"$m" -e1 2>/dev/null || fail "modulo Perl mancante: $m"
done
ok "moduli Perl del proxy presenti (HTTP::Request, JSON, LWP::UserAgent, URI::Escape)"

# 7. pveproxy attivo?
if [ "${PRM_SKIP_PVE_CHECKS:-0}" = 1 ]; then
    ok "[test] pveproxy non verificato (PRM_SKIP_PVE_CHECKS=1)"
else
    systemctl is-active pveproxy >/dev/null 2>&1 || fail "pveproxy non attivo"
    ok "pveproxy attivo (porta 8006)"
fi

# 8. stato installazione esistente
if [ -n "${PRM_HOME:-}" ]; then
    :
elif [ -d /root/pve-redis-manager ]; then
    PRM_HOME="/root/pve-redis-manager"
else
    PRM_HOME="/opt/pve-redis-manager"
fi
if [ -d "$PRM_HOME" ]; then
    if [ -f "$PRM_HOME/VERSION" ]; then
        warn "installazione esistente rilevata ($(cat "$PRM_HOME/VERSION")): verrà aggiornata in modo idempotente"
    else
        warn "directory $PRM_HOME già esistente senza VERSION: sarà integrata senza toccare i dati"
    fi
else
    ok "nessuna installazione precedente"
fi

# 9. dipendenze apt (segnalate, installate da install.sh)
MISSING_APT=""
for p in redis-server redis-tools python3-venv; do
    dpkg -s "$p" >/dev/null 2>&1 || MISSING_APT="$MISSING_APT $p"
done
if [ -n "$MISSING_APT" ]; then
    warn "pacchetti apt mancanti:$MISSING_APT (verranno installati da install.sh)"
else
    ok "pacchetti apt presenti (redis-server, redis-tools, python3-venv)"
fi

# 10. gruppo www-data (per la lettura del segreto da parte di pveproxy)
getent group www-data >/dev/null 2>&1 || fail "gruppo www-data assente"
ok "gruppo www-data presente"

# 11. vm.overcommit_memory (impostato a 1 dall'installer se diverso)
OM="$(cat /proc/sys/vm/overcommit_memory 2>/dev/null || echo 0)"
if [ "$OM" = "1" ]; then
    ok "vm.overcommit_memory = 1"
else
    warn "vm.overcommit_memory = $OM: verrà impostato a 1 dall'installer (ripristinabile)"
fi

echo "=== preflight completato: sistema pronto ==="
exit 0
