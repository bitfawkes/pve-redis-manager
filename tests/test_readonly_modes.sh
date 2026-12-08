#!/usr/bin/env bash
# ============================================================================
# pve-redis-integration — test di regressione: modalità read-only
#
# Dimostra che `install.sh --verify`, `upgrade.sh --check` e `--dry-run` NON
# modificano alcun file, servizio o configurazione, anche quando l'ambiente
# contiene variabili PRM_* di provenienza incerta.
#
# Metodo: si fotografa l'impronta (contenuto + mtime) di tutti i percorsi che
# l'installer potrebbe toccare, si eseguono le modalità read-only e si verifica
# che l'impronta sia identica.
#
#   bash tests/test_readonly_modes.sh
# ============================================================================
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
PASS=0
FAIL=0
ok()  { PASS=$((PASS + 1)); echo "  [OK]   $1"; }
ko()  { FAIL=$((FAIL + 1)); echo "  [FAIL] $1"; }
note() { echo "  [..]   $1"; }

PRM="${PRM_HOME_LIVE:-/root/pve-redis-manager}"

# percorsi che l'installer potrebbe modificare
PATHS=(
    /usr/share/pve-manager/index.html.tpl
    /usr/share/pve-manager/js/pve-redis.js
    /usr/share/perl5/PVE/API2.pm
    /usr/share/perl5/PVE/API2/Redis.pm
    /etc/sysctl.d/99-redis-overcommit.conf
    /etc/pve-redis/proxy.secret
    /etc/pve-redis/sysctl-overcommit.prev
    "$PRM/VERSION"
    "$PRM/var/upgrade-backups"
    "$PRM/var/pve-ui"
    "$PRM/share"
    "$PRM/bin"
    "$PRM/etc/secret.key"
    "$PRM/var/store.json"
)
UNITS=(
    /etc/systemd/system/pve-redis-manager.service
    /etc/systemd/system/pve-redis-ui.path
    /etc/systemd/system/pve-redis-cert.path
    /etc/systemd/system/pve-redis-api2.path
)

fingerprint() {
    local p
    for p in "${PATHS[@]}"; do
        if [ -e "$p" ]; then
            find "$p" -maxdepth 3 -type f -printf '%p %T@ %s ' 2>/dev/null \
                | sort
            find "$p" -maxdepth 3 -type f -exec sha256sum {} + 2>/dev/null \
                | sort
        else
            echo "ASSENTE $p"
        fi
    done
    for p in "${UNITS[@]}"; do
        [ -e "$p" ] && sha256sum "$p" || echo "ASSENTE $p"
    done
    # configurazioni e dati delle istanze Redis (mai toccabili).
    #
    # Esclusi i file scritti di continuo dal processo Redis in esecuzione:
    # appendonly.aof* e dump.rdb cambiano per natura ad ogni comando o
    # riscrittura AOF, quindi il loro hash non e' stabile e produrrebbe un
    # falso positivo ("--dry-run ha modificato file") su un servizio
    # attivo. Il test deve verificare che l'installer non tocchi la
    # configurazione, non che Redis smetta di persistere.
    find /etc/pve-redis /var/lib/pve-redis -maxdepth 3 -type f 2>/dev/null \
        ! -name 'appendonly.aof*' ! -name '*.incr.aof' ! -name 'dump.rdb' \
        ! -name 'temp-*.aof' \
        | sort | xargs -r sha256sum
}

services_state() {
    systemctl is-active pve-redis-manager.service 2>/dev/null || true
    systemctl is-active pveproxy 2>/dev/null || true
    ss -ltn 2>/dev/null | awk '{print $4}' | grep -E ':(8006|8443|6399)$' | sort
}

echo "=== L1. ambiente privo di variabili PRM_ ereditate ==="
if env | grep -q '^PRM_[A-Z_]*='; then
    ko "L1 variabili PRM_* presenti nell'ambiente: $(env | grep '^PRM_' | cut -d= -f1 | tr '\n' ' ')"
    note "L1 le modalità read-only devono funzionare anche in questo caso"
else
    ok "L1 nessuna variabile PRM_* nell'ambiente"
fi

echo "=== L2. presidio read-only nel codice ==="
grep -q 'READONLY=1' "$REPO/install.sh" \
    && ok "L2 install.sh definisce READONLY per --verify/--dry-run/--check" \
    || ko "L2 presidio READONLY assente"
if grep -n 'MODE' "$REPO/install.sh" | grep -q 'MODE" != "--verify"'; then
    ok "L2 il trap di rollback esclude --verify"
else
    ko "L2 trap di rollback non esclude --verify"
fi
grep -q 'MODE" != "--rollback"' "$REPO/install.sh" \
    && ok "L2 il trap di rollback esclude --rollback" \
    || ko "L2 trap non esclude --rollback"

echo "=== L3. --verify non modifica nulla ==="
before="$(fingerprint)"
before_svc="$(services_state)"
bash "$REPO/install.sh" --verify >/dev/null 2>&1 || true
after="$(fingerprint)"
after_svc="$(services_state)"
[ "$before" = "$after" ] && ok "L3 --verify: nessun file modificato" \
    || { ko "L3 --verify ha modificato file"; diff <(echo "$before") <(echo "$after") | head -10; }
[ "$before_svc" = "$after_svc" ] && ok "L3 --verify: servizi/porte invariati" \
    || ko "L3 --verify ha cambiato lo stato dei servizi"

echo "=== L4. --dry-run non modifica nulla ==="
before="$(fingerprint)"
bash "$REPO/install.sh" --dry-run >/dev/null 2>&1 || true
after="$(fingerprint)"
[ "$before" = "$after" ] && ok "L4 --dry-run: nessun file modificato" \
    || { ko "L4 --dry-run ha modificato file"; diff <(echo "$before") <(echo "$after") | head -10; }

echo "=== L5. upgrade.sh --check non modifica nulla ==="
before="$(fingerprint)"
bash "$REPO/upgrade.sh" --check >/dev/null 2>&1 || true
after="$(fingerprint)"
[ "$before" = "$after" ] && ok "L5 --check: nessun file modificato" \
    || { ko "L5 --check ha modificato file"; diff <(echo "$before") <(echo "$after") | head -10; }

echo "=== L6. read-only con variabili PRM_* ostili nell'ambiente ==="
# simula l'incidente: variabili che puntano a percorsi sandbox
SAB="$(mktemp -d /var/lib/prm-ro-sab.XXXXXX)"
mkdir -p "$SAB/pm/js" "$SAB/perl/PVE/API2" "$SAB/sd" "$SAB/etc" "$SAB/sysctl"
printf 'SANDBOX-INDEX\n' > "$SAB/pm/index.html.tpl"
printf 'SANDBOX-API2\n'   > "$SAB/perl/PVE/API2.pm"
before_real="$(sha256sum /usr/share/pve-manager/index.html.tpl \
                          /usr/share/perl5/PVE/API2.pm 2>/dev/null | sha256sum)"
before_sab="$(find "$SAB" -type f -exec sha256sum {} + | sort | sha256sum)"

env PRM_PVE_MANAGER_DIR="$SAB/pm" PRM_PVE_PERL_DIR="$SAB/perl/PVE" \
    PRM_SYSTEMD_DIR="$SAB/sd" PRM_SYS_CONF_DIR="$SAB/etc" \
    PRM_SYSCTL_DIR="$SAB/sysctl" PRM_TEST_SKIP_UNITS=1 \
    PRM_TEST_FORCE_VERIFY_FAIL=1 PRM_HOME="$SAB/home" \
    bash "$REPO/install.sh" --verify >/dev/null 2>&1 || true

after_real="$(sha256sum /usr/share/pve-manager/index.html.tpl \
                         /usr/share/perl5/PVE/API2.pm 2>/dev/null | sha256sum)"
after_sab="$(find "$SAB" -type f -exec sha256sum {} + | sort | sha256sum)"
[ "$before_real" = "$after_real" ] \
    && ok "L6 --verify non tocca i file PVE reali" \
    || ko "L6 --verify ha modificato i file PVE reali"
[ "$before_sab" = "$after_sab" ] \
    && ok "L6 --verify non scrive nemmeno nella sandbox" \
    || ko "L6 --verify ha scritto nella sandbox"
[ -e "$SAB/home/VERSION" ] \
    && ko "L6 --verify ha creato un'installazione nella sandbox" \
    || ok "L6 --verify non crea installazioni"

echo "=== L7. --dry-run con variabili ostili ==="
before_sab="$(find "$SAB" -type f -exec sha256sum {} + | sort | sha256sum)"
env PRM_PVE_MANAGER_DIR="$SAB/pm" PRM_PVE_PERL_DIR="$SAB/perl/PVE" \
    PRM_SYSTEMD_DIR="$SAB/sd" PRM_SYS_CONF_DIR="$SAB/etc" \
    PRM_SYSCTL_DIR="$SAB/sysctl" PRM_TEST_SKIP_UNITS=1 \
    PRM_HOME="$SAB/home" PRM_OVERCOMMIT_FILE="$SAB/oc" \
    bash "$REPO/install.sh" --dry-run >/dev/null 2>&1 || true
after_sab="$(find "$SAB" -type f -exec sha256sum {} + | sort | sha256sum)"
[ "$before_sab" = "$after_sab" ] \
    && ok "L7 --dry-run non scrive nella sandbox" \
    || ko "L7 --dry-run ha scritto nella sandbox"
rm -rf "$SAB"

echo "=== L8. pveproxy operativo ==="
systemctl is-active pveproxy >/dev/null 2>&1 \
    && ok "L8 pveproxy attivo" || ko "L8 pveproxy non attivo"
ss -ltn 2>/dev/null | grep -q ':8006 ' \
    && ok "L8 porta 8006 in ascolto" || ko "L8 porta 8006 non in ascolto"

echo "=== L9. i test isolati non toccano i servizi reali ==="
# barriera: con una directory unit non di sistema, systemctl non va usato
grep -q 'MANAGE_SERVICES' "$REPO/install.sh" \
    && ok "L9 install.sh ha la barriera MANAGE_SERVICES" \
    || ko "L9 barriera MANAGE_SERVICES assente in install.sh"
grep -q 'MANAGE_SERVICES' "$REPO/uninstall.sh" \
    && ok "L9 uninstall.sh ha la barriera MANAGE_SERVICES" \
    || ko "L9 barriera MANAGE_SERVICES assente in uninstall.sh"

svc_before="$(systemctl is-active pve-redis-manager.service 2>/dev/null || echo n/d)"
en_before="$(systemctl is-enabled pve-redis-manager.service 2>/dev/null || echo n/d)"
SAB2="$(mktemp -d /var/lib/prm-svc-sab.XXXXXX)"
mkdir -p "$SAB2/units" "$SAB2/etc" "$SAB2/var" "$SAB2/run" "$SAB2/log"
printf 'pve-redis-manager.service (sandbox)\n' > "$SAB2/units/pve-redis-manager.service"
# F-011: anche i path PVE vanno rediretti. Senza PRM_PVE_MANAGER_DIR e
# PRM_PVE_PERL_DIR l'uninstaller userebbe /usr/share/pve-manager e
# /usr/share/perl5/PVE REALI, rimuovendo pve-redis.js e il tag dal tpl del
# nodo in produzione durante un semplice test.
mkdir -p "$SAB2/pm" "$SAB2/perl/PVE"
env PRM_HOME="$SAB2/home" PRM_SYSTEMD_DIR="$SAB2/units" \
    PRM_SYS_CONF_DIR="$SAB2/etc" PRM_DATA_DIR="$SAB2/var" \
    PRM_PVE_MANAGER_DIR="$SAB2/pm" PRM_PVE_PERL_DIR="$SAB2/perl/PVE" \
    PRM_RUN_DIR="$SAB2/run" PRM_LOG_DIR="$SAB2/log" \
    PRM_TEST_SKIP_APT=1 PRM_TEST_SKIP_UNITS=1 PRM_SKIP_PVE_CHECKS=1 \
    bash "$REPO/uninstall.sh" >/dev/null 2>&1 || true
svc_after="$(systemctl is-active pve-redis-manager.service 2>/dev/null || echo n/d)"
en_after="$(systemctl is-enabled pve-redis-manager.service 2>/dev/null || echo n/d)"
[ "$svc_before" = "$svc_after" ] \
    && ok "L9 uninstall in sandbox non ferma il servizio reale ($svc_after)" \
    || ko "L9 uninstall in sandbox ha cambiato lo stato del servizio reale ($svc_before -> $svc_after)"
[ "$en_before" = "$en_after" ] \
    && ok "L9 uninstall in sandbox non disabilita il servizio reale ($en_after)" \
    || ko "L9 uninstall in sandbox ha disabilitato il servizio reale ($en_before -> $en_after)"
rm -rf "$SAB2"

echo ""
echo "=== RISULTATO READ-ONLY: $PASS ok, $FAIL ko ==="
[ "$FAIL" = 0 ]
