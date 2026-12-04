#!/usr/bin/env bash
# ============================================================================
# pve-redis-integration — test E2E dell'installer in AMBIENTE ISOLATO
#
# Deve essere eseguito SOLO in un ambiente di test monouso (container/VM
# Debian 13) predisposto con `--prepare-sim` (superficie PVE simulata,
# vedi sotto). Su un nodo Proxmox reale viene rifiutato.
#
# Uso:
#   bash tests/test-installer-e2e.sh --prepare-sim      # predispone la superficie PVE simulata (idempotente)
#   bash tests/test-installer-e2e.sh --run              # matrice completa T1..T18 + standalone
#   bash tests/test-installer-e2e.sh --verify           # verifiche riutilizzabili (dopo un reboot del container)
#   bash tests/test-installer-e2e.sh --cleanup-instance # rimuove l'istanza di test (fine ciclo)
#
# Superficie PVE simulata (SOLO in questo ambiente di test):
#   - /usr/bin/pveversion : stub con formato identico all'output reale
#   - /usr/bin/pvesh      : stub read-only che risponde []
#   - pveproxy.service    : stub HTTPS su 8006 che serve una pagina con il
#                           tag pve-redis.js quando il file è installato
#   - /usr/share/pve-manager/index.html.tpl e /usr/share/perl5/PVE/API2.pm
#     in forma pristina (stesse ancore dei file reali di PVE 9.3.1)
#   - /etc/pve/local/pve-ssl.{pem,key} autogenerati
#
# Limiti dichiarati: l'autenticazione PVE reale (ticket/token, permessi
# Sys.Audit/Sys.Modify) e il rendering ExtJS della WebUI non possono essere
# esercitati senza un'istanza PVE completa; sono verificati sul nodo di
# sviluppo (vedi rapporto di verifica). Qui si verifica struttura,
# installazione, patch, servizi, CLI, persistenza e disinstallazione.
#
# Sviluppato e mantenuto da bitfawkes.
# ============================================================================

REPO="$(cd "$(dirname "$0")/.." && pwd)"
SIM_DIR="/usr/local/lib/pve-redis-sim"
MARKER="/etc/pve-redis-test-marker"
PRM_HOME="${PRM_HOME:-/opt/pve-redis-manager}"
MANAGER_PORT="${MANAGER_PORT:-8443}"
OMF="${SIM_DIR}/overcommit"
export PRM_OVERCOMMIT_FILE="$OMF"
PASS=0
FAIL=0
LOGD=""

ok()  { PASS=$((PASS + 1)); echo "  [OK]   $1"; }
ko()  { FAIL=$((FAIL + 1)); echo "  [FAIL] $1"; }
note() { echo "  [..]   $1"; }

# ---------------------------------------------------------------------------
# prepare-sim
# ---------------------------------------------------------------------------
prepare_sim() {
    [ "$(id -u)" = 0 ] || { echo "richiesto root"; exit 1; }
    [ -f /usr/bin/pveversion ] && ! grep -q pve-redis-sim /usr/bin/pveversion \
        && { echo "RIFIUTO: /usr/bin/pveversion reale presente (nodo PVE?)"; exit 2; }

    mkdir -p "$SIM_DIR/pristine" /etc/pve/local /usr/share/pve-manager \
             /usr/share/perl5/PVE /etc/pve
    apt-get update -qq >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        redis-server redis-tools python3-venv openssl curl \
        libhttp-message-perl libjson-perl libwww-perl liburi-perl \
        >/dev/null 2>&1 || true
    # file simulato per vm.overcommit_memory (in un container LXC il sysctl
    # reale è globale del kernel e non scrivibile)
    echo 0 > "$SIM_DIR/overcommit"

    # --- stub pveversion (formato identico a quello reale) ---
    cat > /usr/bin/pveversion <<'EOF'
#!/bin/sh
# pve-redis-sim: output nel formato reale di pveversion
echo "pve-manager/9.3.1/4cbab754a7da645d (running kernel: 7.0.14-8-pve)"
EOF
    chmod 0755 /usr/bin/pveversion

    # --- stub pvesh (read-only) ---
    cat > /usr/bin/pvesh <<'EOF'
#!/bin/sh
# pve-redis-sim: risposta read-only per i check dell'installer
echo '[]'
EOF
    chmod 0755 /usr/bin/pvesh

    # --- fixture pristine (stesse ancore dei file reali PVE 9.3.1) ---
    cat > "$SIM_DIR/pristine/index.html.tpl" <<'EOF'
<!DOCTYPE html>
<html>
<head>
    <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
    <link rel="stylesheet" type="text/css" href="/pve2/ext6/theme-crisp/resources/theme-crisp-all.css?ver=7.0.0" />
    <script type="text/javascript" src="/pve2/ext6/locale/locale-en.js?ver=7.0.0"></script>
    <script type="text/javascript">
    if (typeof(PVE) === 'undefined') PVE = {};
</script>
</head>
<body></body>
</html>
EOF
    cat > "$SIM_DIR/pristine/API2.pm" <<'EOF'
package PVE::API2;

use strict;
use warnings;

use PVE::API2::Plugins;

use PVE::API2::Pool;

__PACKAGE__->register_method({
    subclass => "PVE::API2::Plugins",
    path => 'plugins',
});
__PACKAGE__->register_method({
    subclass => "PVE::API2::Pool",
    path => 'pool',
});

1;
EOF

    # --- server HTTPS 8006 (simula pveproxy: la pagina contiene il tag
    #     pve-redis.js solo quando il file è installato) ---
    cat > "$SIM_DIR/serve8006.py" <<'EOF'
#!/usr/bin/env python3
import http.server
import os
import ssl

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        js = "/usr/share/pve-manager/js/pve-redis.js"
        tag = ('<script type="text/javascript" '
               'src="/pve2/js/pve-redis.js?ver=1.1.0"></script>'
               ) if os.path.exists(js) else ""
        body = ("<!DOCTYPE html><html><head>%s</head>"
                "<body>pveproxy-sim</body></html>" % tag).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass

httpd = http.server.HTTPServer(("0.0.0.0", 8006), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/etc/pve/local/pve-ssl.pem",
                    "/etc/pve/local/pve-ssl.key")
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
EOF
    chmod 0755 "$SIM_DIR/serve8006.py"

    # --- certificato PVE simulato (per uvicorn del manager e per 8006) ---
    openssl req -x509 -newkey rsa:2048 -days 30 -nodes \
        -keyout /etc/pve/local/pve-ssl.key \
        -out /etc/pve/local/pve-ssl.pem \
        -subj "/CN=pve-redis-sim" >/dev/null 2>&1

    # --- unit pveproxy simulata ---
    cat > /etc/systemd/system/pveproxy.service <<EOF
[Unit]
Description=pveproxy (simulato per test pve-redis)
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $SIM_DIR/serve8006.py
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now pveproxy >/dev/null 2>&1 || true

    touch "$MARKER"
    echo "[pve-redis-sim] superficie PVE simulata predisposta ($SIM_DIR)"
}

require_sim() {
    [ -f "$MARKER" ] || {
        echo "RIFIUTO: eseguire prima --prepare-sim in un ambiente di test"
        echo "monouso (container/VM Debian 13). Non eseguire su nodi PVE reali."
        exit 2
    }
}

# ---------------------------------------------------------------------------
# reset completo dell'ambiente (solo ambienti di test)
# ---------------------------------------------------------------------------
reset_env() {
    note "reset ambiente di test"
    systemctl disable --now pve-redis-manager.service \
        pve-redis-ui.path pve-redis-ui.service \
        pve-redis-cert.path pve-redis-cert.service \
        pve-redis-api2.path pve-redis-api2.service 2>/dev/null || true
    systemctl stop pve-redis-manager.service 2>/dev/null || true
    rm -f /etc/systemd/system/pve-redis-manager.service \
        /etc/systemd/system/pve-redis-ui.path \
        /etc/systemd/system/pve-redis-ui.service \
        /etc/systemd/system/pve-redis-cert.path \
        /etc/systemd/system/pve-redis-cert.service \
        /etc/systemd/system/pve-redis-api2.path \
        /etc/systemd/system/pve-redis-api2.service
    rm -rf "$PRM_HOME"
    rm -rf /etc/pve-redis
    rm -f /etc/tmpfiles.d/pve-redis.conf
    rm -f /usr/share/pve-manager/js/pve-redis.js \
        /usr/share/perl5/PVE/API2/Redis.pm \
        /etc/sysctl.d/99-redis-overcommit.conf \
        /etc/pve-redis/sysctl-overcommit.prev
    echo 0 > "$OMF"
    cp -a "$SIM_DIR/pristine/index.html.tpl" /usr/share/pve-manager/index.html.tpl
    cp -a "$SIM_DIR/pristine/API2.pm" /usr/share/perl5/PVE/API2.pm
    systemctl daemon-reload
    # riavvia la superficie pveproxy simulata (reset start-limit incluso)
    systemctl reset-failed pveproxy 2>/dev/null || true
    systemctl restart pveproxy 2>/dev/null || true
}

reset_test_instance() {
    note "rimozione istanza di test residua"
    systemctl disable --now pveredis-e2e-redis.service 2>/dev/null || true
    systemctl stop pveredis-e2e-redis.service 2>/dev/null || true
    rm -f /etc/systemd/system/pveredis-e2e-redis.service
    rm -rf /etc/pve-redis/e2e-redis /var/lib/pve-redis/e2e-redis \
        /run/pve-redis/e2e-redis* /var/log/pve-redis/e2e-redis.log
    rm -f /etc/tmpfiles.d/pve-redis.conf
    userdel -r rds-e2e-redis 2>/dev/null || true
    groupdel redismgr 2>/dev/null || true
    systemctl daemon-reload
}

# ---------------------------------------------------------------------------
# --verify: verifiche riutilizzabili (usate anche dopo reboot)
# ---------------------------------------------------------------------------
run_verify() {
    note "--- verifiche di stato ---"
    systemctl is-active pve-redis-manager.service >/dev/null 2>&1 \
        && ok "manager attivo" || ko "manager attivo"
    for u in pve-redis-ui.path pve-redis-cert.path pve-redis-api2.path; do
        systemctl is-active "$u" >/dev/null 2>&1 \
            && ok "$u attivo" || ko "$u attivo"
    done
    code=$(curl -sk -o /dev/null -w '%{http_code}' \
        "https://127.0.0.1:$MANAGER_PORT/api/v1/auth/check" 2>/dev/null || echo 000)
    [ "$code" = "401" ] && ok "API loopback -> 401 senza auth" \
        || ko "API loopback -> $code (atteso 401)"
    [ "$(cat "$OMF" 2>/dev/null)" = "1" ] \
        && ok "vm.overcommit_memory = 1" || ko "vm.overcommit_memory != 1"
    grep -q 'pve-redis.js' /usr/share/pve-manager/index.html.tpl \
        && ok "index.html.tpl contiene il tag pve-redis.js" \
        || ko "index.html.tpl senza tag"
    [ -f /usr/share/pve-manager/js/pve-redis.js ] \
        && ok "pve-redis.js installato" || ko "pve-redis.js mancante"
    [ -f /usr/share/perl5/PVE/API2/Redis.pm ] \
        && ok "Redis.pm installato" || ko "Redis.pm mancante"
    if [ -f /etc/systemd/system/pveredis-e2e-redis.service ]; then
        systemctl is-active pveredis-e2e-redis.service >/dev/null 2>&1 \
            && ok "istanza e2e-redis attiva dopo il riavvio" \
            || ko "istanza e2e-redis non attiva dopo il riavvio"
        RPW=$(grep -oP '^requirepass \K\S+' /etc/pve-redis/e2e-redis/redis.conf 2>/dev/null || true)
        out=$(REDISCLI_AUTH="$RPW" redis-cli -p 6399 PING 2>&1 || true)
        [ "$out" = "PONG" ] && ok "istanza e2e-redis PONG dopo il riavvio" \
            || ko "istanza e2e-redis PONG: $out"
    fi
    grep -q '/run/pve-redis' /etc/tmpfiles.d/pve-redis.conf 2>/dev/null \
        && ok "tmpfiles.d/pve-redis.conf presente" \
        || ko "tmpfiles.d/pve-redis.conf assente"
}

# ---------------------------------------------------------------------------
# --run: matrice completa
# ---------------------------------------------------------------------------
run_matrix() {
    require_sim
    reset_env
    reset_test_instance
    LOGD="$(mktemp -d)"
    VPAY="$(cat "$REPO/payload/VERSION")"

    note "--- T1: installazione pulita (caso A) ---"
    if bash "$REPO/install.sh" > "$LOGD/t1.log" 2>&1; then
        ok "T1 install.sh exit 0"
    else
        ko "T1 install.sh fallita (vedi $LOGD/t1.log)"
        tail -20 "$LOGD/t1.log"
    fi
    [ "$(cat "$PRM_HOME/VERSION" 2>/dev/null)" = "$VPAY" ] \
        && ok "T1 VERSION = $VPAY" || ko "T1 VERSION errata"
    systemctl is-active pve-redis-manager.service >/dev/null 2>&1 \
        && ok "T1 manager attivo" || ko "T1 manager non attivo"
    for u in pve-redis-ui.path pve-redis-cert.path pve-redis-api2.path; do
        systemctl is-active "$u" >/dev/null 2>&1 || ko "T1 $u non attivo"
    done
    systemctl is-active pve-redis-ui.path >/dev/null 2>&1 && \
    systemctl is-active pve-redis-cert.path >/dev/null 2>&1 && \
    systemctl is-active pve-redis-api2.path >/dev/null 2>&1 \
        && ok "T1 path unit attive" || true
    code=$(curl -sk -o /dev/null -w '%{http_code}' \
        "https://127.0.0.1:$MANAGER_PORT/api/v1/auth/check" 2>/dev/null || echo 000)
    [ "$code" = "401" ] && ok "T1 API 401" || ko "T1 API $code"
    if ss -ltn 2>/dev/null | grep -qE "127\.0\.0\.1:$MANAGER_PORT "; then
        ok "T1 porta $MANAGER_PORT su 127.0.0.1"
    else
        ko "T1 porta $MANAGER_PORT non in ascolto"
    fi
    ss -ltn 2>/dev/null | grep -qE "(0\.0\.0\.0|\*):$MANAGER_PORT " \
        && ko "T1 porta $MANAGER_PORT esposta su 0.0.0.0" \
        || ok "T1 porta $MANAGER_PORT NON esposta su 0.0.0.0"
    [ -f "$PRM_HOME/etc/secret.key" ] && [ "$(stat -c %a "$PRM_HOME/etc/secret.key")" = "600" ] \
        && ok "T1 secret.key 0600" || ko "T1 secret.key"
    [ -f /etc/pve-redis/proxy.secret ] \
        && [ "$(stat -c %a /etc/pve-redis/proxy.secret)" = "640" ] \
        && [ "$(stat -c %G /etc/pve-redis/proxy.secret)" = "www-data" ] \
        && ok "T1 proxy.secret 0640 root:www-data" || ko "T1 proxy.secret"
    [ -f "$PRM_HOME/var/install-report.txt" ] \
        && ok "T1 report generato" || ko "T1 report assente"
    [ "$(cat "$OMF" 2>/dev/null)" = "1" ] \
        && [ -f /etc/sysctl.d/99-redis-overcommit.conf ] \
        && [ -f /etc/pve-redis/sysctl-overcommit.prev ] \
        && ok "T1 sysctl overcommit attivo con stato" || ko "T1 sysctl overcommit"
    grep -q "pve-redis.js?ver=$VPAY" /usr/share/pve-manager/index.html.tpl \
        && ok "T1 tag GUI ver=$VPAY" || ko "T1 tag GUI"
    grep -q 'use PVE::API2::Redis;' /usr/share/perl5/PVE/API2.pm \
        && ok "T1 route API2 registrata" || ko "T1 route API2"
    curl -sk "https://127.0.0.1:8006/" 2>/dev/null | grep -q 'pve-redis.js' \
        && ok "T1 WebUI su 8006 -> tag presente" || ko "T1 WebUI su 8006"

    note "--- T2: installazione ripetuta (caso C: nessuna modifica) ---"
    before_store=$(find "$PRM_HOME/var" -type f -exec sha256sum {} + 2>/dev/null | sort | sha256sum)
    if bash "$REPO/install.sh" > "$LOGD/t2.log" 2>&1; then
        ok "T2 install.sh exit 0"
    else
        ko "T2 install.sh fallita"; tail -20 "$LOGD/t2.log"
    fi
    grep -q "stato rilevato: current" "$LOGD/t2.log" \
        && ok "T2 caso rilevato: current" || ko "T2 caso non rilevato"
    grep -q "solo verifica di integrità" "$LOGD/t2.log" \
        && ok "T2 solo verifica (nessuna modifica)" || ko "T2 percorso errato"
    after_store=$(find "$PRM_HOME/var" -type f -exec sha256sum {} + 2>/dev/null | sort | sha256sum)
    [ "$before_store" = "$after_store" ] \
        && ok "T2 var/ invariato" || ko "T2 var/ modificato"

    note "--- T6/T12: funzionalità operative (istanza, ACL, backup) ---"
    if "$PRM_HOME/bin/prm" instance create e2e-redis --port 6399 > "$LOGD/t6-create.log" 2>&1; then
        ok "T6 creazione istanza e2e-redis"
    else
        ko "T6 creazione istanza"; cat "$LOGD/t6-create.log"
    fi
    sleep 2
    systemctl is-active pveredis-e2e-redis.service >/dev/null 2>&1 \
        && ok "T6 unit pveredis-e2e-redis attiva" || ko "T6 unit istanza"
    out=$(redis-cli -p 6399 PING 2>&1 || true)
    echo "$out" | grep -qi "NOAUTH" && ok "T8 PING senza credenziali -> NOAUTH" \
        || ko "T8 PING senza credenziali -> $out"
    RPW=$(grep -oP '^requirepass \K\S+' /etc/pve-redis/e2e-redis/redis.conf 2>/dev/null || true)
    [ -n "$RPW" ] && ok "T8 requirepass configurato" || ko "T8 requirepass assente"
    out=$(REDISCLI_AUTH="$RPW" redis-cli -p 6399 PING 2>&1 || true)
    [ "$out" = "PONG" ] && ok "T8 PING autenticato -> PONG" \
        || ko "T8 PING autenticato -> $out"
    "$PRM_HOME/bin/prm" instance list > "$LOGD/t6-list.log" 2>&1 \
        && grep -q e2e-redis "$LOGD/t6-list.log" \
        && ok "T12 prm instance list" || { ko "T12 prm instance list"; cat "$LOGD/t6-list.log"; }
    "$PRM_HOME/bin/prm" system > "$LOGD/t12-system.log" 2>&1 \
        && grep -q redis-server "$LOGD/t12-system.log" \
        && ok "T12 prm system (binari trovati)" || ko "T12 prm system"
    if "$PRM_HOME/bin/prm" backup create e2e-redis > "$LOGD/t12-backup.log" 2>&1; then
        ok "T12 backup creato"
    else
        ko "T12 backup"; cat "$LOGD/t12-backup.log"
    fi
    grep -q '/run/pve-redis/e2e-redis' /etc/tmpfiles.d/pve-redis.conf 2>/dev/null \
        && ok "T12 tmpfiles.d contiene l'istanza (persistenza /run)" \
        || ko "T12 tmpfiles.d senza istanza"

    note "--- T3: aggiornamento dalla versione precedente (caso B) ---"
    if [ ! -d "$PRM_HOME" ]; then
        ko "T3 precondizione mancante (installazione assente)"
    else
    SK_HASH=$(sha256sum "$PRM_HOME/etc/secret.key" | cut -d' ' -f1)
    PS_HASH=$(sha256sum /etc/pve-redis/proxy.secret | cut -d' ' -f1)
    echo "marker-utente" > "$PRM_HOME/var/custom-marker"
    echo "1.0.2" > "$PRM_HOME/VERSION"
    rm -f "$PRM_HOME/share/patches/patch-api2.pm.py"
    if bash "$REPO/install.sh" > "$LOGD/t3.log" 2>&1; then
        ok "T3 upgrade exit 0"
    else
        ko "T3 upgrade fallita"; tail -20 "$LOGD/t3.log"
    fi
    grep -q "stato rilevato: upgrade" "$LOGD/t3.log" \
        && ok "T3 caso rilevato: upgrade" || ko "T3 caso non rilevato"
    [ "$(cat "$PRM_HOME/VERSION")" = "$VPAY" ] \
        && ok "T3 VERSION aggiornata a $VPAY" || ko "T3 VERSION"
    [ "$(sha256sum "$PRM_HOME/etc/secret.key" | cut -d' ' -f1)" = "$SK_HASH" ] \
        && ok "T3 secret.key conservato" || ko "T3 secret.key modificato"
    [ "$(sha256sum /etc/pve-redis/proxy.secret | cut -d' ' -f1)" = "$PS_HASH" ] \
        && ok "T3 proxy.secret conservato" || ko "T3 proxy.secret modificato"
    [ "$(cat "$PRM_HOME/var/custom-marker")" = "marker-utente" ] \
        && ok "T3 dati utente in var/ conservati" || ko "T3 dati utente persi"
    [ -f "$PRM_HOME/share/patches/patch-api2.pm.py" ] \
        && ok "T3 file mancante ripristinato (repair)" || ko "T3 file non ripristinato"
    grep -q "pve-redis.js?ver=$VPAY" /usr/share/pve-manager/index.html.tpl \
        && ok "T3 tag GUI aggiornato" || ko "T3 tag GUI"
    systemctl is-active pveredis-e2e-redis.service >/dev/null 2>&1 \
        && ok "T3 istanza ancora attiva durante l'upgrade" \
        || ko "T3 istanza fermata dall'upgrade"
    fi  # fine blocco T3

    note "--- T4: checksum corrotto -> interruzione senza modifiche ---"
    rm -rf /tmp/repo-tampered
    cp -a "$REPO" /tmp/repo-tampered
    echo "# tampered" >> /tmp/repo-tampered/payload/backend/prm/api.py
    before_unit=$(sha256sum /etc/systemd/system/pve-redis-manager.service | cut -d' ' -f1)
    bash /tmp/repo-tampered/install.sh > "$LOGD/t4.log" 2>&1 && rc4=0 || rc4=$?
    [ "$rc4" -ne 0 ] && ok "T4 install con checksum corrotto -> exit $rc4" \
        || ko "T4 install accettata nonostante checksum corrotto"
    grep -qi "checksum" "$LOGD/t4.log" \
        && ok "T4 errore checksum segnalato" || ko "T4 errore non segnalato"
    after_unit=$(sha256sum /etc/systemd/system/pve-redis-manager.service | cut -d' ' -f1)
    [ "$before_unit" = "$after_unit" ] \
        && ok "T4 unit esistenti non modificate" || ko "T4 unit modificate"
    systemctl is-active pve-redis-manager.service >/dev/null 2>&1 \
        && ok "T4 installazione esistente ancora attiva" \
        || ko "T4 installazione esistente compromessa"

    note "--- T13: persistenza (restart/stop/start del manager) ---"
    systemctl restart pve-redis-manager.service && sleep 2
    systemctl is-active pve-redis-manager.service >/dev/null 2>&1 \
        && ok "T13 manager attivo dopo restart" || ko "T13 manager dopo restart"
    systemctl stop pve-redis-manager.service && systemctl start pve-redis-manager.service && sleep 2
    systemctl is-active pve-redis-manager.service >/dev/null 2>&1 \
        && ok "T13 manager attivo dopo stop/start" || ko "T13 manager dopo stop/start"
    code=$(curl -sk -o /dev/null -w '%{http_code}' \
        "https://127.0.0.1:$MANAGER_PORT/api/v1/auth/check" 2>/dev/null || echo 000)
    [ "$code" = "401" ] && ok "T13 API attiva dopo i cicli" || ko "T13 API $code"

    note "--- T15/T16/T17/T18: disinstallazione (dati conservati) ---"
    bash "$REPO/uninstall.sh" > "$LOGD/t15.log" 2>&1 \
        && ok "T15 uninstall exit 0" || ko "T15 uninstall fallita"
    [ ! -f /etc/systemd/system/pve-redis-manager.service ] \
        && [ ! -f /etc/systemd/system/pve-redis-ui.path ] \
        && [ ! -f /etc/systemd/system/pve-redis-api2.path ] \
        && ok "T15 unit rimosse" || ko "T15 unit residue"
    [ ! -f /usr/share/pve-manager/js/pve-redis.js ] \
        && [ ! -f /usr/share/perl5/PVE/API2/Redis.pm ] \
        && ok "T15 file PVE rimossi" || ko "T15 file PVE residui"
    [ ! -f /etc/pve-redis/proxy.secret ] \
        && ok "T15 proxy.secret rimosso" || ko "T15 proxy.secret residuo"
    # l'istanza è ancora presente: la voce tmpfiles viene conservata finché
    # l'istanza esiste (l'uninstaller non tocca le istanze)
    grep -q '/run/pve-redis/e2e-redis' /etc/tmpfiles.d/pve-redis.conf 2>/dev/null \
        && ok "T17 voce tmpfiles dell'istanza conservata" \
        || ko "T17 voce tmpfiles persa"
    cmp -s "$SIM_DIR/pristine/index.html.tpl" /usr/share/pve-manager/index.html.tpl \
        && ok "T16 index.html.tpl ripristinato all'originale" \
        || ko "T16 index.html.tpl diverso dall'originale"
    cmp -s "$SIM_DIR/pristine/API2.pm" /usr/share/perl5/PVE/API2.pm \
        && ok "T16 API2.pm ripristinato all'originale" \
        || ko "T16 API2.pm diverso dall'originale"
    [ "$(cat "$OMF" 2>/dev/null)" = "0" ] \
        && [ ! -f /etc/sysctl.d/99-redis-overcommit.conf ] \
        && [ ! -f /etc/pve-redis/sysctl-overcommit.prev ] \
        && ok "T16 vm.overcommit_memory ripristinato a 0" \
        || ko "T16 overcommit non ripristinato"
    [ -d /etc/pve-redis/e2e-redis ] \
        && [ -d /var/lib/pve-redis/e2e-redis ] \
        && ok "T17 dati istanza conservati (/etc, /var/lib)" \
        || ko "T17 dati istanza rimossi"
    [ -f /etc/systemd/system/pveredis-e2e-redis.service ] \
        && ok "T17 unit istanza conservata" || ko "T17 unit istanza rimossa"
    systemctl is-active pveredis-e2e-redis.service >/dev/null 2>&1 \
        && ok "T17 istanza ancora in esecuzione" || ko "T17 istanza fermata"
    RPW=$(grep -oP '^requirepass \K\S+' /etc/pve-redis/e2e-redis/redis.conf 2>/dev/null || true)
    out=$(REDISCLI_AUTH="$RPW" redis-cli -p 6399 PING 2>&1 || true)
    [ "$out" = "PONG" ] && ok "T17 PONG ancora funzionante" || ko "T17 PONG: $out"
    [ -d "$PRM_HOME" ] && ok "T18 PRM_HOME conservato (senza --purge)" \
        || ko "T18 PRM_HOME rimosso senza --purge"
    ls /etc/systemd/system/pve-redis-* >/dev/null 2>&1 \
        && ko "T18 unit pve-redis-* residue" \
        || ok "T18 nessuna unit pve-redis-* residua"
    ss -ltn 2>/dev/null | grep -qE ":$MANAGER_PORT " \
        && ko "T18 porta $MANAGER_PORT ancora in ascolto" \
        || ok "T18 porta $MANAGER_PORT libera"

    note "--- T15b: uninstall --purge ---"
    bash "$REPO/uninstall.sh" --purge > "$LOGD/t15b.log" 2>&1 \
        && ok "T15b purge exit 0" || ko "T15b purge fallita"
    [ ! -d "$PRM_HOME" ] && ok "T18 PRM_HOME rimosso con --purge" \
        || ko "T18 PRM_HOME ancora presente dopo purge"
    [ -d /etc/pve-redis/e2e-redis ] \
        && ok "T17 dati istanza conservati anche dopo purge" \
        || ko "T17 dati istanza rimossi dal purge"

    note "--- T-standalone: modalità curl|bash (download + install) ---"
    SRV="$(mktemp -d)"
    mkdir -p "$SRV/Proxmox-Redis-Integration-main" "$SRV/refs/heads"
    cp -a "$REPO/." "$SRV/Proxmox-Redis-Integration-main/"
    tar -czf "$SRV/refs/heads/main.tar.gz" -C "$SRV" \
        Proxmox-Redis-Integration-main
    rm -rf "$SRV/Proxmox-Redis-Integration-main"
    ( cd "$SRV" && python3 -m http.server 8080 >/dev/null 2>&1 ) &
    SRVPID=$!
    sleep 1
    mkdir -p /tmp/standalone-run
    cp "$REPO/install.sh" /tmp/standalone-run/install.sh
    if PRM_HOME="$PRM_HOME" \
       PRM_REPO_URL="http://127.0.0.1:8080/refs/heads" \
       PRM_BRANCH="main" \
       bash /tmp/standalone-run/install.sh > "$LOGD/tstd.log" 2>&1; then
        ok "T-standalone install exit 0"
    else
        ko "T-standalone fallita"; tail -20 "$LOGD/tstd.log"
    fi
    kill "$SRVPID" 2>/dev/null || true
    [ "$(cat "$PRM_HOME/VERSION" 2>/dev/null)" = "$VPAY" ] \
        && ok "T-standalone VERSION corretta" || ko "T-standalone VERSION"
    systemctl is-active pve-redis-manager.service >/dev/null 2>&1 \
        && ok "T-standalone manager attivo" || ko "T-standalone manager"

    note "--- upgrade.sh --check ---"
    bash "$REPO/upgrade.sh" --check > "$LOGD/tcheck.log" 2>&1 \
        && ok "upgrade --check exit 0 (versioni uguali)" \
        || { ko "upgrade --check"; cat "$LOGD/tcheck.log"; }

    note "--- pulizia finale ---"
    bash "$REPO/uninstall.sh" >/dev/null 2>&1 || true
    bash "$REPO/uninstall.sh" --purge >/dev/null 2>&1 || true
    reset_test_instance
    reset_env

    echo ""
    echo "=== E2E installer: $PASS ok, $FAIL ko (log in $LOGD) ==="
    [ "$FAIL" = 0 ]
}

# ---------------------------------------------------------------------------
case "${1:-}" in
    --prepare-sim) prepare_sim ;;
    --run) run_matrix ;;
    --verify)
        require_sim
        run_verify
        echo "=== verify: $PASS ok, $FAIL ko ==="
        [ "$FAIL" = 0 ]
        ;;
    --cleanup-instance)
        require_sim
        reset_test_instance
        ;;
    *)
        echo "uso: $0 [--prepare-sim|--run|--verify|--cleanup-instance]" >&2
        exit 2
        ;;
esac
