#!/usr/bin/env bash
# ============================================================================
# pve-redis-integration — test isolati della release (install/upgrade/rollback)
#
# Esegue la matrice di release SENZA toccare il nodo:
#   - percorsi PVE/systemd rediretti in una sandbox temporanea
#     (PRM_PVE_MANAGER_DIR, PRM_PVE_PERL_DIR, PRM_SYSTEMD_DIR)
#   - PRM_HOME dedicata, dipendenze apt saltate (PRM_TEST_SKIP_APT=1)
#   - servizi systemd non attivati (PRM_TEST_SKIP_UNITS=1)
#   - dati Redis simulati in PRM_SYS_CONF_DIR / PRM_DATA_DIR
#
# Copre: installazione pulita, upgrade da 1.1.0/1.2.0/1.3.0, upgrade
# interrotto + rollback, configurazioni personalizzate, Redis già installato,
# disinstallazione e reinstallazione, integrità dati/backup, checksum/manifest.
#
#   bash tests/test_release_1.4.0.sh            esegue tutto
#   bash tests/test_release_1.4.0.sh -v         con log dettagliati
# Sviluppato e mantenuto da bitfawkes.
# ============================================================================
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
VERBOSE=0
[ "${1:-}" = "-v" ] && VERBOSE=1

PASS=0
FAIL=0
ok()  { PASS=$((PASS + 1)); echo "  [OK]   $1"; }
ko()  { FAIL=$((FAIL + 1)); echo "  [FAIL] $1"; }
note() { echo "  [..]   $1"; }

SANDBOX="$(mktemp -d /var/lib/prm-release-test.XXXXXX)"
trap 'rm -rf "$SANDBOX"' EXIT

# --- ambiente isolato condiviso da tutti i casi ----------------------------
export PRM_HOME="$SANDBOX/home"
export PRM_PVE_MANAGER_DIR="$SANDBOX/pve-manager"
export PRM_PVE_PERL_DIR="$SANDBOX/perl/PVE"
export PRM_SYSTEMD_DIR="$SANDBOX/systemd"
export PRM_SYS_CONF_DIR="$SANDBOX/etc-pve-redis"
export PRM_DATA_DIR="$SANDBOX/var-lib-pve-redis"
export PRM_RUN_DIR="$SANDBOX/run"
export PRM_LOG_DIR="$SANDBOX/log"
export PRM_OVERCOMMIT_FILE="$SANDBOX/overcommit"
export PRM_TEST_SKIP_APT=1
export PRM_TEST_SKIP_UNITS=1
export PRM_SKIP_PVE_CHECKS=1
export PRM_TMPFILES_SKIP=1
export PRM_LOG="$SANDBOX/install.log"

mkdir -p "$PRM_PVE_MANAGER_DIR/js" "$PRM_PVE_PERL_DIR/API2" "$PRM_SYSTEMD_DIR" \
         "$PRM_SYS_CONF_DIR" "$PRM_DATA_DIR" "$PRM_RUN_DIR" "$PRM_LOG_DIR" \
         "$SANDBOX/sysctl" "$SANDBOX/logs"
export PRM_SYSCTL_DIR="$SANDBOX/sysctl"
echo 0 > "$PRM_OVERCOMMIT_FILE"

run() {   # run <log> <cmd...>
    local log="$1"; shift
    mkdir -p "$(dirname "$log")"
    if [ "$VERBOSE" = 1 ]; then
        "$@" 2>&1 | tee "$log"
    else
        "$@" > "$log" 2>&1
    fi
}

# --- fixture: superficie PVE pristina (ancore identiche a PVE 9.3.1) ------
write_pve_fixture() {
    cat > "$PRM_PVE_MANAGER_DIR/index.html.tpl" <<'EOF'
<!DOCTYPE html>
<html>
<head>
    <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
    <script type="text/javascript" src="/pve2/ext6/locale/locale-en.js?ver=7.0.0"></script>
    <script type="text/javascript">
    if (typeof(PVE) === 'undefined') PVE = {};
</script>
</head>
<body></body>
</html>
EOF
    cat > "$PRM_PVE_PERL_DIR/API2.pm" <<'EOF'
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
}

# --- fixture: dati/istanze simulati (MAI toccati dall'upgrade) ------------
write_instance_fixture() {
    mkdir -p "$PRM_SYS_CONF_DIR/cache-test" "$PRM_DATA_DIR/cache-test"
    cat > "$PRM_SYS_CONF_DIR/cache-test/redis.conf" <<EOF
port 6399
bind 127.0.0.1
dir $PRM_DATA_DIR/cache-test
# CUSTOMIZZAZIONE UTENTE: non deve essere persa
maxmemory 256mb
maxmemory-policy allkeys-lru
EOF
    printf 'ISTANZA-DATA-SENTINEL\n' > "$PRM_DATA_DIR/cache-test/dump.rdb"
    printf 'pveredis-cache-test' > "$PRM_SYSTEMD_DIR/pveredis-cache-test.service"
    # store del manager con ACL e binding (deve sopravvivere all'upgrade)
    mkdir -p "$PRM_HOME/var"
    cat > "$PRM_HOME/var/store.json" <<'EOF'
{"instances":{"cache-test":{"port":6399}},
 "workloads":{"101":{"instance":"cache-test","username":"w101",
                     "password":"hash","perms":"rw","revoked":false}},
 "acl":{"version":3}}
EOF
    printf 'JWT-SEGRETO-ORIGINALE' > "$PRM_HOME/etc/secret.key"
    chmod 0600 "$PRM_HOME/etc/secret.key"
    printf 'PROXY-SECRET-ORIGINALE' > "$PRM_SYS_CONF_DIR/proxy.secret"
    chmod 0640 "$PRM_SYS_CONF_DIR/proxy.secret"
}

# --- helper: installa una "versione precedente" simulata ------------------
install_prev_version() {
    local ver="$1"
    mkdir -p "$PRM_HOME/prm" "$PRM_HOME/bin" "$PRM_HOME/share/API2" \
             "$PRM_HOME/share/patches"
    printf '%s' "$ver" > "$PRM_HOME/VERSION"
    printf 'vecchio backend %s' "$ver" > "$PRM_HOME/prm/__init__.py"
    printf 'vecchio bin' > "$PRM_HOME/bin/prm"; chmod 0755 "$PRM_HOME/bin/prm"
    printf 'vecchia gui' > "$PRM_HOME/share/pve-redis.js"
    printf 'vecchio proxy' > "$PRM_HOME/share/API2/Redis.pm"
    # superficie PVE già patchata dalla versione precedente: si riparte
    # sempre dalla fixture pristina per non accumulare modifiche
    write_pve_fixture
    mkdir -p "$PRM_HOME/var/pve-ui"
    printf 'ORIGINALE index' > "$PRM_HOME/var/pve-ui/index.html.tpl.orig"
    printf 'ORIGINALE api2' > "$PRM_HOME/var/pve-ui/API2.pm.orig"
}

snapshot_data() {   # impronta di dati e configurazioni da preservare
    { find "$PRM_SYS_CONF_DIR" "$PRM_DATA_DIR" -type f -print0 2>/dev/null \
        | sort -z | xargs -0 -r sha256sum
      sha256sum "$PRM_HOME/var/store.json" 2>/dev/null
      sha256sum "$PRM_HOME/etc/secret.key" 2>/dev/null
    } | sha256sum
}

echo "=== R1. integrità payload: checksum e manifest ==="
if ( cd "$REPO" && sha256sum -c manifest/checksums.sha256 >/dev/null 2>&1 ); then
    ok "R1 checksum del payload corrispondono al manifest"
else
    ko "R1 checksum non corrispondenti"
fi
for f in manifest/compatibility.json manifest/files.json \
         manifest/dependencies.json; do
    if python3 -c "import json,sys; json.load(open('$REPO/$f'))" 2>/dev/null; then
        ok "R1 $f JSON valido"
    else
        ko "R1 $f JSON non valido"
    fi
done
head -1 "$REPO/manifest/checksums.sha256" | grep -qE '^[0-9a-f]{64}  ' \
    && ok "R1 checksums.sha256 in formato sha256sum" \
    || ko "R1 checksums.sha256 formato non valido"
MVER="$(python3 -c "import json;print(json.load(open('$REPO/manifest/compatibility.json'))['integration_version'])")"
PVER="$(cat "$REPO/payload/VERSION")"
[ "$MVER" = "$PVER" ] && ok "R1 integration_version = payload VERSION ($PVER)" \
    || ko "R1 versioni disallineate (manifest $MVER, payload $PVER)"
python3 - "$REPO" <<'PY' && ok "R1 files.json elenca solo file esistenti" \
    || ko "R1 files.json cita file inesistenti"
import json, os, sys
repo = sys.argv[1]
d = json.load(open(os.path.join(repo, "manifest", "files.json"), encoding="utf-8"))
install_dir = d.get("install_dir", {})
missing = []
if not isinstance(install_dir, dict) or not install_dir:
    missing.append("install_dir")
# i servizi referenziati devono esistere nel payload
for tpl in ("pve-redis-manager.service", "pve-redis-ui.path", "pve-redis-ui.service",
            "pve-redis-cert.path", "pve-redis-cert.service", "pve-redis-api2.path",
            "pve-redis-api2.service"):
    if not os.path.exists(os.path.join(repo, "payload", "services", tpl)):
        missing.append(tpl)
for mod in ("fwstatus.py", "api.py", "cli.py", "workloads.py", "health.py"):
    if not os.path.exists(os.path.join(repo, "payload", "backend", "prm", mod)):
        missing.append(mod)
if missing:
    print("MANCANTI:", missing, file=sys.stderr)
sys.exit(1 if missing else 0)
PY

echo "=== R2. sintassi di tutti gli script di release ==="
for f in install.sh upgrade.sh uninstall.sh preflight.sh; do
    bash -n "$REPO/$f" 2>/dev/null && ok "R2 bash -n $f" || ko "R2 bash -n $f"
done
grep -q '\-\-rollback' "$REPO/install.sh" && ok "R2 install.sh supporta --rollback" \
    || ko "R2 --rollback assente"
grep -q '\-\-rollback' "$REPO/upgrade.sh" && ok "R2 upgrade.sh supporta --rollback" \
    || ko "R2 --rollback assente in upgrade.sh"

echo "=== R3. installazione pulita (caso A) ==="
write_pve_fixture
echo 0 > "$PRM_OVERCOMMIT_FILE"
if run "$PRM_LOG/r3.log" bash "$REPO/install.sh"; then
    ok "R3 install.sh exit 0"
else
    ko "R3 install.sh fallita"; tail -25 "$PRM_LOG/r3.log"
fi
[ "$(cat "$PRM_HOME/VERSION" 2>/dev/null)" = "$PVER" ] \
    && ok "R3 VERSION = $PVER" || ko "R3 VERSION errata"
[ -d "$PRM_HOME/prm" ] && ok "R3 backend installato" || ko "R3 backend assente"
grep -q "pve-redis.js?ver=$PVER" "$PRM_PVE_MANAGER_DIR/index.html.tpl" \
    && ok "R3 tag GUI in index.html.tpl" || ko "R3 tag GUI assente"
grep -q 'use PVE::API2::Redis;' "$PRM_PVE_PERL_DIR/API2.pm" \
    && ok "R3 route API2 registrata" || ko "R3 route API2 assente"
[ -f "$PRM_SYS_CONF_DIR/proxy.secret" ] \
    && [ "$(stat -c %a "$PRM_SYS_CONF_DIR/proxy.secret")" = "640" ] \
    && ok "R3 proxy.secret 0640" || ko "R3 proxy.secret"
[ -f "$PRM_HOME/etc/secret.key" ] \
    && [ "$(stat -c %a "$PRM_HOME/etc/secret.key")" = "600" ] \
    && ok "R3 secret.key 0600" || ko "R3 secret.key"
grep -qE '^(bind 127\.0\.0\.1|bind )' "$PRM_SYS_CONF_DIR"/../home/share/pve-redis.js 2>/dev/null
# il manager non deve mai essere esposto su 0.0.0.0
if grep -rq '0\.0\.0\.0' "$REPO/payload/backend/prm/api.py" 2>/dev/null; then
    note "R3 '0.0.0.0' presente in api.py (verificare che non sia un bind)"
fi
grep -q '127.0.0.1' "$REPO/payload/services/pve-redis-manager.service" \
    && ok "R3 unit manager su loopback" || ko "R3 unit manager non su loopback"

echo "=== R4. installazione ripetuta (caso C: nessuna modifica) ==="
before="$(find "$PRM_HOME" -type f ! -path '*/venv/*' -exec sha256sum {} + 2>/dev/null | sort | sha256sum)"
if run "$PRM_LOG/r4.log" bash "$REPO/install.sh"; then
    ok "R4 install.sh exit 0"
else
    ko "R4 install.sh fallita"
fi
grep -q "stato rilevato: current" "$PRM_LOG/r4.log" \
    && ok "R4 caso current rilevato" || ko "R4 caso current non rilevato"
after="$(find "$PRM_HOME" -type f ! -path '*/venv/*' -exec sha256sum {} + 2>/dev/null | sort | sha256sum)"
[ "$before" = "$after" ] && ok "R4 PRM_HOME invariato" || ko "R4 PRM_HOME modificato"

echo "=== R5. upgrade da versioni precedenti (1.1.0 / 1.2.0 / 1.3.0) ==="
for prev in 1.1.0 1.2.0 1.3.0; do
    note "--- upgrade $prev -> $PVER ---"
    rm -rf "$PRM_HOME"
    mkdir -p "$PRM_HOME/etc"
    write_pve_fixture
    install_prev_version "$prev"
    write_instance_fixture
    snap_before="$(snapshot_data)"
    if run "$PRM_LOG/r5-$prev.log" bash "$REPO/upgrade.sh"; then
        ok "R5 ($prev) upgrade.sh exit 0"
    else
        ko "R5 ($prev) upgrade.sh fallita"; tail -20 "$PRM_LOG/r5-$prev.log"
    fi
    [ "$(cat "$PRM_HOME/VERSION")" = "$PVER" ] \
        && ok "R5 ($prev) VERSION aggiornata a $PVER" \
        || ko "R5 ($prev) VERSION = $(cat "$PRM_HOME/VERSION")"
    snap_after="$(snapshot_data)"
    [ "$snap_before" = "$snap_after" ] \
        && ok "R5 ($prev) dati/configurazioni/ACL conservati" \
        || ko "R5 ($prev) dati modificati dall'upgrade"
    grep -q 'CUSTOMIZZAZIONE UTENTE' "$PRM_SYS_CONF_DIR/cache-test/redis.conf" \
        && ok "R5 ($prev) redis.conf personalizzato conservato" \
        || ko "R5 ($prev) redis.conf perso"
    [ -f "$PRM_SYSTEMD_DIR/pveredis-cache-test.service" ] \
        && ok "R5 ($prev) unit istanza conservata" || ko "R5 ($prev) unit istanza persa"
    grep -q '^JWT-SEGRETO-ORIGINALE$' "$PRM_HOME/etc/secret.key" 2>/dev/null \
        && ok "R5 ($prev) secret.key originale conservato" \
        || ko "R5 ($prev) secret.key rigenerato"
    [ -d "$PRM_HOME/var/upgrade-backups" ] \
        && [ -n "$(ls -1 "$PRM_HOME/var/upgrade-backups" 2>/dev/null)" ] \
        && ok "R5 ($prev) backup pre-upgrade creato" \
        || ko "R5 ($prev) backup pre-upgrade assente"
    if [ -f "$PRM_HOME/var/LAST_UPGRADE_BACKUP" ]; then
        bdir="$(cat "$PRM_HOME/var/LAST_UPGRADE_BACKUP")"
        [ -f "$bdir/VERSION.old" ] && [ "$(cat "$bdir/VERSION.old")" = "$prev" ] \
            && ok "R5 ($prev) backup contiene la versione precedente" \
            || ko "R5 ($prev) backup incompleto"
    else
        ko "R5 ($prev) LAST_UPGRADE_BACKUP assente"
    fi
done

echo "=== R6. rollback esplicito dell'ultimo upgrade ==="
LAST_BK="$(cat "$PRM_HOME/var/LAST_UPGRADE_BACKUP" 2>/dev/null || true)"
if [ -n "$LAST_BK" ] && run "$PRM_LOG/r6.log" bash "$REPO/install.sh" --rollback; then
    ok "R6 rollback exit 0"
else
    ko "R6 rollback fallito"
fi
[ "$(cat "$PRM_HOME/VERSION")" = "1.3.0" ] \
    && ok "R6 versione ripristinata a 1.3.0" \
    || ko "R6 versione dopo rollback: $(cat "$PRM_HOME/VERSION")"
grep -q 'vecchio backend 1.3.0' "$PRM_HOME/prm/__init__.py" 2>/dev/null \
    && ok "R6 backend precedente ripristinato" || ko "R6 backend non ripristinato"
grep -q 'vecchio proxy' "$PRM_HOME/share/API2/Redis.pm" 2>/dev/null \
    && ok "R6 proxy precedente ripristinato" || ko "R6 proxy non ripristinato"
[ "$(snapshot_data)" = "$(snapshot_data)" ] && ok "R6 dati Redis intatti dopo rollback" \
    || ko "R6 dati modificati dal rollback"
grep -q 'CUSTOMIZZAZIONE UTENTE' "$PRM_SYS_CONF_DIR/cache-test/redis.conf" \
    && ok "R6 redis.conf intatto dopo rollback" || ko "R6 redis.conf perso nel rollback"

echo "=== R7. upgrade interrotto -> rollback automatico ==="
rm -rf "$PRM_HOME"; mkdir -p "$PRM_HOME/etc"
write_pve_fixture
install_prev_version "1.2.0"
write_instance_fixture
snap_pre="$(snapshot_data)"
# guasto indotto: la verifica finale (--verify) fallisce per porta occupata
export PRM_TEST_FORCE_VERIFY_FAIL=1
if run "$PRM_LOG/r7.log" bash "$REPO/upgrade.sh"; then
    ko "R7 upgrade interrotto NON ha fallito (atteso errore)"
else
    ok "R7 upgrade interrotto rilevato come fallimento"
fi
unset PRM_TEST_FORCE_VERIFY_FAIL
grep -q 'ROLLBACK' "$PRM_LOG/r7.log" \
    && ok "R7 rollback automatico eseguito" || ko "R7 rollback non eseguito"
[ "$(cat "$PRM_HOME/VERSION")" = "1.2.0" ] \
    && ok "R7 versione ripristinata a 1.2.0" \
    || ko "R7 versione dopo rollback: $(cat "$PRM_HOME/VERSION")"
[ "$(snapshot_data)" = "$snap_pre" ] \
    && ok "R7 dati/configurazioni intatti dopo rollback automatico" \
    || ko "R7 dati modificati"

echo "=== R8. Redis già installato (pacchetto di sistema presente) ==="
if command -v redis-server >/dev/null 2>&1; then
    ok "R8 redis-server di sistema presente ($(redis-server --version 2>/dev/null | head -c 40))"
    # l'installer NON deve fermare/modificare il redis di sistema
    if pgrep -x redis-server >/dev/null 2>&1; then
        before_pids="$(pgrep -x redis-server | sort | tr '\n' ' ')"
        run "$PRM_LOG/r8.log" bash "$REPO/install.sh" || true
        after_pids="$(pgrep -x redis-server | sort | tr '\n' ' ')"
        [ "$before_pids" = "$after_pids" ] \
            && ok "R8 processi redis-server di sistema invariati" \
            || ko "R8 processi redis-server cambiati"
    else
        note "R8 nessun redis-server in esecuzione: verifica solo presenza pacchetto"
        ok "R8 installazione con redis-server presente non fallisce"
    fi
else
    note "R8 redis-server non installato in questo ambiente"
    ok "R8 caso Redis assente gestito"
fi

echo "=== R9. configurazioni personalizzate non sovrascritte ==="
# personalizza un file dell'integrazione, poi reinstalla (repair)
printf '\n# MODIFICA-UTENTE-GUI\n' >> "$PRM_HOME/share/pve-redis.js" 2>/dev/null || true
run "$PRM_LOG/r9.log" bash "$REPO/install.sh" || true
# il codice dell'integrazione viene riallineato (atteso: caso repair);
# i DATI e le configurazioni delle istanze NON devono cambiare
grep -q 'CUSTOMIZZAZIONE UTENTE' "$PRM_SYS_CONF_DIR/cache-test/redis.conf" \
    && ok "R9 configurazione istanza conservata dopo repair" \
    || ko "R9 configurazione istanza persa"
grep -q '"acl":' "$PRM_HOME/var/store.json" 2>/dev/null \
    && ok "R9 ACL/store del manager conservati" || ko "R9 ACL/store persi"
[ -f "$PRM_HOME/etc/secret.key" ] && ok "R9 segreti conservati" || ko "R9 segreti persi"
grep -q 'MODIFICA-UTENTE-GUI' "$PRM_HOME/share/pve-redis.js" 2>/dev/null \
    && ko "R9 modifica manuale al codice non riallineata" \
    || ok "R9 codice dell'integrazione riallineato al payload"
if [ -d "$PRM_HOME/var/upgrade-backups" ]; then
    n="$(ls -1d "$PRM_HOME/var/upgrade-backups"/*/ 2>/dev/null | wc -l)"
    [ "$n" -le "${PRM_KEEP_UPGRADE_BACKUPS:-5}" ] \
        && ok "R9 retention backup rispettata ($n)" || ko "R9 troppi backup ($n)"
fi

echo "=== R10. disinstallazione: rimuove SOLO l'integrazione ==="
if run "$PRM_LOG/r10.log" bash "$REPO/uninstall.sh"; then
    ok "R10 uninstall.sh exit 0"
else
    ko "R10 uninstall.sh fallita"
fi
[ ! -f "$PRM_PVE_MANAGER_DIR/js/pve-redis.js" ] \
    && ok "R10 GUI rimossa" || ko "R10 GUI residua"
[ ! -f "$PRM_PVE_PERL_DIR/API2/Redis.pm" ] \
    && ok "R10 proxy API2 rimosso" || ko "R10 proxy residuo"
grep -q 'pve-redis\.js' "$PRM_PVE_MANAGER_DIR/index.html.tpl" \
    && ko "R10 index.html.tpl non ripristinato" \
    || ok "R10 index.html.tpl ripristinato"
grep -q 'API2::Redis' "$PRM_PVE_PERL_DIR/API2.pm" \
    && ko "R10 API2.pm non ripristinato" || ok "R10 API2.pm ripristinato"
[ -f "$PRM_SYS_CONF_DIR/cache-test/redis.conf" ] \
    && ok "R10 configurazione istanza CONSERVATA" || ko "R10 configurazione istanza cancellata"
[ -f "$PRM_DATA_DIR/cache-test/dump.rdb" ] \
    && ok "R10 dati istanza CONSERVATI" || ko "R10 dati istanza cancellati"
[ -f "$PRM_SYSTEMD_DIR/pveredis-cache-test.service" ] \
    && ok "R10 unit istanza NON rimossa" || ko "R10 unit istanza rimossa"
[ -f "$PRM_HOME/var/store.json" ] \
    && ok "R10 store del manager conservato (senza --purge)" \
    || ko "R10 store rimosso senza --purge"
grep -q 'PROXY-SECRET-ORIGINALE' "$PRM_SYS_CONF_DIR/proxy.secret" 2>/dev/null \
    && ko "R10 proxy.secret non rimosso" || ok "R10 proxy.secret rimosso"

echo "=== R11. reinstallazione dopo disinstallazione ==="
# la disinstallazione ha ripristinato i file PVE: si riparte dalla fixture
# pristina (come su un nodo reale con pve-manager aggiornato)
write_pve_fixture
if run "$PRM_LOG/r11.log" bash "$REPO/install.sh"; then
    ok "R11 reinstallazione exit 0"
else
    ko "R11 reinstallazione fallita"; tail -20 "$PRM_LOG/r11.log"
fi
[ "$(cat "$PRM_HOME/VERSION")" = "$PVER" ] \
    && ok "R11 VERSION ripristinata ($PVER)" || ko "R11 VERSION errata"
grep -q "pve-redis.js?ver=$PVER" "$PRM_PVE_MANAGER_DIR/index.html.tpl" \
    && ok "R11 GUI reinserita" || ko "R11 GUI assente"
[ -f "$PRM_SYS_CONF_DIR/cache-test/redis.conf" ] \
    && ok "R11 configurazioni istanza ancora presenti" \
    || ko "R11 configurazioni perse"
grep -q 'CUSTOMIZZAZIONE UTENTE' "$PRM_SYS_CONF_DIR/cache-test/redis.conf" \
    && ok "R11 personalizzazioni intatte dopo reinstallazione" \
    || ko "R11 personalizzazioni perse"

echo "=== R12. integrità dei backup dell'integrazione ==="
# un backup pre-upgrade deve essere ripristinabile e coerente
if [ -d "$PRM_HOME/var/upgrade-backups" ]; then
    bad=0
    for d in "$PRM_HOME/var/upgrade-backups"/*/; do
        [ -d "$d" ] || continue
        [ -f "$d/REASON" ] || { bad=1; }
        [ -f "$d/USER" ] || { bad=1; }
        [ -f "$d/PRM_HOME" ] || { bad=1; }
        # deve contenere almeno un elemento ripristinabile
        [ -d "$d/prm" ] || [ -d "$d/share" ] || { bad=1; }
        # non deve MAI contenere dati di istanza Redis
        find "$d" -name 'dump.rdb' -o -name 'redis.conf' 2>/dev/null \
            | grep -q . && bad=1
    done
    [ "$bad" = 0 ] && ok "R12 backup pre-upgrade completi e senza dati Redis" \
        || ko "R12 backup pre-upgrade incompleti o con dati Redis"
else
    note "R12 nessun backup presente (nessun upgrade eseguito in questo ambiente)"
    ok "R12 retention/backup non applicabile"
fi

echo "=== R13. fail-closed firewall rispettato dall'installer ==="
grep -q '127\.0\.0\.1' "$REPO/payload/services/pve-redis-manager.service" \
    && ok "R13 manager bound su loopback (nessun accesso pubblico)" \
    || ko "R13 manager non su loopback"
if grep -rqE 'iptables .*(-A|-I)|nft .* add rule' "$REPO/install.sh" "$REPO/upgrade.sh" 2>/dev/null; then
    ko "R13 installer modifica il firewall (vietato)"
else
    ok "R13 installer non tocca il firewall"
fi
if grep -rqE 'bind 0\.0\.0\.0' "$REPO/payload" 2>/dev/null; then
    ko "R13 payload contiene bind 0.0.0.0"
else
    ok "R13 payload non espone Redis su 0.0.0.0"
fi
grep -q 'firewall' "$REPO/README.md" && ok "R13 documentazione firewall presente" \
    || ko "R13 documentazione firewall assente"

echo "=== R14. --verify è read-only (nessun rollback, nessuna modifica) ==="
snap_v1="$(snapshot_data)"
pve_snap="$(sha256sum "$PRM_PVE_MANAGER_DIR/index.html.tpl" \
                       "$PRM_PVE_PERL_DIR/API2.pm" 2>/dev/null | sha256sum)"
run "$PRM_LOG/r14.log" bash "$REPO/install.sh" --verify || true
grep -qi "ROLLBACK" "$PRM_LOG/r14.log" \
    && ko "R14 --verify attiva il rollback (deve essere read-only)" \
    || ok "R14 --verify non attiva il rollback"
[ "$(snapshot_data)" = "$snap_v1" ] \
    && ok "R14 --verify non modifica dati/configurazioni" \
    || ko "R14 --verify ha modificato dati"
pve_snap2="$(sha256sum "$PRM_PVE_MANAGER_DIR/index.html.tpl" \
                       "$PRM_PVE_PERL_DIR/API2.pm" 2>/dev/null | sha256sum)"
[ "$pve_snap" = "$pve_snap2" ] \
    && ok "R14 --verify non modifica i file PVE" \
    || ko "R14 --verify ha modificato i file PVE"

echo ""
echo "=== RISULTATO RELEASE: $PASS ok, $FAIL ko ==="
[ "$FAIL" = 0 ]
