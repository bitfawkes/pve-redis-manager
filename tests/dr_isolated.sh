#!/usr/bin/env bash
# ============================================================================
# pve-redis-integration — TEST DR ISOLATO (persistenza, backup, recovery)
#
# Crea istanze Redis TEMPORANEE (prefissi pveredis-test- / rdstest- / dir
# dedicate sotto /root) e verifica:
#   T01 profili CACHE/STANDARD/HIGH-DURABILITY applicati e conformi
#   T02 persistenza dopo restart (STANDARD con AOF everysec)
#   T03 recovery AOF dopo kill -9 (truncatura coda)
#   T04 recovery RDB dopo SAVE + kill -9
#   T05 CACHE: dati volatili dopo restart (persistenza opzionale)
#   T06 backup manuale full + LAST_BACKUP valido + checksum SHA-256 + manifest
#   T07 restore su NUOVA istanza con verifica dataset (match=true)
#   T08 retention per istanza (keep=2 su 4 backup)
#   T09 timer systemd: unit create, attive, esecuzione manuale del service
#   T10 spazio insufficiente: alert PRS-004/PRS-001 (tmpfs piccolo)
#   T11 errori di scrittura: BGSAVE fallito -> PRS-001, poi risoluzione
#   T12 divergenza profilo/config: drift rilevato
#   T13 latenza: p50/p95/p99 da LATENCY HISTOGRAM + throughput redis-benchmark
#
# NON tocca istanze, servizi o configurazioni esistenti: usa esclusivamente
# percorsi e prefissi dedicati (override PRM_SYS_* / PRM_UNIT_PREFIX).
# Richiede: nodo PVE (o Debian con redis-server) e root. La macchina deve
# avere systemd (servizi/unit istanze).
# ============================================================================
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
PRM="$REPO/payload/backend/bin/prm"
# Le unit istanza usano PrivateTmp=true: /tmp è INVISIBILE nel namespace del
# servizio. Le directory di test devono stare fuori da /tmp e da /root
# (0700, non attraversabile dagli utenti rds-*/rdstest-*): /var/lib è
# attraversabile e fuori dal private tmp.
TS="$(mktemp -d /var/lib/pve-redis-dr-XXXXXX)"
chmod 0755 "$TS"
PASS=0
FAIL=0
INSTANCES="prmtest-cache prmtest-std prmtest-hd prmtest-restore prmtest-full"

export PRM_HOME="$TS/home"
export PRM_SYS_CONF_DIR="$TS/etc"
export PRM_SYS_DATA_DIR="$TS/lib"
export PRM_SYS_LOG_DIR="$TS/log"
export PRM_SYS_RUN_DIR="$TS/run"
export PRM_UNIT_PREFIX="pveredis-test-"
export PRM_INSTANCE_USER_PREFIX="rdstest-"
export PRM_TMPFILES_SKIP=1

ok()  { PASS=$((PASS+1)); echo "  [OK]   $1"; }
ko()  { FAIL=$((FAIL+1)); echo "  [FAIL] $1"; }
note() { echo "  [..]   $*"; }

cleanup() {
    echo "=== cleanup ==="
    for i in $INSTANCES; do
        if [ -f "$PRM_HOME/var/store.json" ]; then
            "$PRM" instance delete "$i" >/dev/null 2>&1 || true
        fi
        systemctl disable --now "pveredis-test-backup-$i.timer" >/dev/null 2>&1 || true
        rm -f "/etc/systemd/system/pveredis-test-backup-$i.timer" \
              "/etc/systemd/system/pveredis-test-backup-$i.service"
    done
    systemctl reset-failed 'pveredis-test-*' >/dev/null 2>&1 || true
    systemctl daemon-reload >/dev/null 2>&1 || true
    umount "$TS/small" >/dev/null 2>&1 || true
    rm -rf "$TS"
    echo "artefatti rimossi: $TS"
}
trap cleanup EXIT

jget() { # jget <file> <python-expr>
    python3 -c "import json,sys; d=json.load(open('$1')); print($2)" \
        2>/dev/null || true
}

fatal() { echo "[FATALE] $*"; exit 1; }

[ "$(id -u)" = 0 ] || fatal "richiesto root"
command -v redis-server >/dev/null || fatal "redis-server non disponibile"
command -v redis-cli >/dev/null || fatal "redis-cli non disponibile"
command -v redis-benchmark >/dev/null || fatal "redis-benchmark non disponibile"

# rifiuto esplicito se i prefissi di test sono già in uso (istanze residue)
for i in $INSTANCES; do
    systemctl is-active "pveredis-test-$i.service" >/dev/null 2>&1 && \
        fatal "unità residua pveredis-test-$i.service: pulire prima"
done

mkdir -p "$TS" "$PRM_HOME/bin"
# il service del timer esegue $PRM_HOME/bin/prm: symlink al binario del repo
ln -s "$REPO/payload/backend/bin/prm" "$PRM_HOME/bin/prm"

port_of() { jget "$1" "d['port']"; }
pw_of()   { grep -oP '^requirepass \K.*' "$PRM_SYS_CONF_DIR/$1/redis.conf"; }
rc() { # rc <port> <password> <cmd...>
    local port="$1" pw="$2"; shift 2
    REDISCLI_AUTH="$pw" redis-cli -h 127.0.0.1 -p "$port" "$@" 2>/dev/null
}
kill9() { # uccide SOLO pid numerici validi: 'kill -9 0' ucciderebbe il gruppo
    local pid="$1"
    case "$pid" in ''|0|*[!0-9]*) return 0;; esac
    kill -9 "$pid" 2>/dev/null || true
}

echo "=== T01: creazione istanze con i tre profili ==="
for pair in "prmtest-cache cache" "prmtest-std standard" \
           "prmtest-hd high-durability"; do
    set -- $pair
    name="$1"; prof="$2"
    "$PRM" instance create "$name" --profile "$prof" \
        >"$TS/create-$name.json" || fatal "creazione $name fallita"
    note "$name porta $(port_of "$TS/create-$name.json")"
done
# conformità profilo <-> configurazione reale (disco + runtime)
for pair in "prmtest-cache cache" "prmtest-std standard" \
           "prmtest-hd high-durability"; do
    set -- $pair
    name="$1"; prof="$2"
    "$PRM" instance persistence "$name" >"$TS/pers-$name.json" || \
        fatal "persistence $name fallita"
    st="$(jget "$TS/pers-$name.json" "d['conformance']['status']")"
    [ "$st" = "conforme" ] && ok "T01 profilo $prof conforme" || \
        ko "T01 profilo $prof: conformance=$st (atteso conforme)"
done

SPORT="$(port_of "$TS/create-prmtest-std.json")"
SPW="$(pw_of prmtest-std)"

echo "=== T02: persistenza dopo restart (STANDARD, AOF everysec) ==="
rc "$SPORT" "$SPW" SET t02 "persistente-$$" >/dev/null
rc "$SPORT" "$SPW" BGREWRITEAOF >/dev/null || true
sleep 2
systemctl restart "pveredis-test-prmtest-std.service"
sleep 2
[ "$(rc "$SPORT" "$SPW" GET t02)" = "persistente-$$" ] && \
    ok "T02 valore persistito dopo restart" || ko "T02 valore perso"

echo "=== T03: recovery AOF dopo kill -9 (coda troncata) ==="
rc "$SPORT" "$SPW" SET t03 "dopo-kill9" >/dev/null
sleep 2   # appendfsync everysec: attendere il flush su disco
PID="$(systemctl show -p MainPID --value pveredis-test-prmtest-std.service)"
kill9 "$PID"
sleep 6   # Restart=on-failure + caricamento AOF
[ "$(rc "$SPORT" "$SPW" GET t03)" = "dopo-kill9" ] && \
    ok "T03 AOF recuperato dopo kill -9" || ko "T03 valore perso dopo kill -9"

echo "=== T04: recovery RDB (SAVE + kill -9, istanza senza AOF) ==="
CPORT="$(port_of "$TS/create-prmtest-cache.json")"
CPW="$(pw_of prmtest-cache)"
rc "$CPORT" "$CPW" SET t04 "rdb-ok" >/dev/null
rc "$CPORT" "$CPW" SAVE >/dev/null || ko "T04 SAVE fallito"
PID="$(systemctl show -p MainPID --value pveredis-test-prmtest-cache.service)"
kill9 "$PID"
sleep 6
[ "$(rc "$CPORT" "$CPW" GET t04)" = "rdb-ok" ] && \
    ok "T04 RDB recuperato dopo kill -9" || ko "T04 RDB non recuperato"

echo "=== T05: CACHE volatile (persistenza opzionale) ==="
rc "$CPORT" "$CPW" SET t05 "volatile" >/dev/null
systemctl restart "pveredis-test-prmtest-cache.service"
sleep 2
V="$(rc "$CPORT" "$CPW" GET t05)"
[ -z "$V" ] && ok "T05 CACHE: dato volatile dopo restart (atteso nil)" || \
    ko "T05 CACHE: dato persistito ($V)"

echo "=== T06: backup manuale full + LAST_BACKUP + checksum ==="
"$PRM" backup create prmtest-std --mode full --comment "dr-test" >"$TS/bk1.json" || \
    fatal "backup create fallito"
BID="$(jget "$TS/bk1.json" "d['id']")"
[ -n "$BID" ] && ok "T06a backup creato ($BID)" || ko "T06a backup non creato"
"$PRM" backup last >"$TS/last.json"
[ "$(jget "$TS/last.json" "d['instance']")" = "prmtest-std" ] && \
    [ "$(jget "$TS/last.json" "d['id']")" = "$BID" ] && \
    ok "T06b LAST_BACKUP punta al backup valido" || \
    ko "T06b LAST_BACKUP errato: $(cat "$TS/last.json")"
"$PRM" backup verify prmtest-std "$BID" >"$TS/verify.json"
[ "$(jget "$TS/verify.json" "d['ok']")" = "True" ] && \
    ok "T06c checksum/verifica integrità ok" || ko "T06c verifica fallita"
[ -f "$TS/home/var/backups/prmtest-std/$BID/SHA256SUMS" ] && \
    [ -f "$TS/home/var/backups/prmtest-std/$BID/meta.json" ] && \
    ok "T06d manifest (SHA256SUMS + meta.json) presenti" || \
    ko "T06d manifest assenti"

echo "=== T07: restore su nuova istanza (verifica dataset) ==="
rc "$SPORT" "$SPW" SET t07a "uno" >/dev/null
rc "$SPORT" "$SPW" SET t07b "due" >/dev/null
"$PRM" backup create prmtest-std --mode full --comment "pre-restore" >"$TS/bk2.json"
BID2="$(jget "$TS/bk2.json" "d['id']")"
"$PRM" backup restore prmtest-std "$BID2" --target prmtest-restore --confirm \
    >"$TS/restore.json" || fatal "restore fallito: $(cat "$TS/restore.json")"
[ "$(jget "$TS/restore.json" "d['verification']['match']")" = "True" ] && \
    ok "T07a verifica post-restore dataset match=true" || \
    ko "T07a dataset non corrispondente"
"$PRM" instance show prmtest-restore >"$TS/show-restore.json"
RPORT="$(jget "$TS/show-restore.json" "d['port']")"
RPW="$(pw_of prmtest-restore)"
[ "$(rc "$RPORT" "$RPW" GET t07a)" = "uno" ] && \
    ok "T07b dati ripristinati sulla nuova istanza" || ko "T07b dati assenti"

echo "=== T08: retention per istanza (keep=2) ==="
"$PRM" backup policy prmtest-std --policy-action enable --frequency daily \
    --mode full --keep 2 >"$TS/policy.json" || fatal "policy fallita"
[ "$(jget "$TS/policy.json" "d['keep']")" = "2" ] && \
    ok "T08a policy keep=2 salvata" || ko "T08a policy errata"
systemctl is-active pveredis-test-backup-prmtest-std.timer >/dev/null 2>&1 && \
    ok "T08b timer systemd attivo" || ko "T08b timer non attivo"
for n in 1 2 3 4; do
    "$PRM" backup create prmtest-std --mode full --comment "ret-$n" >/dev/null || \
        fatal "backup ret-$n fallito"
done
N="$("$PRM" backup list prmtest-std | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
[ "$N" = "2" ] && ok "T08c retention: restano 2 backup (erano 4)" || \
    ko "T08c restano $N backup (attesi 2)"
[ "$("$PRM" backup last | jget /dev/stdin "d['instance']")" = "prmtest-std" ] && \
    ok "T08d LAST_BACKUP valido dopo retention" || \
    ko "T08d LAST_BACKUP orfano dopo retention"
echo "=== T09: esecuzione del service del timer (backup automatico) ==="
"$PRM" backup list prmtest-std >"$TS/list-before.json"
NEWEST0="$(jget "$TS/list-before.json" "d[-1]['id'] if d else None")"
systemctl start pveredis-test-backup-prmtest-std.service
sleep 4
"$PRM" backup list prmtest-std >"$TS/list-after.json"
NEWEST1="$(jget "$TS/list-after.json" "d[-1]['id'] if d else None")"
[ -n "$NEWEST1" ] && [ "$NEWEST1" != "$NEWEST0" ] && \
    ok "T09 service timer esegue il backup ($NEWEST1)" || \
    ko "T09 nessun nuovo backup dal service timer ($NEWEST0 -> $NEWEST1)"

echo "=== T10: spazio insufficiente (tmpfs piccolo) ==="
mkdir -p "$TS/small"
mount -t tmpfs -o size=48M none "$TS/small"
PRM_SYS_DATA_DIR="$TS/small" "$PRM" instance create prmtest-full \
    --profile standard >"$TS/create-full.json" || \
    fatal "creazione prmtest-full fallita"
"$PRM" instance show prmtest-full >"$TS/show-full.json"
FPORT="$(jget "$TS/show-full.json" "d['port']")"
FPW="$(pw_of prmtest-full)"
# riempie il tmpfs fino a ~46M: spazio libero < 1GB -> alert PRS-004
dd if=/dev/zero of="$TS/small/fill" bs=1M count=44 2>/dev/null || true
"$PRM" instance persistence prmtest-full >"$TS/pers-full.json"
CRIT="$(jget "$TS/pers-full.json" "1 if any(a['code']=='PRS-004' for a in d['health']['alerts']) else 0")"
[ "$CRIT" = "1" ] && ok "T10 alert spazio insufficiente (PRS-004)" || \
    ko "T10 nessun alert spazio (alerts=$(jget "$TS/pers-full.json" "d['health']['alerts']"))"

echo "=== T11: errori di scrittura BGSAVE -> PRS-001 -> risoluzione ==="
HPORT="$(port_of "$TS/create-prmtest-hd.json")"
HPW="$(pw_of prmtest-hd)"
chmod 0500 "$PRM_SYS_DATA_DIR/prmtest-hd"
rc "$HPORT" "$HPW" BGSAVE >/dev/null 2>&1 || true
sleep 3
"$PRM" instance persistence prmtest-hd >"$TS/pers-hd1.json"
ST1="$(jget "$TS/pers-hd1.json" "1 if any(a['code']=='PRS-001' for a in d['health']['alerts']) else 0")"
chmod 0750 "$PRM_SYS_DATA_DIR/prmtest-hd"
rc "$HPORT" "$HPW" SAVE >/dev/null 2>&1 || true
sleep 2
"$PRM" instance persistence prmtest-hd >"$TS/pers-hd2.json"
ST2="$(jget "$TS/pers-hd2.json" "1 if any(a['code']=='PRS-001' for a in d['health']['alerts']) else 0")"
[ "$ST1" = "1" ] && ok "T11a BGSAVE fallito rilevato (PRS-001)" || \
    ko "T11a PRS-001 non rilevato (rdb_last_bgsave_status=$(jget "$TS/pers-hd1.json" "d['health']['rdb']['rdb_last_bgsave_status']"))"
[ "$ST2" = "0" ] && ok "T11b allarme risolto dopo ripristino permessi" || \
    ko "T11b PRS-001 ancora attivo"

echo "=== T12: divergenza profilo/configurazione (drift) ==="
"$PRM" config set prmtest-std --set appendonly no --comment drift-test \
    >"$TS/cfg.json" || fatal "config set fallita"
CID="$(jget "$TS/cfg.json" "d['staged']")"
"$PRM" config apply --change "$CID" --allow-restart >"$TS/apply.json" || \
    fatal "apply fallita: $(cat "$TS/apply.json")"
"$PRM" instance persistence prmtest-std >"$TS/pers-std-drift.json"
ST="$(jget "$TS/pers-std-drift.json" "d['conformance']['status']")"
[ "$ST" = "drift" ] && ok "T12 drift rilevato dopo modifica fuori profilo" || \
    ko "T12 conformance=$ST (atteso drift)"
"$PRM" config rollback --change "$CID" >/dev/null 2>&1 || true

echo "=== T13: latenza (p50/p95/p99) e throughput ==="
redis-benchmark -h 127.0.0.1 -p "$SPORT" -a "$SPW" -n 20000 -c 50 -P 4 \
    -t set,get,incr --csv >"$TS/bench.csv" 2>/dev/null || fatal "benchmark fallito"
SETOPS="$(grep -m1 '^"SET"' "$TS/bench.csv" | awk -F',' '{gsub("\"",""); print $2}')"
"$PRM" instance latency prmtest-std >"$TS/lat.json"
P50="$(jget "$TS/lat.json" "d['percentiles'].get('p50')")"
P95="$(jget "$TS/lat.json" "d['percentiles'].get('p95')")"
P99="$(jget "$TS/lat.json" "d['percentiles'].get('p99')")"
echo "  [..]   SET ops/sec: $SETOPS | p50=$P50 p95=$P95 p99=$P99 us"
if [ -n "$SETOPS" ] && awk '{exit !($1>0)}' <<< "$SETOPS"; then
    ok "T13a throughput misurato ($SETOPS req/s)"
else
    ko "T13a throughput assente"
fi
[ -n "$P95" ] && [ "$P95" != "None" ] && [ -n "$P99" ] && \
    [ "$P99" != "None" ] && ok "T13b p95/p99 disponibili" || \
    ko "T13b percentili mancanti"

echo ""
echo "=== RISULTATO DR ISOLATO: $PASS ok, $FAIL ko ==="
[ "$FAIL" = 0 ]
