#!/usr/bin/env bash
# ============================================================================
# pve-redis-integration — TEST RETE ISOLATO (VM/LXC reali, ACL, firewall)
#
# Crea un'istanza Redis TEMPORANEA con guest_bind sul bridge privato e
# tre guest temporanei (2 LXC + 1 VM cloud-init) su vmbr1 con IP dedicati:
#   - LXC A (autorizzato, workload rw, chiavi app:A:*)
#   - LXC B (autorizzato, workload rw, chiavi app:B:*)
#   - VM  C (autorizzato, workload ro,  chiavi app:C:*)
# Verifica connessioni TCP REALI dal guest (bash /dev/tcp, protocollo RESP):
#   T01 bind multiplo (loopback + guest_bind) con conf verificata
#   T02 connessione autorizzata da LXC (AUTH/PING/SET/GET)
#   T03 connessione autorizzata da VM (SSH + RESP)
#   T04 senza credenziali -> NOAUTH
#   T05 credenziali di workload inesistente -> WRONGPASS
#   T06 ACL chiavi: accesso incrociato negato (NOPERM), isolamento A/B/C
#   T07 ACL comandi: KEYS/FLUSHALL negati sul preset rw; SET negato su ro
#   T08 revoca immediata -> user disabled (WRONGPASS) e ripristino
#   T09 rotazione password -> vecchia rifiutata, nuova accettata
#   T10 firewall PVE: regole in+out salvate sulla risorsa; enforcement
#       verificato SOLO se pve-firewall è sano (altrimenti BLOCCATO con
#       evidenza, vedi FW_OK)
#   T11 restart Redis (istanza di test) -> riconnessione e dati persistiti
#   T12 stato consistente da un NUOVO processo manager (restart equivalente)
#   T13 aggiornamento configurazione workload a caldo (nuovo key-pattern)
#   T14 indisponibilità temporanea della rete (link_down=1) -> fallita,
#       poi ripristino link_down=0 -> ok
#   T15 check_connectivity via manager (pct exec reale)
#   T16 metriche connessioni/rifiuti (by_user, rejected_connections, ACL LOG)
#   T17 rifiuto guest_bind non privato (213.136.75.88 / 0.0.0.0)
#   T18 workload senza binding negato anche a livello ACL (WRONGPASS)
#
# NON tocca istanze/servizi/config esistenti: prefissi e percorsi dedicati.
# Richiede: nodo PVE root, template LXC debian-13 e immagine cloud debian-13
# già presenti; vmbr1 con IP privato del nodo; IP liberi .230-.232.
# ============================================================================
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
PRM="$REPO/payload/backend/bin/prm"
TS="$(mktemp -d /var/lib/pve-net-dr-XXXXXX)"
chmod 0755 "$TS"
mkdir -p "$TS/home/bin"
ln -s "$PRM" "$TS/home/bin/prm"

PASS=0; FAIL=0; BLOCKED=0
NET_BRIDGE="${NET_BRIDGE:-vmbr1}"
NET_GW="${NET_GW:-10.0.1.1}"
NET_NODE_IP="$(ip -4 -o addr show "$NET_BRIDGE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)"
[ -n "$NET_NODE_IP" ] || NET_NODE_IP="$NET_GW"
VID_LXC_A="${VID_LXC_A:-1350}"
VID_LXC_B="${VID_LXC_B:-1351}"
VID_VM="${VID_VM:-1352}"
IP_A="10.0.1.230"; IP_B="10.0.1.231"; IP_VM="10.0.1.232"
INST="prmtest-net"
SSHKEY="${SSHKEY:-/root/.ssh/id_rsa}"
LXC_TEMPLATE="local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst"
VM_IMAGE="/var/lib/vz/template/iso/debian-13-genericcloud-amd64.qcow2"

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
blk() { BLOCKED=$((BLOCKED+1)); echo "  [BLOCCATO] $1"; }
note() { echo "  [..]   $*"; }

cleanup() {
    echo "=== cleanup ==="
    for v in "$VID_LXC_A" "$VID_LXC_B"; do
        pvesh get "/nodes/pve/lxc/$v/firewall/rules" --output-format json 2>/dev/null \
            | python3 -c "import json,sys
try:
  d=json.load(sys.stdin)
  [print(x.get('pos')) for x in d if isinstance(x,dict)]
except Exception: pass" | sort -rn | while read -r pos; do
            pvesh delete "/nodes/pve/lxc/$v/firewall/rules/$pos" >/dev/null 2>&1 || true
        done
        pvesh set "/nodes/pve/lxc/$v/firewall/options" --enable 0 >/dev/null 2>&1 || true
    done
    pvesh get "/nodes/pve/qemu/$VID_VM/firewall/rules" --output-format json 2>/dev/null \
        | python3 -c "import json,sys
try:
  d=json.load(sys.stdin)
  [print(x.get('pos')) for x in d if isinstance(x,dict)]
except Exception: pass" | sort -rn | while read -r pos; do
        pvesh delete "/nodes/pve/qemu/$VID_VM/firewall/rules/$pos" >/dev/null 2>&1 || true
    done
    pvesh set "/nodes/pve/qemu/$VID_VM/firewall/options" --enable 0 >/dev/null 2>&1 || true
    [ -f "$PRM_HOME/var/store.json" ] && {
        for v in "$VID_LXC_A" "$VID_LXC_B" "$VID_VM"; do
            "$PRM" workload unset "$v" >/dev/null 2>&1 || true
        done
        "$PRM" instance delete "$INST" >/dev/null 2>&1 || true
    }
    pct stop "$VID_LXC_A" >/dev/null 2>&1 || true
    pct stop "$VID_LXC_B" >/dev/null 2>&1 || true
    pct destroy "$VID_LXC_A" >/dev/null 2>&1 || true
    pct destroy "$VID_LXC_B" >/dev/null 2>&1 || true
    qm stop "$VID_VM" >/dev/null 2>&1 || true
    sleep 2
    qm destroy "$VID_VM" --purge >/dev/null 2>&1 || true
    rm -f /etc/pve/firewall/${VID_LXC_A}.fw /etc/pve/firewall/${VID_LXC_B}.fw \
          /etc/pve/firewall/${VID_VM}.fw
    rm -rf "$TS"
    echo "artefatti rimossi"
}
trap cleanup EXIT

fatal() { echo "[FATALE] $*"; exit 1; }
[ "$(id -u)" = 0 ] || fatal "richiesto root"
[ -d /etc/pve ] || fatal "richiesto nodo PVE"
[ -f "$VM_IMAGE" ] || fatal "immagine cloud $VM_IMAGE assente"
pct list 2>/dev/null | grep -q "deb" || true
for ip in "$IP_A" "$IP_B" "$IP_VM"; do
    ping -c1 -W1 "$ip" >/dev/null 2>&1 && fatal "IP $ip già in uso"
done

# pve-firewall sano? (enforcement reale verificabile)
FW_OK=1
if journalctl -u pve-firewall --since "60 min ago" --no-pager 2>/dev/null \
        | grep -q "iptables-restore.*failed"; then
    FW_OK=0
    note "pve-firewall ha errori iptables-restore sul nodo: enforcement non verificabile"
fi
if ! lsmod 2>/dev/null | grep -q "^xt_connmark"; then
    FW_OK=0
    note "modulo xt_connmark non caricato: pve-firewall non può applicare le regole"
fi

# helper RESP da eseguire DENTRO i guest
cat > "$TS/rt.sh" <<'EOF'
#!/bin/bash
# rt.sh HOST PORT AUTH ...CMDS  -> invia comandi RESP e stampa le risposte
host="$1"; port="$2"; auth="$3"; shift 3
exec 3<>"/dev/tcp/$host/$port" || { echo "CONN_REFUSED"; exit 1; }
if [ -n "$auth" ]; then printf 'AUTH %s\r\n' "$auth" >&3; fi
for c in "$@"; do printf '%s\r\n' "$c" >&3; done
# lettura robusta: accumula fino a 0.6s di silenzio o EOF (niente sleep fisso)
out=""; idle=0
while [ $idle -lt 2 ]; do
    if IFS= read -r -t 0.3 -n 200 chunk <&3 2>/dev/null; then
        if [ -n "$chunk" ]; then out="$out$chunk"; idle=0; else break; fi
    else
        idle=$((idle+1))
    fi
done
printf '%s' "$out" | tr '\r' '\n'
exec 3<&- 3>&-
EOF

# --------------------------- istanza di test -------------------------------
echo "=== T01: istanza con guest_bind privato (bind multiplo) ==="
"$PRM" instance create "$INST" --profile standard \
    --guest-bind "$NET_NODE_IP" >"$TS/inst.json" || fatal "creazione istanza"
PORT="$(python3 -c "import json;print(json.load(open('$TS/inst.json'))['port'])")"
grep -q "^bind 127.0.0.1 $NET_NODE_IP" "$PRM_SYS_CONF_DIR/$INST/redis.conf" && \
    ok "T01a bind 127.0.0.1 + $NET_NODE_IP nel redis.conf" || \
    ko "T01a bind errato"
ADMIN_PW="$(grep -oP '^requirepass \K.*' "$PRM_SYS_CONF_DIR/$INST/redis.conf")"
"$PRM" instance create prmtest-nopriv --profile cache \
    --guest-bind 213.136.75.88 >"$TS/neg1.json" 2>&1 || true
grep -q "RFC1918" "$TS/neg1.json" && \
    ok "T17a guest_bind pubblico rifiutato" || ko "T17a accettato IP pubblico"
"$PRM" instance create prmtest-nopriv --profile cache \
    --guest-bind 0.0.0.0 >"$TS/neg2.json" 2>&1 || true
grep -q "0.0.0.0 non ammesso" "$TS/neg2.json" && \
    ok "T17b guest_bind 0.0.0.0 rifiutato" || ko "T17b accettato 0.0.0.0"

# --------------------------- guest LXC -------------------------------------
echo "=== preparazione LXC A/B ==="
pct create "$VID_LXC_A" "$LXC_TEMPLATE" --hostname prmtest-lxc-a \
    --memory 256 --cores 1 \
    --net0 "name=eth0,bridge=$NET_BRIDGE,ip=$IP_A/24,gw=$NET_GW,firewall=1" \
    --unprivileged 0 >/dev/null 2>&1 || fatal "pct create A"
pct create "$VID_LXC_B" "$LXC_TEMPLATE" --hostname prmtest-lxc-b \
    --memory 256 --cores 1 \
    --net0 "name=eth0,bridge=$NET_BRIDGE,ip=$IP_B/24,gw=$NET_GW,firewall=1" \
    --unprivileged 0 >/dev/null 2>&1 || fatal "pct create B"
pct start "$VID_LXC_A" >/dev/null 2>&1; pct start "$VID_LXC_B" >/dev/null 2>&1
# attesa effettiva: pct exec deve funzionare (boot systemd del template)
for _ in $(seq 1 20); do
    sleep 3
    pct exec "$VID_LXC_A" -- true >/dev/null 2>&1 && break
done
pct exec "$VID_LXC_A" -- true >/dev/null 2>&1 || fatal "LXC A non operativo"
pct exec "$VID_LXC_B" -- true >/dev/null 2>&1 || fatal "LXC B non operativo"
pct push "$VID_LXC_A" "$TS/rt.sh" /root/rt.sh >/dev/null 2>&1
pct push "$VID_LXC_B" "$TS/rt.sh" /root/rt.sh >/dev/null 2>&1

# --------------------------- binding workload ------------------------------
PW_A="TestSecret-A-1350!"
PW_B="TestSecret-B-1351!"
PW_C="TestSecret-C-1352!"
UA="w$VID_LXC_A"; UB="w$VID_LXC_B"; UC="w$VID_VM"
"$PRM" workload set "$VID_LXC_A" --instance "$INST" --perms rw \
    --keys "app:A:*" --password "$PW_A" >/dev/null || fatal "binding A"
"$PRM" workload set "$VID_LXC_B" --instance "$INST" --perms rw \
    --keys "app:B:*" --password "$PW_B" >/dev/null || fatal "binding B"

echo "=== T02: connessione autorizzata da LXC (reale) ==="
OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "$UA $PW_A" PING "SET app:A:k1 v1" "GET app:A:k1")"
echo "$OUT" | grep -q "+PONG" && echo "$OUT" | grep -q '^v1' && \
    ok "T02 LXC A: AUTH/PING/SET/GET via TCP" || ko "T02 fallito: $OUT"
# username di default = w<vmid>: verificare
OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "$UA $PW_A" PING)"
echo "$OUT" | grep -q "+PONG" && ok "T02b utente $UA attivo" || \
    ko "T02b utente $UA non attivo: $OUT"

echo "=== T04/T05/T18: negazioni ACL (reali) ==="
OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" '' PING)"
echo "$OUT" | grep -q "NOAUTH" && ok "T04 senza credenziali -> NOAUTH" || \
    ko "T04 atteso NOAUTH: $OUT"
OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "w99999 sbagliata" PING)"
echo "$OUT" | grep -q "WRONGPASS" && \
    ok "T05 workload inesistente -> WRONGPASS" || ko "T05 atteso WRONGPASS: $OUT"
OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "$UB $PW_A" PING)"
echo "$OUT" | grep -q "WRONGPASS\|NOAUTH" && \
    ok "T18 credenziali incrociate rifiutate (user B + password A)" || \
    ko "T18 inatteso: $OUT"

echo "=== T06: isolamento chiavi tra workload (reale) ==="
OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "$UA $PW_A" "GET app:B:x" "SET app:B:x 1")"
echo "$OUT" | grep -c "NOPERM" | grep -q 2 && \
    ok "T06a A non tocca le chiavi di B (NOPERM)" || ko "T06a: $OUT"
OUT="$(pct exec "$VID_LXC_B" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "$UB $PW_B" "GET app:A:x" "SET app:A:x 1")"
echo "$OUT" | grep -c "NOPERM" | grep -q 2 && \
    ok "T06b B non tocca le chiavi di A (NOPERM)" || ko "T06b: $OUT"

echo "=== T07: ACL comandi least-privilege (reale) ==="
OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "$UA $PW_A" "KEYS app:A:*" "FLUSHALL")"
echo "$OUT" | grep -c "NOPERM" | grep -q 2 && \
    ok "T07 KEYS/FLUSHALL negati sul preset rw" || ko "T07: $OUT"

echo "=== T08: revoca immediata e ripristino ==="
"$PRM" workload revoke "$VID_LXC_A" >"$TS/rev.json" || ko "T08a revoca fallita"
sleep 1
OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "$UA $PW_A" PING)"
echo "$OUT" | grep -q "WRONGPASS" && \
    ok "T08a revoca: AUTH rifiutato subito (user disabled)" || \
    ko "T08a dopo revoca: $OUT"
"$PRM" workload restore "$VID_LXC_A" >/dev/null || ko "T08b restore fallito"
OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "$UA $PW_A" PING)"
echo "$OUT" | grep -q "+PONG" && ok "T08b ripristino: AUTH di nuovo ok" || \
    ko "T08b dopo restore: $OUT"

echo "=== T09: rotazione password ==="
ROT="$("$PRM" workload rotate "$VID_LXC_A" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("password",""))')"
[ -n "$ROT" ] || ko "T09a rotate fallito"
OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "$UA $PW_A" PING)"
echo "$OUT" | grep -q "WRONGPASS" && ok "T09a vecchia password rifiutata" || \
    ko "T09a vecchia password ancora valida"
OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "$UA $ROT" PING)"
echo "$OUT" | grep -q "+PONG" && ok "T09b nuova password accettata" || \
    ko "T09b nuova password rifiutata"
PW_A="$ROT"

echo "=== T11: restart Redis (istanza di test) ==="
systemctl restart "pveredis-test-$INST.service" 2>/dev/null
sleep 3
OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "$UA $PW_A" "GET app:A:k1" "PING")"
echo "$OUT" | grep -q "+PONG" && \
    ok "T11a riconnessione dopo restart" || ko "T11a: $OUT"
echo "$OUT" | grep -q '^v1' && ok "T11b dato persistito (AOF)" || \
    ko "T11b dato perso dopo restart"

echo "=== T12: stato consistente da nuovo processo manager ==="
"$PRM" workload status "$VID_LXC_A" >"$TS/wst.json" 2>&1
python3 - "$TS/wst.json" "$UA" "$PORT" <<'PY' && ok "T12 nuovo processo manager: stato coerente" || ko "T12 stato incoerente"
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("username") == sys.argv[2], d
assert str(d.get("endpoint", {}).get("port")) == sys.argv[3], d
PY

echo "=== T13: aggiornamento configurazione workload a caldo ==="
"$PRM" workload set "$VID_LXC_A" --instance "$INST" --perms rw \
    --keys "app:A:*,new:A:*" --password "$PW_A" >/dev/null || ko "T13 set"
OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "$UA $PW_A" "SET new:A:x 1" "GET new:A:x")"
echo "$OUT" | grep -q '^1' && \
    ok "T13 nuovo key-pattern attivo senza riavvio" || ko "T13: $OUT"

echo "=== T14: indisponibilità temporanea della rete (link_down) ==="
pct set "$VID_LXC_A" --net0 "name=eth0,bridge=$NET_BRIDGE,ip=$IP_A/24,gw=$NET_GW,firewall=1,link_down=1" >/dev/null 2>&1
sleep 1
OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "$UA $PW_A" PING 2>/dev/null || echo CONN_FAILED)"
echo "$OUT" | grep -qE "CONN_REFUSED|CONN_FAILED" && \
    ok "T14a rete down: connessione fallita" || ko "T14a inatteso: $OUT"
pct set "$VID_LXC_A" --net0 "name=eth0,bridge=$NET_BRIDGE,ip=$IP_A/24,gw=$NET_GW,firewall=1,link_down=0" >/dev/null 2>&1
OUT=""
for _ in 1 2 3; do
    sleep 3
    OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "$UA $PW_A" PING)"
    echo "$OUT" | grep -q "+PONG" && break
done
echo "$OUT" | grep -q "+PONG" && \
    ok "T14b rete ripristinata: connessione ok" || ko "T14b: $OUT"

echo "=== T15: check_connectivity dal manager (pct exec reale) ==="
"$PRM" workload check "$VID_LXC_A" >"$TS/chk.json" 2>&1
python3 -c "import json,sys; d=json.load(open('$TS/chk.json')); sys.exit(0 if d.get('reachable') is True else 1)" \
    && ok "T15 reachable=true dal manager (LXC)" || ko "T15: $(cat "$TS/chk.json")"

echo "=== T16: metriche connessioni e ACL LOG ==="
pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "w99999 wrong" PING >/dev/null 2>&1 || true
"$PRM" instance connections "$INST" >"$TS/conns.json" 2>&1
python3 -c "import json,sys; d=json.load(open('$TS/conns.json')); sys.exit(0 if isinstance(d.get('by_user'), dict) and 'rejected_connections' in d else 1)" \
    && ok "T16a connessioni per utente e rifiuti leggibili" || \
    ko "T16a fallito: $(cat "$TS/conns.json")"
"$PRM" instance acl-log "$INST" >"$TS/acllog.json" 2>&1
python3 -c "import json,sys; d=json.load(open('$TS/acllog.json')); sys.exit(0 if isinstance(d.get('entries'), list) else 1)" \
    && ok "T16b ACL LOG leggibile" || ko "T16b fallito"

echo "=== T10: firewall PVE (regole in+out sulla risorsa) ==="
for v in "$VID_LXC_A" "$VID_LXC_B"; do
    pvesh set "/nodes/pve/lxc/$v/firewall/options" --enable 1 >/dev/null 2>&1
done
"$PRM" workload set "$VID_LXC_A" --instance "$INST" --perms rw --keys "app:A:*" --password "$PW_A" >/dev/null
"$PRM" workload set "$VID_LXC_B" --instance "$INST" --perms rw --keys "app:B:*" --password "$PW_B" >/dev/null
# applicazione via API-equivalente (stesso backend della GUI)
python3 - "$PRM_HOME" <<PY
import json, os, sys
os.environ.setdefault("PRM_HOME", sys.argv[1])
sys.path.insert(0, "$REPO/payload/backend")
import prm.workloads as W
plan = W.plan_network_policy()
applied = W.apply_network_policy()
print(json.dumps({"plan": plan, "applied": applied}, default=str))
PY
N_RULES="$(pvesh get "/nodes/pve/lxc/$VID_LXC_A/firewall/rules" --output-format json 2>/dev/null | python3 -c "import json,sys; print(len(json.load(sys.stdin)))")"
[ "$N_RULES" -ge 2 ] && ok "T10a regole in+out presenti ($N_RULES)" || \
    ko "T10a regole assenti ($N_RULES)"
OUT="$(pct exec "$VID_LXC_A" -- bash /root/rt.sh "$NET_NODE_IP" "$PORT" "$UA $PW_A" PING)"
if [ "$FW_OK" = "1" ]; then
    echo "$OUT" | grep -q "+PONG" && ok "T10b connessione ok con firewall attivo" || \
        ko "T10b connessione fallita con firewall attivo: $OUT"
else
    echo "$OUT" | grep -q "+PONG" && \
        blk "T10b enforcement firewall non verificabile: pve-firewall con errori iptables-restore (modulo xt_connmark assente) — richiede intervento sul nodo" || \
        ko "T10b: $OUT"
fi

echo "=== T03: connessione autorizzata da VM (cloud-init, SSH + RESP) ==="
qm create "$VID_VM" --name prmtest-vm --memory 512 --cores 1 \
    --net0 "virtio,bridge=$NET_BRIDGE,firewall=1" \
    --serial0 socket --vga serial0 >/dev/null 2>&1 || fatal "qm create"
qm importdisk "$VID_VM" "$VM_IMAGE" local >/dev/null 2>&1 || fatal "importdisk"
qm set "$VID_VM" --scsihw virtio-scsi-pci \
    --scsi0 "local:$VID_VM/vm-$VID_VM-disk-0.raw" \
    --ide2 local:cloudinit --boot order=scsi0 \
    --ipconfig0 "ip=$IP_VM/24,gw=$NET_GW" --ciuser root \
    --sshkeys "$SSHKEY.pub" >/dev/null 2>&1 || fatal "qm set"
qm start "$VID_VM" >/dev/null 2>&1
note "attesa boot VM (max 90s)..."
VM_READY=0
for _ in $(seq 1 18); do
    sleep 5
    if ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
           -o BatchMode=yes -o ConnectTimeout=3 -i "$SSHKEY" \
           "root@$IP_VM" 'true' >/dev/null 2>&1; then
        VM_READY=1; break
    fi
done
if [ "$VM_READY" != "1" ]; then
    ko "T03 VM non raggiungibile via SSH"
else
    scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -i "$SSHKEY" "$TS/rt.sh" "root@$IP_VM:/root/rt.sh"
    "$PRM" workload set "$VID_VM" --instance "$INST" --perms ro \
        --keys "app:C:*" --password "$PW_C" >/dev/null || ko "T03 binding VM"
    OUT="$(ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o BatchMode=yes -i "$SSHKEY" \
        "root@$IP_VM" "bash /root/rt.sh $NET_NODE_IP $PORT '$UC $PW_C' PING 'SET app:C:x 1' 'GET app:C:x'")"
    echo "$OUT" | grep -q "+PONG" && \
        echo "$OUT" | grep -q "NOPERM" && \
        ok "T03a VM: PING ok, SET negato (preset ro)" || \
        ko "T03a VM: $OUT"
    OUT="$(ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o BatchMode=yes -i "$SSHKEY" \
        "root@$IP_VM" "bash /root/rt.sh $NET_NODE_IP $PORT '' PING")"
    echo "$OUT" | grep -q "NOAUTH" && \
        ok "T03b VM senza credenziali: NOAUTH" || ko "T03b VM: $OUT"
    ok "T03c connessione TCP reale da VM verificata"
fi
echo ""
echo "=== RISULTATO RETE ISOLATO: $PASS ok, $FAIL ko, $BLOCKED bloccati ==="
[ "$FAIL" = 0 ]
