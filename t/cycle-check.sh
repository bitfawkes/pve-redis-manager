#!/bin/bash
# Verifica completa e ripetibile dei due Manager.
# Un ciclo e' valido solo se TUTTI i controlli passano.
# Nessuna operazione distruttiva: nessuna scrittura, nessun restart,
# nessuna modifica a Redis o a KoInIuM.
set -uo pipefail

RM=/root/pve-redis-manager
RAM=/root/pve-ram-manager
FAIL=0
FAILED=""

# Pulizia: le variabili PRM_* residue puntano a sandbox temporanee inesistenti
# e farebbero fallire i test di parita' (caps mancante).
unset PRM_DATA_HOME PRM_SYS_DATA_DIR PRM_SYS_LOG_DIR PRM_SYS_RUN_DIR \
      PRM_SYS_CONF_DIR PRM_SYS_UNIT_DIR PRM_TMPFILES_SKIP PRM_READONLY

chk() {
    local name="$1"; shift
    if "$@" >/dev/null 2>&1; then
        printf '  OK   %s\n' "$name"
    else
        printf '  FAIL %s\n' "$name"
        FAIL=$((FAIL+1)); FAILED="$FAILED $name"
    fi
}

note() { printf '  ..   %s\n' "$1"; }

echo "=================== CICLO $1 ==================="

# ---------------------------------------------------------------- 1. repo
echo "[1] repository"
chk "working tree pulito (redis)" bash -c "cd $RM && [ -z \"\$(git status --porcelain)\" ]"
chk "working tree pulito (ram)"   bash -c "cd $RAM && [ -z \"\$(git status --porcelain)\" ]"
chk "HEAD == origin/main (redis)" bash -c "cd $RM && [ \"\$(git rev-parse HEAD)\" = \"\$(git rev-parse origin/main)\" ]"
chk "HEAD == origin/main (ram)"   bash -c "cd $RAM && [ \"\$(git rev-parse HEAD)\" = \"\$(git rev-parse origin/main)\" ]"

# --------------------------------------------------- 2. compilazione Perl
echo "[2] compilazione moduli Perl"
chk "moduli Redis compilano" bash -c "
  cd $RM
  for f in \$(find src/PVE -name '*.pm'); do
    perl -Isrc -c \"\$f\" >/dev/null 2>&1 || exit 1
  done
  exit 0"
chk "API2::Redis compila"      perl -c "$RM/payload/perl/PVE/Redis.pm"
chk "moduli RAM compilano" bash -c "
  cd $RAM
  for f in \$(find src/PVE -name '*.pm'); do
    perl -Isrc -c \"\$f\" >/dev/null 2>&1 || exit 1
  done
  exit 0"
chk "taint mode www-data" bash -c "
  su -s /bin/sh www-data -c 'perl -T -c /usr/share/perl5/PVE/API2/Redis.pm' \
    >/dev/null 2>&1"

# ----------------------------------------------------- 3. installazione
echo "[3] corrispondenza repository/installazione"
chk "Instances.pm installato"  diff -q "$RM/src/PVE/RedisManager/Instances.pm" /usr/share/perl5/PVE/RedisManager/Instances.pm
chk "Store.pm installato"      diff -q "$RM/src/PVE/RedisManager/Store.pm"     /usr/share/perl5/PVE/RedisManager/Store.pm
chk "Acl.pm installato"        diff -q "$RM/src/PVE/RedisManager/Acl.pm"       /usr/share/perl5/PVE/RedisManager/Acl.pm
chk "Backup.pm installato"     diff -q "$RM/src/PVE/RedisManager/Backup.pm"    /usr/share/perl5/PVE/RedisManager/Backup.pm
chk "API2/Redis.pm installato" diff -q "$RM/payload/perl/PVE/Redis.pm"         /usr/share/perl5/PVE/API2/Redis.pm
chk "pve-redis.js installato"  diff -q "$RM/payload/gui/pve-redis.js"          /usr/share/pve-manager/js/pve-redis.js
chk "RAM binario installato"   diff -q "$RAM/src/bin/pve-rammanager"           /usr/bin/pve-rammanager
chk "RAMManager.pm installato" diff -q "$RAM/src/PVE/RAMManager.pm"            /usr/share/perl5/PVE/RAMManager.pm
chk "API2/RAMManager.pm"       diff -q "$RAM/src/PVE/API2/RAMManager.pm"       /usr/share/perl5/PVE/API2/RAMManager.pm
chk "Service/RAMManager.pm"    diff -q "$RAM/src/PVE/Service/RAMManager.pm"    /usr/share/perl5/PVE/Service/RAMManager.pm
for f in "$RAM"/src/ui/*.js; do
  b=$(basename "$f")
  chk "ui/$b installato" diff -q "$f" "/usr/share/pve-manager/js/pve-$b"
done

# ---------------------------------------------------------- 4. suite test
echo "[4] suite di test"
REDIS_T=$(cd "$RM" && prove -r t/ 2>&1 | tail -12)
if echo "$REDIS_T" | grep -q '^Result: PASS'; then
  N=$(echo "$REDIS_T" | grep -oP 'Tests=\K[0-9]+' | head -1)
  note "redis: $N test verdi"
else
  printf '  FAIL suite redis\n'; FAIL=$((FAIL+1)); FAILED="$FAILED suite-redis"
  echo "$REDIS_T" | sed 's/^/       /'
fi
RAM_T=$(cd "$RAM" && prove -r t/ 2>&1 | tail -8)
if echo "$RAM_T" | grep -q '^Result: PASS'; then
  N=$(echo "$RAM_T" | grep -oP 'Tests=\K[0-9]+' | head -1)
  note "ram: $N test verdi"
else
  printf '  FAIL suite ram\n'; FAIL=$((FAIL+1)); FAILED="$FAILED suite-ram"
  echo "$RAM_T" | sed 's/^/       /'
fi

# ------------------------------------------------- 5. servizi systemd
echo "[5] servizi systemd"
for u in pveproxy pvedaemon pvestatd pveredis-koinium.service pve-rammanager.service; do
  chk "$u attivo" systemctl is-active "$u"
done
# Solo le unit dei due Manager: il sistema ha unit fallite preesistenti e
# non correlate (backup-host.service, multipathd.service, swapfile.swap)
# che non devono essere attribuite a questo lavoro.
chk "nessuna unit pveredis-* in failed" bash -c "
  ! systemctl list-units --state=failed --no-legend 2>/dev/null \
    | grep -qE 'pveredis-|pve-rammanager|pve-redis'"
chk "nessuna unit pveredis-* fantasma" bash -c "
  ! systemctl list-units --all --no-legend 2>/dev/null \
    | grep -qE 'pveredis-.*not-found'"
# Le unit pveredis-backup-<istanza> sono i timer di backup pianificato delle
# istanze esistenti, non istanze: vanno escluse.
chk "nessuna istanza Redis oltre koinium" bash -c '
  n=$(systemctl list-units --all --no-legend 2>/dev/null \
      | grep -oP "pveredis-\K[a-z0-9-]+(?=\.service)" \
      | grep -v "^backup-" | sort -u | tr "\n" " ")
  [ "$n" = "koinium " ]'
chk "nessun symlink systemd orfano" bash -c '
  for l in /etc/systemd/system/*.wants/*.service \
           /etc/systemd/system/*.wants/*.timer; do
    [ -L "$l" ] || continue
    case "$l" in
      *pveredis*|*pve-rammanager*) [ -e "$l" ] || exit 1 ;;
    esac
  done
  exit 0'

# ------------------------------------------------------------- 6. API
echo "[6] API e autorizzazioni"
chk "GET /redis/system/info" bash -c "
  pvesh get /redis/system/info --output-format json 2>/dev/null | grep -q '\"protected_route\":1'"
chk "GET /redis/instances" bash -c "
  pvesh get /redis/instances --output-format json 2>/dev/null | grep -q 'koinium'"
chk "GET /redis/workloads" bash -c "
  pvesh get /redis/workloads --output-format json 2>/dev/null | grep -q 'vmid'"
chk "GET /rammanager/config" bash -c "
  pvesh get /rammanager/config --output-format json 2>/dev/null | grep -q 'containers'"
chk "GET /rammanager/containers" bash -c "
  pvesh get /rammanager/containers --output-format json 2>/dev/null | grep -q 'vmid'"
chk "RAM API restituisce molti container" bash -c "
  n=\$(pvesh get /rammanager/containers --output-format json 2>/dev/null \
      | grep -o '\"vmid\"' | wc -l)
  [ \"\$n\" -gt 100 ]"
chk "installato = repository (euid route)" bash -c "
  cd $RM && ! grep -rq 'PRM_SKIP_INSTANCE_GUARD' src/"

# ------------------------------------------------------- 7. produzione
echo "[7] stato di produzione (sola lettura)"
chk "KoInIuM attivo" systemctl is-active pveredis-koinium.service
PWPATH=/etc/pve-redis/koinium/redis.conf
chk "KoInIuM risponde a PING" bash -c "
  PW=\$(grep -oP '^requirepass \K.*' $PWPATH 2>/dev/null)
  [ \"\$(redis-cli -p 6400 -a \"\$PW\" --no-auth-warning PING 2>/dev/null)\" = PONG ]"
chk "KoInIuM ha dati" bash -c "
  PW=\$(grep -oP '^requirepass \K.*' $PWPATH 2>/dev/null)
  n=\$(redis-cli -p 6400 -a \"\$PW\" --no-auth-warning DBSIZE 2>/dev/null \
      | tr -dc '0-9')
  [ -n \"\$n\" ] && [ \"\$n\" -gt 100000 ]"
chk "KoInIuM persiste senza errori" bash -c "
  PW=\$(grep -oP '^requirepass \K.*' $PWPATH 2>/dev/null)
  redis-cli -p 6400 -a \"\$PW\" --no-auth-warning INFO persistence 2>/dev/null \
    | grep -q 'rdb_last_bgsave_status:ok'"
chk "radici root:root 755" bash -c "
  for d in /var/lib/pve-redis /var/log/pve-redis /run/pve-redis; do
    [ \"\$(stat -c '%U:%G %a' \$d)\" = 'root:root 755' ] || exit 1
  done"
chk "nessuna directory orfana" bash -c "
  ! ls -d /var/lib/pve-redis/*restore-bak* 2>/dev/null | grep -q ."
chk "Store contiene solo koinium" bash -c "
  pvesh get /redis/instances --output-format json 2>/dev/null \
    | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if [i[\"name\"] for i in d]==[\"koinium\"] else 1)'"

# ------------------------------------------------------------ 8. WebGUI
echo "[8] WebGUI"
chk "HTTP 200" bash -c "
  [ \"\$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8006/)\" = 200 ]"
chk "pve-redis.js servito" bash -c "
  curl -sk https://127.0.0.1:8006/pve2/js/pve-redis.js 2>/dev/null | grep -q 'PVE.redis'"
chk "pve-rammanager.js servito" bash -c "
  curl -sk https://127.0.0.1:8006/pve2/js/pve-rammanager.js 2>/dev/null \
    | grep -q 'rammanager'"

echo "---------------------------------------------------"
if [ "$FAIL" -eq 0 ]; then
    echo "ESITO CICLO $1: PASS"
    exit 0
else
    echo "ESITO CICLO $1: FAIL ($FAIL controlli:$FAILED)"
    exit 1
fi
