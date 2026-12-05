#!/usr/bin/env bash
# ============================================================================
# pve-redis-integration — test automatici (senza modificare il sistema)
#
# 1. sintassi bash di tutti gli script
# 2. sintassi JS della GUI e Python del backend
# 3. integrità checksum del payload
# 4. idempotenza e sicurezza delle patch (su fixture temporanee, con
#    verifica che ancore mancanti = nessuna modifica + codice 2)
# 5. preflight e dry-run SOLO se eseguiti su un nodo PVE come root
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

PASS=0
FAIL=0
ok()  { PASS=$((PASS + 1)); echo "  [OK]   $1"; }
ko()  { FAIL=$((FAIL + 1)); echo "  [FAIL] $1"; }

echo "=== 1. sintassi bash ==="
for f in install.sh uninstall.sh upgrade.sh preflight.sh \
         payload/backend/bin/prm-ui-patch tools/gen-checksums.sh \
         tests/test-installer-e2e.sh tests/dr_isolated.sh \
         tests/net_isolated.sh tests/test_release_1.4.0.sh \
         tests/test_readonly_modes.sh tools/pre-upgrade-backup.sh; do
    if bash -n "$f" 2>/dev/null; then ok "bash -n $f"; else ko "bash -n $f"; fi
done

echo "=== 2. sintassi JS e Python ==="
if command -v node >/dev/null 2>&1; then
    node --check payload/gui/pve-redis.js && ok "node --check pve-redis.js" \
        || ko "node --check pve-redis.js"
else
    echo "  [skip] node non disponibile"
fi
python3 -m compileall -q payload/backend/prm && ok "compileall backend" || ko "compileall backend"
find payload/backend/prm -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
# nessun artefatto di test deve restare nel payload
if [ -e payload/backend/var/store.json ] || [ -e payload/backend/var/store.json.lock ]; then
    ko "artefatti di test nel payload (payload/backend/var)"
else
    ok "payload pulito (nessun store di test)"
fi

echo "=== 3a. modalità read-only (nessuna scrittura) ==="
if out="$(bash tests/test_readonly_modes.sh 2>&1)"; then
    ok "read-only ($(echo "$out" | sed -n 's/.*RISULTATO READ-ONLY: \(.*\)/\1/p'))"
else
    ko "read-only (eseguire tests/test_readonly_modes.sh)"
fi

echo "=== 3. integrità checksum ==="
if bash tests/verify-checksums.sh >/dev/null 2>&1; then ok "checksum payload"; else ko "checksum payload"; fi
if bash tests/test-checksum-regression.sh >/dev/null 2>&1; then ok "regressione checksum (4 classi di errore)"; else ko "regressione checksum"; fi

echo "=== 3b. test unitari backend (fase 2 + fase 3) ==="
if python3 tests/test_phase2.py >/dev/null 2>&1; then ok "test fase 2 (auth/ACL/firewall/metriche)"; else ko "test fase 2"; fi
if python3 tests/test_phase3.py >/dev/null 2>&1; then ok "test fase 3 (default auth/clone/requirepass/store/backup)"; else ko "test fase 3"; fi
if python3 tests/test_phase4.py >/dev/null 2>&1; then ok "test fase 4 (redact/mask/memory/orfani/AOF/store)"; else ko "test fase 4"; fi
if python3 tests/test_persistence.py >/dev/null 2>&1; then ok "test persistenza (profili/conformità/LAST_BACKUP/timer)"; else ko "test persistenza"; fi
if python3 tests/test_backup_timer.py >/dev/null 2>&1; then ok "test timer backup (sync/policy/unit)"; else ko "test timer backup"; fi
if python3 tests/test_workloads.py >/dev/null 2>&1; then ok "test workload (perms/guest_bind/revoca/network-policy)"; else ko "test workload"; fi
if python3 tests/test_fwstatus.py >/dev/null 2>&1; then ok "test enforcement firewall (configured/enforced/blocked fail-closed)"; else ko "test enforcement firewall"; fi
if python3 tests/test_concurrency.py >/dev/null 2>&1; then ok "concorrenza interprocesso (150 aggiornamenti)"; else ko "concorrenza interprocesso"; fi
if [ -x /root/pve-redis-manager/venv/bin/python ]; then
    /root/pve-redis-manager/venv/bin/python tests/test_api_routes.py >/dev/null 2>&1 \
        && ok "rotte API (nessuno shadowing wildcard)" || ko "rotte API"
    /root/pve-redis-manager/venv/bin/python tests/test_phase4_api.py >/dev/null 2>&1 \
        && ok "API fase 4 (HMAC proxy, boot_test gate)" || ko "API fase 4"
else
    echo "  [skip] venv manager non presente (test API)"
fi

echo "=== 4. patch: idempotenza e rifiuto su ancore mancanti ==="
TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT

# fixture index.html.tpl (solo l'ancora nativa)
cat > "$TMPD/index.html.tpl" <<'EOF'
    <script type="text/javascript" src="/pve2/ext6/locale/locale-en.js?ver=7.0.0"></script>
    <script type="text/javascript">
    if (typeof(PVE) === 'undefined') PVE = {};
EOF

# fixture API2.pm (solo le ancore native)
cat > "$TMPD/API2.pm" <<'EOF'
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
EOF

cp "$TMPD/index.html.tpl" "$TMPD/t1.orig"
cp "$TMPD/API2.pm" "$TMPD/a1.orig"

python3 payload/patches/patch-index-html.py "$TMPD/index.html.tpl" "1.0.0" >/dev/null 2>&1 \
    && ok "patch index 1ª esecuzione" || ko "patch index 1ª esecuzione"
grep -q 'pve-redis.js?ver=1.0.0' "$TMPD/index.html.tpl" \
    && ok "tag script inserito" || ko "tag script inserito"
python3 payload/patches/patch-index-html.py "$TMPD/index.html.tpl" "1.0.0" >/dev/null 2>&1 \
    && ok "patch index 2ª esecuzione (idempotente)" || ko "patch index idempotente"
# verifica: una sola occorrenza del tag
[ "$(grep -c 'pve-redis.js' "$TMPD/index.html.tpl")" = 1 ] \
    && ok "nessun tag duplicato" || ko "tag duplicati"

python3 payload/patches/patch-api2.pm.py "$TMPD/API2.pm" >/dev/null 2>&1 \
    && ok "patch API2 1ª esecuzione" || ko "patch API2 1ª esecuzione"
grep -q 'use PVE::API2::Redis;' "$TMPD/API2.pm" && ok "use inserito" || ko "use inserito"
python3 payload/patches/patch-api2.pm.py "$TMPD/API2.pm" >/dev/null 2>&1 \
    && ok "patch API2 2ª esecuzione (idempotente)" || ko "patch API2 idempotente"
[ "$(grep -c 'API2::Redis' "$TMPD/API2.pm")" = 2 ] \
    && ok "nessuna riga duplicata in API2.pm" || ko "righe duplicate in API2.pm"

# fixture incompatibile: ancore mancanti → nessuna modifica + exit 2
echo "file senza ancore" > "$TMPD/bad.tpl"
before="$(sha256sum "$TMPD/bad.tpl" | cut -d' ' -f1)"
python3 payload/patches/patch-index-html.py "$TMPD/bad.tpl" "1.0.0" >/dev/null 2>&1 && rc=0 || rc=$?
after="$(sha256sum "$TMPD/bad.tpl" | cut -d' ' -f1)"
if [ "$rc" = 2 ] && [ "$before" = "$after" ]; then
    ok "ancore mancanti: exit 2 e file NON modificato"
else
    ko "ancore mancanti: comportamento errato (rc=$rc)"
fi

echo "=== 5. preflight sul nodo corrente (solo se PVE root) ==="
if [ "$(id -u)" = 0 ] && [ -d /etc/pve ]; then
    if bash preflight.sh >/dev/null 2>&1; then ok "preflight su questo nodo"; else ko "preflight su questo nodo"; fi
    if bash install.sh --dry-run >/dev/null 2>&1; then ok "install.sh --dry-run"; else ko "install.sh --dry-run"; fi
else
    echo "  [skip] non root o non PVE"
fi

echo "=== 6. DR isolato (solo con PRM_DR_ISOLATED=1) ==="
if [ "${PRM_DR_ISOLATED:-0}" = "1" ]; then
    if bash tests/dr_isolated.sh >/dev/null 2>&1; then
        ok "DR isolato (profili/persistenza/kill-9/backup/timer/retention/allarmi)"
    else
        ko "DR isolato (vedi output di tests/dr_isolated.sh)"
    fi
else
    echo "  [skip] DR isolato non richiesto (PRM_DR_ISOLATED=1 per eseguirlo)"
fi

echo "=== 6b. release 1.4.0 (install/upgrade/rollback/uninstall isolati) ==="
if [ "${PRM_RELEASE_TESTS:-1}" = "1" ]; then
    if out="$(bash tests/test_release_1.4.0.sh 2>&1)"; then
        ok "release 1.4.0 ($(echo "$out" | sed -n 's/.*RISULTATO RELEASE: \(.*\)/\1/p'))"
    else
        ko "release 1.4.0 (eseguire tests/test_release_1.4.0.sh -v)"
    fi
else
    echo "  [skip] test di release disattivati (PRM_RELEASE_TESTS=0)"
fi

echo "=== 7. Rete isolata VM/LXC (solo con PRM_NET_ISOLATED=1) ==="
if [ "${PRM_NET_ISOLATED:-0}" = "1" ]; then
    if bash tests/net_isolated.sh >/dev/null 2>&1; then
        ok "Rete isolata (guest_bind/ACL/revoca/firewall/link_down, VM+LXC reali)"
    else
        ko "Rete isolata (vedi output di tests/net_isolated.sh)"
    fi
else
    echo "  [skip] Rete isolata non richiesta (PRM_NET_ISOLATED=1 per eseguirla; crea VM/LXC temporanee)"
fi

echo ""
echo "=== RISULTATO: $PASS ok, $FAIL ko ==="
[ "$FAIL" = 0 ]
