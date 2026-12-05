# Report di release 1.4.0

**Data**: 2026-12-05
**Repository**: `/root/pve-redis-distribution`
**Versione**: 1.4.0 (precedente: 1.3.0)
**Stato**: release pronta per l'installazione, **non installata e non distribuita**

---

## 1. Contenuto della release

La 1.4.0 integra tutte le funzionalità sviluppate fino alla fase 7 e le rende
installabili e aggiornabili in sicurezza:

| Ambito | Contenuto |
|---|---|
| Backend | `prm/` completo (23 moduli), incluso `fwstatus.py` per lo stato di enforcement |
| API | `/api/v1/firewall/status`, campi di sicurezza in persistence e network-policy |
| CLI | `prm firewall status [--vmids …]` |
| GUI | badge `CONFIGURED/ENFORCED/BLOCKED`, colonna «Sicurezza», banner, dettaglio istanza |
| Firewall | politica fail-closed completa (nessun falso `ENFORCED`) |
| Workload ACL | binding, revoca/ripristino/rotazione, least-privilege, `guest_bind` |
| Backup / restore | profili, conformità, timer systemd, `LAST_BACKUP` |
| Persistenza | RDB/AOF, fsync, health, latenza |
| Installer | backup pre-upgrade, rollback automatico ed esplicito, modalità `--verify` read-only |

---

## 2. Analisi degli script esistenti

| Script | Stato iniziale | Intervento |
|---|---|---|
| `install.sh` | rilevamento casi A/B/C, journal di rollback in memoria, patch deterministiche | aggiunti backup pre-upgrade **conservato**, `--rollback`, percorsi sovrascrivibili, interruttori di test, correzione `--verify` |
| `upgrade.sh` | inoltrava a `install.sh` senza rollback | riscritto: `--check` arricchito, `--rollback`, `--dry-run`, snapshot, rollback automatico, verifica integrità dati |
| `uninstall.sh` | rimozione selettiva corretta | allineato ai percorsi sovrascrivibili; skip servizi nei test |
| `preflight.sh` | percorsi PVE fissi | percorsi sovrascrivibili; `pveproxy` verificabile in test |

---

## 3. Garanzie di aggiornamento (casi B)

Prima di qualsiasi modifica viene creato `$PRM_HOME/var/upgrade-backups/<timestamp>` (0700) contenente:

- `prm/`, `bin/`, `share/`, `requirements.txt`, `VERSION`
- `VERSION.old` e `VERSION.new` (versione di partenza e di arrivo)
- `pve-ui/` (originali PVE salvati dall'installer)
- `units/` (unit systemd dell'integrazione)
- `pve/` (index.html.tpl, API2.pm, pve-redis.js, Redis.pm correnti)
- `REASON`, `USER`, `PRM_HOME` (tracciabilità)

Riferimento in `$PRM_HOME/var/LAST_UPGRADE_BACKUP`. Retention: ultimi 5
(`PRM_KEEP_UPGRADE_BACKUPS`).

**Mai inclusi**: `/etc/pve-redis`, `/var/lib/pve-redis`, unit `pveredis-*`,
dump Redis. Verificato automaticamente in R12.

### Rollback

| Comando | Effetto |
|---|---|
| `install.sh --rollback` | ripristina l'ultimo backup (o `PRM_ROLLBACK_FROM`) |
| `upgrade.sh --rollback` | idem |
| rollback automatico | attivato da `upgrade.sh` se install o verifica falliscono |

Il rollback ripristina codice, GUI, proxy, unit e file PVE; non tocca mai i dati
Redis né le istanze.

---

## 4. Test eseguiti

### `tests/test_release_1.4.0.sh` — 88 ok, 0 ko

Eseguito in sandbox `/var/lib/prm-release-test.XXXXXX` con percorsi PVE,
systemd e sysctl rediretti; nessuna scrittura sui percorsi reali, nessun
servizio attivato.

| Blocco | Verifica |
|---|---|
| R1 | checksum del payload, JSON dei manifest, allineamento `integration_version`/`VERSION`, esistenza dei file citati |
| R2 | `bash -n` di tutti gli script, presenza di `--rollback` |
| R3 | installazione pulita: VERSION, tag GUI, route API2, permessi `proxy.secret` 0640 e `secret.key` 0600, unit su loopback |
| R4 | reinstallazione idempotente: caso `current`, PRM_HOME invariato |
| R5 | **upgrade da 1.1.0, 1.2.0 e 1.3.0** (9 controlli ciascuno): VERSION aggiornata, dati/ACL/configurazioni/segreti conservati, `redis.conf` personalizzato intatto, unit istanza conservata, backup pre-upgrade creato e completo |
| R6 | rollback esplicito: versione, backend e proxy ripristinati, dati intatti |
| R7 | upgrade interrotto → rollback automatico, dati intatti |
| R8 | Redis di sistema presente: processi invariati |
| R9 | configurazioni personalizzate: dati conservati, codice riallineato, retention rispettata |
| R10 | disinstallazione: rimuove solo GUI/proxy/secret e ripristina i file PVE; conserva configurazioni, dati, unit istanza e store |
| R11 | reinstallazione dopo disinstallazione |
| R12 | backup pre-upgrade completi e privi di dati Redis |
| R13 | fail-closed: manager su loopback, installer non tocca il firewall, nessun `bind 0.0.0.0` |
| R14 | `--verify` read-only: nessun rollback, nessuna modifica a dati o file PVE |

### Altre suite

| Comando | Esito |
|---|---|
| `bash tests/run-tests.sh` | **37 ok, 0 ko** |
| `python3 tests/test_fwstatus.py` | 33 ok |
| `bash preflight.sh` (nodo reale) | preflight completato, sistema pronto |
| `bash install.sh --dry-run` (nodo reale) | nessuna modifica applicata |
| `bash install.sh --verify` (nodo reale) | read-only, nessun rollback (1.1.0 installata) |
| `python3 -m compileall -q payload/backend/prm` | OK |
| `node --check payload/gui/pve-redis.js` | OK |

---

## 5. Difetti trovati e corretti durante la preparazione

| # | Difetto | Correzione |
|---|---|---|
| D1 | `--verify` falliva per un'installazione non ancora aggiornata e attivava il **rollback automatico** in modalità read-only | il trap di rollback ora esclude `--verify` e `--rollback`; test R14 |
| D2 | `preflight.sh` ignorava i percorsi PVE sovrascrivibili e bloccava i test isolati | usa `PRM_PVE_MANAGER_DIR` / `PRM_PVE_PERL_DIR` |
| D3 | `pveproxy` non verificabile in ambienti senza il servizio | skip dichiarato con `PRM_SKIP_PVE_CHECKS=1` |
| D4 | directory `$PVE_MANAGER_DIR/js`, `$PVE_PERL_DIR/API2` e `$SYSCTL_DIR` non create dall'installer | creazione esplicita prima della scrittura |
| D5 | `integrity_current` confrontava le unit systemd anche quando non vengono scritte (test) | confronto saltato se `PRM_TEST_SKIP_UNITS=1` |
| D6 | `upgrade.sh` non aveva rollback né verifica di integrità dei dati | riscritto con trap, snapshot e controlli espliciti |

---

## 6. Compatibilità

| Voce | Valore |
|---|---|
| Proxmox VE | 9.3.1 (build `4cbab754a7da645d`), serie 9.x |
| Debian | 13.8 (trixie) |
| Architettura | `x86_64` (altre architetture bloccano l'installazione) |
| Kernel | `7.0.14-8-pve` (in esecuzione) / `7.0.14-31-pve` (installato) |
| Python | ≥ 3.11 (venv dedicato) |
| Redis | 8.0.2-3+deb13u3 (pacchetto di sistema) |
| Perl | moduli `HTTP::Request`, `JSON`, `LWP::UserAgent`, `URI::Escape` |
| Dipendenze apt | `redis-server`, `redis-tools`, `python3-venv`, `openssl` |

Verifica delle ancore: l'installer controlla la presenza delle ancore esatte in
`index.html.tpl` e `API2.pm` **prima** di qualsiasi modifica; se la struttura
non corrisponde si interrompe senza toccare nulla (testato con `exit 2`).

---

## 7. Sicurezza e fail-closed

- Il manager resta in ascolto **solo su loopback** (`127.0.0.1:8443`); l'installer
  verifica attivamente che la porta non sia su `0.0.0.0`.
- L'installer non esegue alcun comando `iptables`/`nft` e non modifica il
  firewall.
- Nessun `bind 0.0.0.0` nel payload.
- Lo stato firewall resta `BLOCKED` sul nodo attuale e il manager non dichiara
  mai sicura una connessione con enforcement non verificato.

---

## 8. Stato effettivo del nodo

| Voce | Stato |
|---|---|
| Manager installato | **1.1.0** (invariato, non aggiornato) |
| Installazione 1.4.0 | **non eseguita** |
| `vm.overcommit_memory` | 1 (già impostato, invariato) |
| `pve-firewall` / `proxmox-firewall` | entrambi attivi (backend ambiguo → firewall `BLOCKED`) |
| Kernel in esecuzione | `7.0.14-8-pve` — `/lib/modules/7.0.14-8-pve` assente, `connmark` mancante |
| Firewall enforcement | `blocked`, `secure=false` |

Il firewall resta **`BLOCKED`**: la risoluzione richiede il riavvio del nodo sul
kernel installato e la normalizzazione del backend. Nessuna forzatura è stata
introdotta.

---

## 9. Limitazioni residue

1. **Firewall `BLOCKED`**: richiede riavvio sul kernel `7.0.14-31-pve` (fuori
   dagli obiettivi di questa fase). Lasciato esplicitamente `BLOCKED`.
2. **Upgrade in sandbox**: la matrice R5–R11 usa una superficie PVE simulata e
   salta l'attivazione dei servizi. L'E2E completo in container è coperto da
   `tests/test-installer-e2e.sh` (non eseguito in questa fase).
3. **nftables**: verificato con dati controllati; non validato su nodo con nft
   realmente attivo.
4. **WebUI/ExtJS**: il rendering non è verificabile senza un'istanza PVE
   completa; è verificato che lo script sia servito e referenziato.
5. Le variabili `PRM_*` di override percorsi sono pensate per i test: su un nodo
   reale non vanno impostate (default = percorsi di sistema).

---

## 10. File modificati

| File | Intervento |
|---|---|
| `install.sh` | backup pre-upgrade conservato, `--rollback`, `upgrade_rollback()`, percorsi sovrascrivibili, interruttori di test, correzione trap `--verify`, creazione directory |
| `upgrade.sh` | riscritto: `--check`/`--rollback`/`--dry-run`, snapshot, rollback automatico, verifica integrità |
| `uninstall.sh` | percorsi sovrascrivibili, skip servizi nei test |
| `preflight.sh` | percorsi PVE sovrascrivibili, `pveproxy` saltabile in test |
| `tests/test_release_1.4.0.sh` | **nuovo**: 88 verifiche di release |
| `tests/run-tests.sh` | aggiunto il test di release e il controllo di sintassi |
| `payload/VERSION` | 1.3.0 → 1.4.0 |
| `manifest/compatibility.json` | versione 1.4.0 + voce di verifica fase 8 |
| `manifest/files.json` | 23 moduli, directory `upgrade-backups` |
| `manifest/checksums.sha256` | rigenerato (38 file) |
| `README.md`, `README.en.md` | modalità upgrade/rollback, backup pre-upgrade, test di release |
| `CHANGELOG.md` | voce 1.4.0 completa |
| `RELEASE-1.4.0-REPORT.md` | questo report |

---

## 11. Installazione e deploy

- **Nessun deploy** effettuato.
- **Nessuna installazione** o aggiornamento del manager live.
- Il manager in esecuzione resta la 1.1.0.

### Comando per installare la release

```bash
cd /root/pve-redis-distribution && bash upgrade.sh
```

In alternativa, per una verifica preventiva senza modifiche:

```bash
cd /root/pve-redis-distribution && bash upgrade.sh --check && bash install.sh --dry-run
```

Rollback immediato in caso di problemi:

```bash
cd /root/pve-redis-distribution && bash upgrade.sh --rollback
```
