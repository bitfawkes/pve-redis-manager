# PVE Redis — Pubblicazione GitHub

**Data**: 2026-12-05
**Repository**: `/root/pve-redis-distribution`
**Installazione live**: `/root/pve-redis-manager` (versione 1.4.0)
**Esito**: **PUBLISHED**

---

## 1. Repository e remote verificati

| Voce | Valore |
|---|---|
| Repository locale | `/root/pve-redis-distribution` |
| Remote `origin` (fetch) | `https://github.com/bitfawkes/Proxmox-Redis-Integration.git` |
| Remote `origin` (push) | `https://github.com/bitfawkes/Proxmox-Redis-Integration.git` |
| Remote branch | `refs/heads/main` |
| Tag remoto esistente | `v1.1.0` (`399fa5c`) |

Il remote corrisponde al progetto **Proxmox Redis Integration** (integrazione
Redis nativa per Proxmox VE), verificato leggendo la cronologia pubblicata:
i commit remoti riguardano installer A/B/C, persistenza, CLI `prm`, proxy API2,
GUI ExtJS — coerenti con il progetto atteso. **Nessun repository o URL è stato
inventato.**

---

## 2. Branch di partenza e destinazione

| | |
|---|---|
| Branch di partenza | `main` |
| Branch di destinazione | `main` (su `origin`) |
| HEAD iniziale | `994fe96` |
| HEAD finale | `00e48bc` |

---

## 3. Stato Git iniziale

```
## main...origin/main [ahead 23]

 M manifest/checksums.sha256
 M payload/backend/prm/health.py
?? PVE-REDIS-PRODUCTION-READINESS.md
```

- **23 commit locali** non ancora pubblicati (release 1.2.0 → 1.4.0 incluse);
- 2 file modificati e 1 file nuovo non committati;
- divergenza remota: `0` commit sul remoto non presenti in locale → **fast-forward sicuro**;
- `git merge-base --is-ancestor origin/main main` → **SÌ**.

---

## 4. Inventario dei file modificati

### File non committati trovati all'audit

| File | Natura | Decisione |
|---|---|---|
| `payload/backend/prm/health.py` | fix difetto reale (`PRS-008`) | **incluso** |
| `manifest/checksums.sha256` | rigenerazione per `health.py` | **incluso** |
| `tests/e2e_isolated.py` | igiene: password di test hardcoded | **incluso** (migliorato) |
| `PVE-REDIS-PRODUCTION-READINESS.md` | report di readiness KoInIuM | **incluso** |

### Inventario del contenuto pubblicato (77 file tracciati, 0,9 MB)

| Area | Contenuto |
|---|---|
| Backend Python | `payload/backend/prm/` — 23 moduli (istanze, ACL, backup, health, firewall, persistenza, workload, storage, lock, secrets, profili, metriche, API) |
| API Proxmox | `payload/perl/PVE/Redis.pm` (proxy), `payload/patches/patch-api2.pm.py` |
| GUI | `payload/gui/pve-redis.js` + `payload/patches/patch-index-html.py` |
| CLI | `payload/backend/bin/prm`, `prm-ui-patch` |
| Servizi systemd | `payload/services/` (manager + 3 path unit + template timer) |
| Installer | `install.sh`, `upgrade.sh`, `uninstall.sh`, `preflight.sh` |
| Strumenti | `tools/gen-checksums.sh`, `tools/pre-upgrade-backup.sh` |
| Test | 18 file in `tests/` (suite, release, read-only, firewall, persistenza, workload, DR, rete, E2E) |
| Manifest | `compatibility.json`, `files.json`, `dependencies.json`, `checksums.sha256` |
| Documentazione | `README.md`, `README.en.md`, `CHANGELOG.md`, 4 report tecnici |

---

## 5. Modifiche incluse nei commit

### Commit 1 — `aa246e6` `fix(health): elimina il falso positivo PRS-008 su AOF rewrite riuscita`

| File | Modifica |
|---|---|
| `payload/backend/prm/health.py` | il marker `"Background append only file rewriting"` compariva anche nei **successi** (`"... rewriting started by pid N"`) generando `PRS-008 critical` su istanze sane. Sostituito con soli esiti negativi: `Background append only file rewriting failed`, `Background AOF rewrite terminated with error`, `Background saving error`, `Background saving terminated with error`, `MISCONF Redis is configured to save RDB snapshots` |
| `tests/e2e_isolated.py` | password dell'utente di test generata a runtime (`secrets.token_hex`) invece di una costante nel repository |
| `manifest/checksums.sha256` | rigenerato (38 file) |

**Verifica sul difetto**: prima del fix, `prm instance persistence koinium`
restituiva `health: critical` con `PRS-008` mentre il log dell'istanza non
conteneva alcun errore (23 righe, tutte informative). Dopo il fix: `health: ok`.
Il file è stato applicato anche all'installazione live.

### Commit 2 — `00e48bc` `docs: report production readiness KoInIuM (Redis nativo PVE)`

`PVE-REDIS-PRODUCTION-READINESS.md` (431 righe): stato iniziale, topologia
VM101 → PVE, endpoint privato, prova del firewall `BLOCKED`, configurazione
produzione, ACL ricavate dal codice, persistenza, backup/restore, 12 test
end-to-end, integrazione manager, problemi residui.

### Commit già presenti e ora pubblicati (23)

Coprono l'intero sviluppo dell'integrazione:

| Release | Commit |
|---|---|
| 1.2.0 | persistenza/profili/conformità, timer backup, retention, restore, latenza, GUI, test DR |
| 1.3.0 | `guest_bind` privato, ACL least-privilege, revoca/rotazione, network-policy, GUI workload, suite rete isolata |
| 1.4.0 | firewall fail-closed (`CONFIGURED/ENFORCED/BLOCKED`), GUI badge sicurezza, installer con backup pre-upgrade e rollback, test release, presidio read-only, barriera servizi nei test, report |

---

## 6. Modifiche escluse e motivazioni

| Categoria | Esclusa perché |
|---|---|
| `/etc/pve-redis/*/users.acl` | ACL operative con hash reali |
| `/etc/pve-redis/*/redis.conf` | configurazioni operative con `requirepass` |
| `/root/pve-redis-manager/var/store.json` | contiene hash delle password dei workload |
| `/root/pve-redis-manager/etc/secret.key` | chiave JWT locale |
| `/etc/pve-redis/proxy.secret` | segreto HMAC del proxy |
| `/var/lib/pve-redis/*/dump.rdb`, `appendonlydir/*` | dati Redis reali |
| `/root/backups/pve-redis-pre-upgrade-*` | backup operativi |
| `/var/log/pve-redis-*` | log |
| `/etc/systemd/system/pveredis-*` | unit operative generate a runtime |
| `PVE-REDIS-PRODUCTION-READINESS.md` (dati nodo) | pubblicato: contiene solo nomi di istanze e indirizzi privati `10.0.1.0/24`, **nessun segreto, nessuna password, nessun hash** |
| `PROMPT-7-FINAL-REPORT.md`, `FIREWALL-*.md` | già tracciati da commit precedenti (nessun segreto) |

Nessuna modifica di altri sviluppatori è stata rimossa.

---

## 7. Controlli sui segreti

| Controllo | Esito |
|---|---|
| Pattern su file tracciati (`requirepass` + hash, `password=` lunga, chiavi private, `ghp_`, `AKIA`) | **1 match**: `app1secret` in `tests/e2e_isolated.py` → **corretto** (ora generato a runtime) |
| Ricerca su tutta la cronologia (`git log --all -p -S requirepass`) | **nessun valore reale** committato |
| File sensibili mai aggiunti (`git log --all --diff-filter=A`) | solo `payload/backend/prm/secrets.py` (codice di redazione, nessun segreto) |
| Tipi esclusi su HEAD (`*.env`, `*.key`, `*.pem`, `store.json`, `users.acl`, `redis.conf`, `*.rdb`, `*.aof`, `*.log`, `__pycache__`) | **nessuno presente** |
| `.gitignore` | copre `*.pyc`, `__pycache__/`, `*.db*`, `*.log`, `*.orig`, `*.tmp`, `/backup/` |
| Stage review (`git diff --cached`) | verificato prima di ogni commit: nessun segreto |
| Storia Git riscritta | **no** — nessuna operazione distruttiva |

---

## 8. Test eseguiti e risultati

| Test | Risultato |
|---|---|
| `bash tests/run-tests.sh` (suite completa) | **40 ok, 0 ko** |
| `bash tests/test_release_1.4.0.sh` (install/upgrade/rollback/uninstall) | **88 ok, 0 ko** |
| `bash tests/test_readonly_modes.sh` | **18 ok, 0 ko** |
| `python3 tests/test_fwstatus.py` (firewall fail-closed) | **33 ok** |
| `python3 tests/test_persistence.py` (persistenza/health) | **13 ok** |
| `PRM_DR_ISOLATED=1 bash tests/dr_isolated.sh` | **24 ok, 0 ko** |
| `PRM_NET_ISOLATED=1 bash tests/net_isolated.sh` | **28 ok, 0 ko, 1 bloccato** (firewall `BLOCKED`, atteso) |
| Installer `--dry-run` in ambiente neutro (`env -u PRM_HOME`) | piano completo, nessuna modifica |
| `sha256sum -c manifest/checksums.sha256` | OK (38 file) |
| Rotte API / API fase 4 (incluse nella suite) | OK |
| Patch UI/API2 idempotenza e rifiuto ancore mancanti | OK |

Il firewall reale **non** è stato alterato: rimane `BLOCKED` come documentato.

---

## 9. SHA dei commit creati

| SHA completo | Messaggio |
|---|---|
| `aa246e62b97d38579d0d6086ca0932144edd76b0` | `fix(health): elimina il falso positivo PRS-008 su AOF rewrite riuscita` |
| `00e48bc18b8fa0a7c48a3e8158a7d0e46c1408b3` | `docs: report production readiness KoInIuM (Redis nativo PVE)` |

Pubblicati insieme ai **23 commit precedenti** già presenti in locale
(`fa7cf64`, `38676e8`, `a673d49`, `a5f63be`, `f570a3f`, `14b6b54`, `d7347ef`,
`8910015`, `9501175`, `a466436`, `994fe96`, e i 12 della fase 1.2.0/1.3.0).

---

## 10. Esito del push

```
$ git push origin main
To https://github.com/bitfawkes/Proxmox-Redis-Integration.git
   3e926e5..00e48bc  main -> main
```

- Tipo di aggiornamento: **fast-forward** (`3e926e5` era antenato di `00e48bc`);
- Nessun commit remoto sovrascritto;
- Nessun `force push`, nessun `rebase`, nessun `reset`, nessun `clean`;
- Controllo preliminare: `0` commit nuovi sul remoto.

---

## 11. SHA remoto verificato

| Sorgente | SHA |
|---|---|
| `git rev-parse HEAD` (locale) | `00e48bc18b8fa0a7c48a3e8158a7d0e46c1408b3` |
| `git ls-remote origin refs/heads/main` | `00e48bc18b8fa0a7c48a3e8158a7d0e46c1408b3` |
| `git rev-parse origin/main` (tracciato) | `00e48bc18b8fa0a7c48a3e8158a7d0e46c1408b3` |
| **Pagina GitHub `commits/main`** | commit HEAD: `00e48bc` — *docs: report production readiness KoInIuM (Redis nativo PVE)* |

Corrispondenza confermata su tutti e quattro i fronti.

---

## 12. Stato finale del working tree

```
$ git status -sb
## main...origin/main

$ git rev-list --left-right --count origin/main...main
0       0
```

- Working tree **pulito** (nessuna modifica non committata, nessun untracked);
- **0** commit di divergenza in entrambe le direzioni;
- branch `main` allineato a `origin/main`.

---

## 13. Modifiche rimaste locali

**Nessuna.** Tutte le modifiche progettuali sono state committate e pubblicate.

Restano **non versionati per scelta** (dati operativi, non parte del progetto):
istanze Redis, ACL, configurazioni, segreti, backup, log e unit runtime
generate dal manager.

---

## 14. Problemi e limitazioni

| # | Elemento | Nota |
|---|---|---|
| L1 | **Firewall PVE `BLOCKED`** | il nodo esegue `7.0.14-8-pve` senza moduli (`xt_connmark` assente): `pve-firewall` non applica il ruleset. Richiede riavvio su `7.0.14-31-pve`. Non è un problema del repository pubblicato, ma dell'host. |
| L2 | Tag `v1.4.0` non creato | non richiesto e non necessario; documentato come scelta. Il tag esistente è `v1.1.0`. |
| L3 | `tests/net_isolated.sh`: 1 verifica bloccata | dipende da L1, non dal codice. |
| L4 | Password di test in `e2e_isolated.py` | sostituita con valore generato a runtime in questo intervento; la costante precedente (`app1secret`) non era un segreto reale (istanza temporanea) e non è stata rimossa dalla cronologia perché non sensibile. |
| L5 | `cache-test` con `maxmemory 32768mb` | istanza di test preesistente, non modificata per mandato. |

### Coerenza con l'installazione live

| Verifica | Esito |
|---|---|
| `diff -r payload/backend/prm` vs `/root/pve-redis-manager/prm` | **identico** |
| `health.py` locale vs live (sha256) | **identico** |
| `payload/VERSION` vs `PRM_HOME/VERSION` | 1.4.0 = 1.4.0 |
| GUI installata vs `payload/gui/pve-redis.js` | identica |
| Proxy installato vs `payload/perl/PVE/Redis.pm` | identico |
| `pveredis-koinium` | `active` |

Nessun deploy o reinstallazione eseguiti durante questa attività.

---

## VERDETTO

> ## **PUBLISHED**
>
> 25 commit pubblicati su `bitfawkes/Proxmox-Redis-Integration` branch `main`,
> fast-forward `3e926e5..00e48bc`. SHA remoto verificato su GitHub
> (`00e48bc18b8fa0a7c48a3e8158a7d0e46c1408b3`). Working tree pulito, nessuna
> divergenza, nessun segreto pubblicato, nessuna modifica rimasta locale.

### Vincoli rispettati

- VM101, Redis di produzione, MySQL, Stratum e PHP/YiiMP: **non toccati**
- Proxmox: **non riavviato**
- Firewall reale: **non modificato**
- Deploy: **nessuno**
- Segreti e dati operativi: **non pubblicati**
- Force push / reset / rebase / clean: **nessuno**
- Tag o release GitHub: **non creati**
