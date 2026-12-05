# Prompt 7 — Report finale: verifica forense, correzione e upgrade 1.4.0

**Data**: 2026-12-05
**Repository**: `/root/pve-redis-distribution`
**Installazione live**: `/root/pve-redis-manager`
**Esito**: **upgrade a 1.4.0 eseguito e verificato**

---

## 1. Esito dell'indagine sull'incidente

Durante il Prompt 6, `install.sh --verify` è stato eseguito con variabili `PRM_*`
ereditate da una sessione di debug rimasta esportata nel terminale persistente
(`PRM_PVE_MANAGER_DIR`, `PRM_PVE_PERL_DIR`, `PRM_SYS_CONF_DIR`,
`PRM_TEST_SKIP_UNITS=1`, …). In quella fase il trap di rollback **non escludeva
`--verify`**, quindi un fallimento della verifica ha attivato il rollback, che ha
eseguito copie e rimozioni usando quei percorsi.

Sequenza ricostruita:

1. `install.sh --verify` fallisce (API non rispondente, WebUI non ancora patchata);
2. il trap `EXIT` interpreta il codice ≠ 0 come installazione fallita e chiama `rollback`;
3. il rollback ripristina i file dai percorsi indicati dalle variabili ereditate;
4. `/usr/share/pve-manager/index.html.tpl` e `/usr/share/perl5/PVE/API2.pm`
   vengono sovrascritti con contenuti di test;
5. `pveproxy` entra in `failed` alle 04:01:25 (compilazione Perl impossibile).

**Causa radice**: assenza di un presidio read-only. La modalità `--verify` era
documentata come read-only ma non lo era nel comportamento.

---

## 2. Stato e integrità dei due file PVE coinvolti

Verifica indipendente eseguita confrontando i file live con il **pacchetto
ufficiale** `pve-manager 9.3.1` scaricato dal repository PVE
(`apt-get download pve-manager=9.3.1` + `dpkg-deb -x`), non con i `.orig`.

| File | sha256 live | sha256 pacchetto | Esito |
|---|---|---|---|
| `/usr/share/pve-manager/index.html.tpl` | `6c64f523…a5eb2b3` | `6c64f523…a5eb2b3` | **identico** |
| `/usr/share/perl5/PVE/API2.pm` | `826e31c1…9f9b7fc1` | `826e31c1…9f9b7fc1` | **identico** |

Altri controlli:

| Verifica | Esito |
|---|---|
| `dpkg -V pve-manager` | nessuna anomalia sui file del pacchetto (solo `c` sul file di configurazione `pve-enterprise.sources`, preesistente) |
| Permessi e proprietari | `644 root:root`, identici al pacchetto |
| Timestamp | `2026-11-25 12:37:47`, coerente con l'installazione del pacchetto |
| `.orig` (`index.html.tpl.orig`, `API2.pm.orig`) | **identici al pacchetto**: provenienza confermata |
| Altri file PVE modificati | nessuno in `/usr/share/pve-manager`, `/usr/share/perl5/PVE`; in `/etc/pve` solo file dinamici di pmxcfs (`lrm_status`, `authorized_keys`, `ssh_known_hosts`) |
| Unit systemd PVE | nessuna modificata |

**Conclusione**: al momento dell'indagine i due file erano già corretti. Il
ripristino fatto alla fine del Prompt 6 era valido, ed è stato ora confermato in
modo indipendente.

### Stato di pveproxy

- `failed` alle 04:01:25 (causa: `Can't locate object method "ORIGINALE" via package "api2" at /usr/share/perl5/PVE/API2.pm line 1`);
- ripristinati i file, `systemctl reset-failed` + `start`;
- ora **`active`**, porta **8006 in ascolto**, **0 errori** nel journal dall'avvio.

---

## 3. Ulteriori anomalie trovate e corrette

Durante le verifiche sono emersi **tre difetti reali**, tutti corretti con test
di regressione:

### A1 — `--verify` non era read-only (bloccante, origine dell'incidente)

Il trap di rollback non escludeva `--verify`. **Corretto**: il trap ora esclude
`--verify` e `--rollback`; introdotto il presidio `READONLY` /
`PRM_READONLY_MODE` che disattiva gli interruttori di test quando una modalità
read-only è invocata direttamente.

### A2 — `install.sh --verify` usava `info` prima della sua definizione (bloccante)

Il blocco appena introdotto richiamava `info` (riga 85) prima che la funzione
fosse definita: `info: command not found` → la verifica interna di `upgrade.sh`
falliva sempre. **Corretto**: il blocco è stato spostato dopo la definizione
degli helper.

### A3 — I test isolati fermavano i servizi REALI (critico)

`uninstall.sh` eseguiva `systemctl disable --now` sui **nomi** delle unit anche
quando `PRM_SYSTEMD_DIR` puntava a una sandbox, e rimuoveva
`/etc/pve-redis/proxy.secret` indipendentemente da `PRM_SYS_CONF_DIR`.

Effetti osservati sul nodo durante i test: `pve-redis-manager` e le 3 path unit
fermate e `disabled`; `proxy.secret` cancellato (proxy API2 con errore
"proxy secret non disponibile").

**Corretto** con due barriere esplicite:

```bash
# uninstall.sh e install.sh
if [ "$SYSTEMD_DIR" = "/etc/systemd/system" ] && [ "$READONLY" != 1 ] ...; then
    MANAGE_SERVICES=1
else
    MANAGE_SERVICES=0    # nessun comando systemctl sul sistema reale
fi
```

e, per i file:

```bash
if [ "$PVE_MANAGER_DIR" = "/usr/share/pve-manager" ] \
   && [ "$PVE_PERL_DIR" = "/usr/share/perl5/PVE" ] \
   && [ "$PVE_SYS_CONF_DIR" = "/etc/pve-redis" ]; then
    # rimozione reale
else
    # sandbox: i file PVE reali NON vengono rimossi
fi
```

**Riparazione del danno**:

- `pve-redis-manager` + 3 path unit: `systemctl enable --now` (ora `active` e `enabled`);
- `/etc/pve-redis/proxy.secret`: ripristinato dal backup verificato,
  `root:www-data 0640`, sha256 `ea7b3b81…83b61d` identico all'originale.

**Regressione permanente**: `tests/test_readonly_modes.sh`, blocco **L9**, verifica
che un `uninstall.sh` eseguito con percorsi sandbox non cambi stato né
abilitazione del servizio reale.

---

## 4. Backup effettuato e verifica del rollback

Nuovo strumento `tools/pre-upgrade-backup.sh`, eseguito prima dell'upgrade
(installazione 1.1.0):

```
/root/backups/pve-redis-pre-upgrade-20261205-042345   (2.1 MB, 0700)
├── MANIFEST.txt        data, host, versioni, stato servizi, elenco istanze
├── manager.tgz         intero /root/pve-redis-manager (codice, CLI, share, etc, var, VERSION)
├── units.tgz           pve-redis-*.{service,path} + pveredis-*.{service,timer}
├── instances.tgz       /etc/pve-redis, /var/lib/pve-redis, sysctl
└── SHA256SUMS
```

Verifiche eseguite sullo stesso backup:

| Verifica | Esito |
|---|---|
| Checksum di tutti gli archivi | OK |
| Estrazione di prova completa | OK |
| Contenuto: VERSION, prm/, bin/prm, secret.key, store.json, GUI, proxy, `.orig`, proxy.secret, `cache-test/redis.conf` | 10/10 OK |
| Sintassi di tutti i moduli Python ripristinati (`ast.parse`) | OK |
| Ripristino in sandbox: VERSION 1.1.0, store con 1 istanza / 1 workload, `/etc/pve-redis` con `cache-test` | OK |

Backup aggiuntivo del solo stato dati:
`/root/backups/pre-upgrade-state-20261205-042406.sha256`.

Il rollback è quindi concretamente disponibile e testato, non solo teorico.

---

## 5. Risultato del preflight

```
[OK] esecuzione come root
[OK] Proxmox VE rilevato: pve-manager/9.3.1/4cbab754a7da645d (running kernel: 7.0.14-8-pve)
[OK] pve-manager 9.3.1 (major 9) | Debian 13.8 | arch x86_64
[OK] architettura x86_64 verificata
[OK] Debian trixie (13) verificato
[OK] serie pve-manager 9 compatibile (verificata: 9.3.1)
[OK] ancore di patch presenti in index.html.tpl e API2.pm
[OK] comandi di base presenti
[OK] python3 disponibile
[OK] moduli Perl del proxy presenti
[OK] pveproxy attivo (porta 8006)
[WARN] installazione esistente rilevata (1.1.0): verrà aggiornata in modo idempotente
[OK] pacchetti apt presenti
[OK] gruppo www-data presente
[OK] vm.overcommit_memory = 1
=== preflight completato: sistema pronto ===
```

Manifest: `payload/VERSION` = `compatibility.json` = `files.json` = **1.4.0**;
`sha256sum -c manifest/checksums.sha256` → OK (38 file).

---

## 6. Versione prima e dopo l'upgrade

| | Versione |
|---|---|
| Prima | **1.1.0** |
| Dopo | **1.4.0** |

Upgrade eseguito con `bash upgrade.sh` (ambiente privo di variabili `PRM_*`,
verificato con `env | grep '^PRM_'` → 0).

Log delle operazioni:

| Fase | Esito |
|---|---|
| preflight | OK |
| stato rilevato | `upgrade` (caso B) |
| `LAST_BACKUP` non valido rimosso | `var/backup-auditfix-20261204-040919` |
| backup pre-upgrade | `/root/pve-redis-manager/var/upgrade-backups/20261205-042411` |
| dipendenze apt | OK |
| backend copiato (staging) | 1.4.0 |
| virtualenv + pip | OK |
| secret.key | già presente, **conservato** |
| proxy.secret | già presente, permessi riallineati 0640 |
| overcommit | già = 1, nessuna modifica |
| UI + proxy PVE | installati; `index.html.tpl: patched`; `API2.pm: patched` |
| unit systemd | scritte |
| attivazione | 4 unit abilitate, `pveproxy` riavviato |
| verifica persistenza | manager riattivo dopo restart |
| API loopback | 401 (atteso) |
| `pvesh get /redis/instances` | OK |
| WebUI 8006 | `pve-redis.js` caricato |
| porta 8443 | solo loopback |
| integrità dati | conservati |

---

## 7. Test eseguiti con risultati numerici

### Test reali sul nodo

| Test | Risultato |
|---|---|
| `tests/test_readonly_modes.sh` | **18 ok, 0 ko** |
| `tests/test_release_1.4.0.sh` | **88 ok, 0 ko** |
| `bash tests/run-tests.sh` | **40 ok, 0 ko** |
| `tests/dr_isolated.sh` (`PRM_DR_ISOLATED=1`) | **24 ok, 0 ko** |
| `tests/net_isolated.sh` (`PRM_NET_ISOLATED=1`) | **28 ok, 0 ko, 1 bloccato** (firewall BLOCKED, atteso) |

### Verifiche reali (non simulate)

| Verifica | Risultato |
|---|---|
| `dpkg -V pve-manager` | nessuna anomalia |
| confronto con pacchetto ufficiale | 2/2 file identici |
| `cmp` installato vs `payload/` (prm, CLI, GUI, proxy) | identici |
| `curl auth/check` | 401 |
| `pvesh get /redis/instances` | 1 istanza (`cache-test`) |
| `prm instance list` | 1 istanza, ACL `w100_app`, `w101` |
| `prm firewall status` | `blocked`, `secure=false` |
| errori journal (manager + pveproxy, 10 min) | 0 |

---

## 8. Stato reale di servizi, API, GUI, CLI, Redis, ACL e backup

| Componente | Stato |
|---|---|
| `pve-redis-manager.service` | **active**, **enabled** |
| `pve-redis-ui.path` | active, enabled |
| `pve-redis-cert.path` | active, enabled |
| `pve-redis-api2.path` | active, enabled |
| `pveproxy` | active, porta 8006 |
| `pveredis-cache-test` | **active**, 127.0.0.1:6399 — **intatto** |
| API manager | 127.0.0.1:8443, 401 senza credenziali |
| CLI `prm` | funzionante (`instance list`, `firewall status`, `backup list`) |
| GUI | `pve-redis.js?ver=1.4.0` servito dalla WebUI |
| proxy API2 | `/api2/json/redis/*` operativo |
| ACL | `users.acl` invariato; utenti `w100_app`, `w101` presenti |
| Store | invariato (sha256 identico al pre-upgrade) |
| `secret.key` | invariato |
| `proxy.secret` | ripristinato, `root:www-data 0640`, sha256 identico |
| Backup istanza | `prm backup list cache-test` → backup precedenti accessibili; policy disabilitata (invariata) |
| Persistenza | RDB ok, AOF ok, nessun allarme |
| Dati Redis | `diff -r` con il backup pre-upgrade: **identici** |

---

## 9. File modificati e servizi riavviati

### File del repository modificati

| File | Intervento |
|---|---|
| `install.sh` | presidio `READONLY` / `PRM_READONLY_MODE`; barriera `MANAGE_SERVICES`; blocco read-only spostato dopo gli helper; `daemon-reload`/`enable`/`restart pveproxy` condizionati |
| `uninstall.sh` | barriera `MANAGE_SERVICES` su `SYSTEMD_DIR`; rimozione dei file PVE solo su percorsi reali |
| `upgrade.sh` | verifica interna con `PRM_INTERNAL_VERIFY=1` |
| `tests/test_readonly_modes.sh` | **nuovo**: 18 verifiche read-only, incluse L6/L7 con variabili ostili e L9 sulla barriera servizi |
| `tools/pre-upgrade-backup.sh` | **nuovo**: backup pre-upgrade verificabile con test di ripristino |
| `tests/run-tests.sh` | integrati i due nuovi test |

### File installati sul nodo (upgrade 1.1.0 → 1.4.0)

`/root/pve-redis-manager/{VERSION, prm/, bin/prm, bin/prm-ui-patch, share/, requirements.txt}`,
`/usr/share/pve-manager/js/pve-redis.js`, `/usr/share/perl5/PVE/API2/Redis.pm`,
patch a `/usr/share/pve-manager/index.html.tpl` (1 riga) e
`/usr/share/perl5/PVE/API2.pm` (use + register_method),
7 unit in `/etc/systemd/system/`.

### Servizi riavviati

| Servizio | Motivo |
|---|---|
| `pve-redis-manager.service` | attivazione upgrade + test di persistenza |
| `pve-redis-ui.path`, `pve-redis-cert.path`, `pve-redis-api2.path` | attivazione upgrade |
| `pveproxy` | ricarica necessaria per il proxy API2 e la GUI |

Nessun altro servizio riavviato. `pveredis-cache-test` **non** è stato toccato.

---

## 10. Problemi residui

### Bloccanti

Nessuno. L'upgrade è completato e verificato.

### Non bloccanti

1. **Firewall `BLOCKED`** (documentato come problema separato, come richiesto):
   `pve-firewall` e `proxmox-firewall` entrambi `active` + flag
   `/run/proxmox-nftables-firewall-force-disable` presente → backend ambiguo;
   inoltre il kernel in esecuzione `7.0.14-8-pve` non ha
   `/lib/modules/7.0.14-8-pve` (`connmark` mancante). Il kernel installato è
   `7.0.14-31-pve`. **Richiede riavvio del nodo e normalizzazione del backend**,
   entrambi fuori dagli obiettivi di questo intervento. Il manager continua a
   funzionare e non dichiara mai sicura una connessione in questo stato.
2. **Policy backup automatica** non abilitata per `cache-test` (stato invariato,
   non è una regressione dell'upgrade).
3. **`tests/net_isolated.sh`**: 1 verifica bloccata dal firewall `BLOCKED`
   (conseguenza diretta del punto 1, non un difetto della release).
4. **Override `PRM_*` ancora presenti** per gli sviluppatori: sono documentati
   come strumenti di test; le barriere introdotte impediscono comunque scritture
   su servizi e file reali quando i percorsi non sono di sistema.

---

## 11. Commit locali

Nessun push, nessuna pubblicazione remota. Commit da creare:

- `fix(installer): presidio read-only e barriera servizi nei test`
- `test: modalità read-only e isolamento dei servizi`
- `feat(backup): backup pre-upgrade verificabile con test di ripristino`
- `docs: report finale prompt 7`

---

## Appendice — Cronologia degli eventi

| Ora | Evento |
|---|---|
| 04:01:25 | `pveproxy` in `failed` (incidente Prompt 6) |
| 04:10:32 | ripristino file PVE + `pveproxy` attivo |
| 04:23:45 | backup pre-upgrade verificato creato |
| 04:24:11 | upgrade 1.1.0 → 1.4.0 completato |
| ~04:26 | test isolati fermano i servizi reali (difetto A3) |
| 04:40 | `proxy.secret` ripristinato, servizi riabilitati e attivi |
| 04:41 | suite completa 40 ok / 0 ko; nodo stabile a 1.4.0 |
