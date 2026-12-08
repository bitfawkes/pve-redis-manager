# Changelog

Tutte le modifiche rilevanti di Proxmox Redis Integration.

## [1.4.1] - 2026-12-08

Release di correzione: integrazione WebGUI resa non distruttiva e compatibile
con pve-ram-manager, test isolati dalla produzione, installazione ripristinata.

### Corretto

- **Patch di `API2.pm` non distruttiva.** La versione precedente ricostruiva il
  file troncando tutto ciò che seguiva l'ancora `plugins`: su un nodo con
  pve-ram-manager installato veniva rimossa la registrazione
  `PVE::API2::RAMManager` lasciando un `register_method` senza il relativo
  `use`, con il modulo non più compilabile. Ora la patch aggiunge soltanto la
  riga `use` (in ordine alfabetico) e il blocco `register_method` prima di
  `Pool`, senza rimuovere nulla. Idempotente.
- **Menu del nodo: convivenza con RAM Manager.** `pve-redis.js` sostituiva
  `PVE.node.Config.prototype.insertNodes` a load-time, mentre
  pve-rammanager-menu.js lo installa in `Ext.onReady`: la scheda Redis veniva
  sovrascritta e non compariva. Ora l'hook è installato in `Ext.onReady` con
  chain non distruttivo sul metodo precedente. Verificato nel browser: le voci
  «Redis» e «RAM Manager» compaiono entrambe.
- **Test che modificavano la produzione.** `test_readonly_modes.sh` invocava
  `uninstall.sh` senza redirigere `PRM_PVE_MANAGER_DIR` e `PRM_PVE_PERL_DIR`,
  rimuovendo `pve-redis.js` e il tag dal tpl del nodo. Corretto.
- **Reload di `pveproxy` non richiesti.** `uninstall.sh` e il rollback di
  `install.sh` ricaricavano `pveproxy` anche in sandbox, ignorando
  `MANAGE_SERVICES`. Ora il reload avviene solo con servizi gestiti e percorsi
  di sistema.
- **`.gitignore`.** Esclusi `venv/`, `prm/`, `bin/`, `share/`, `etc/`,
  `requirements.txt`: l'installazione runtime non viene più versionata (in
  particolare le chiavi in `etc/`).

### Installazione

```bash
cd /root/pve-redis-manager
sudo ./install.sh
sudo systemctl restart pve-redis-manager
sudo systemctl reload pveproxy        # UNA sola volta
```

### Aggiornamento da 1.4.0

```bash
sudo ./upgrade.sh
```

### Rollback

`./uninstall.sh` rimuove solo l'integrazione e conserva configurazioni e dati
delle istanze Redis. I backup pre-aggiornamento sono in `var/upgrade-backups/`.

### Test

40 ok, 0 ko (suite completa). 88 ok, 0 ko (release isolata 1.4.0). 18 ok, 0 ko
(read-only). Verificati inoltre: integrazione WebGUI in tema chiaro e scuro,
contrasto WCAG AA (minimo 6.26:1), istanza `koinium` visibile e gestita.

## [1.4.0] - 2026-12-05

Prima release pubblica stabile dell'integrazione Redis nativa per Proxmox VE.

- **Pubblicazione**: repository `bitfawkes/Proxmox-Redis-Integration`, tag
  `v1.4.0`. Il badge di versione nei README è allineato alla 1.4.0.
- **Attribuzione discreta**: rimossa la dicitura in evidenza
  «Sviluppato e mantenuto da…» dagli header di script e README; l'autore è
  indicato nella sezione *Autore e riconoscimenti* / *Author and
  acknowledgements* e nel footer.
- Versioni precedenti del progetto: 1.0.0 → 1.1.0 (installer A/B/C, rollback,
  sysctl, persistenza `/run`), 1.2.0 (persistenza, profili, backup,
  retention), 1.3.0 (rete privata, workload ACL), 1.4.0 (firewall
  fail-closed, backup pre-upgrade, rollback, test di release).

### Contenuto funzionale della 1.4.0

Release di installazione e aggiornamento sicuro, oltre alle funzionalità di
firewall fail-closed:

- **Backup pre-upgrade conservato**: prima di ogni upgrade/repair viene creato
  `$PRM_HOME/var/upgrade-backups/<timestamp>` (0700) con backend, CLI, GUI,
  proxy, patch, unit systemd, originali PVE e `VERSION.old`/`VERSION.new`.
  Retention configurabile (`PRM_KEEP_UPGRADE_BACKUPS`, default 5). Il backup
  **non contiene mai dati Redis**.
- **Rollback esplicito**: `install.sh --rollback` / `upgrade.sh --rollback`
  ripristinano esattamente lo stato precedente (codice, GUI, proxy, unit, file
  PVE) senza toccare `/etc/pve-redis`, `/var/lib/pve-redis` e le unit
  `pveredis-*`.
- **Rollback automatico nell'upgrade**: se `install.sh` o la verifica finale
  falliscono, `upgrade.sh` ripristina il backup e termina con errore.
- **Correzione `--verify`**: la modalità di sola verifica non attiva più il
  rollback automatico e non modifica alcun file.
- **Percorsi sovrascrivibili per i test**: `PRM_PVE_MANAGER_DIR`,
  `PRM_PVE_PERL_DIR`, `PRM_SYSTEMD_DIR`, `PRM_SYS_CONF_DIR`, `PRM_SYSCTL_DIR`
  (default identici ai percorsi reali). Servono a eseguire la matrice di
  release in sandbox senza toccare il nodo.
- **Nuovo `tests/test_release_1.4.0.sh`**: 88 verifiche su installazione
  pulita, upgrade da 1.1.0/1.2.0/1.3.0 (conservazione di dati, ACL, store,
  segreti, configurazioni personalizzate e unit istanza), rollback esplicito e
  automatico, Redis già installato, configurazioni personalizzate,
  disinstallazione, reinstallazione, integrità dei backup, checksum e manifest,
  rispetto del modello fail-closed. Integrato in `tests/run-tests.sh`.
- **Manifest**: `integration_version` 1.4.0, allenati payload/VERSION,
  `files.json` (23 moduli, backup pre-upgrade) e `checksums.sha256`.

### Stato di enforcement del firewall

Stato di **enforcement** con politica fail-closed:

- **Nuovo modulo `prm/fwstatus.py`**: distingue in modo dimostrabile tre stati
  - `CONFIGURED`: regole dichiarate in PVE ma nessuna prova di applicazione;
  - `ENFORCED`: regole verificate nel ruleset effettivo (`iptables -S` /
    `nft list ruleset`) e nessun errore di applicazione nel journal;
  - `BLOCKED`: servizio fermo o in errore, errori `iptables-restore`/`nft`,
    moduli kernel del kernel **in esecuzione** mancanti (`connmark`,
    `conntrack`, `mark`, `physdev`, `set`) o directory `/lib/modules/$(uname -r)`
    assente, ruleset non leggibile, regole per-guest non presenti.
- **Fail-closed**: `secure` vale `True` **solo** se `enforced` è `True`; ogni
  condizione incerta produce `BLOCKED` e `secure=False`. Nessuna connessione
  viene mai dichiarata sicura se l'enforcement non è verificato.
- **Rilevamento backend**: riconosce iptables legacy, nftables
  (`proxmox-firewall`) e il cambio di backend forzato dal flag
  `/run/proxmox-nftables-firewall-force-disable`.
- **API**: nuovo `GET /api/v1/firewall/status?vmids=…`; i campi di sicurezza
  sono inclusi in `GET /instances/{name}/persistence`, in
  `GET /workloads/network-policy`, in `workload_status()` e in
  `check_connectivity()` (tutti i percorsi di ritorno).
- **`apply_network_policy()`** verifica l'esito reale: `applied` indica
  l'accettazione PVE, `enforced` richiede la verifica nel ruleset,
  `secure` richiede entrambi.
- **CLI**: `prm firewall status [--vmids 101,102]`.
- **GUI**: badge di stato firewall (CONFIGURED/ENFORCED/BLOCKED), colonna
  "Sicurezza" (✔ protetta / ⛔ NON protetta) nella vista workload, banner di
  allerta e campo dedicato nel dettaglio istanza.
- **Test**: `tests/test_fwstatus.py` (22 casi) copre firewall funzionante,
  servizio fermo, errore di applicazione iptables e nft, modulo mancante,
  directory moduli assente, regole configurate ma non applicate, regole
  applicate, backend nftables, cambio backend, ruleset non leggibile e kernel
  sconosciuto; verifica inoltre l'invariante fail-closed.

### Nota operativa sul nodo attuale

Sul nodo in uso `firewall_status` risulta `blocked`: il kernel **in esecuzione**
(`7.0.14-8-pve`) non ha la directory `/lib/modules/7.0.14-8-pve`, quindi i
moduli netfilter richiesti da `pve-firewall` non sono disponibili. Il kernel
**installato** è `7.0.14-31-pve`. L'unica azione risolutiva è un riavvio
controllato del nodo (nessuna modifica è stata fatta al firewall, alla rete o ai
servizi).

## [1.3.0] - 2026-12-05

Rete privata, connettività VM/LXC e ACL workload:

- **guest_bind**: secondo bind privato per istanza (`bind 127.0.0.1 <ip>`);
  validazione rigorosa (0.0.0.0, IP pubblici e IP non locali rifiutati);
  applicabile in creazione, via `PUT /instances/{name}` e dalla GUI; il
  manager espone `guest_endpoint()` per l'accesso guest reale.
- **Workload least-privilege**: preset `rw`/`ro`/`pubsub` + comandi custom
  validati; default dei nuovi workload `rw` (mai più `+@all -@admin`);
  rimosso `-@slow` dai preset (in Redis 8 `SET` appartiene a `@slow`),
  comandi pericolosi negati esplicitamente; binding legacy preservati.
- **Ciclo di vita completo**: `revoke` (utente ACL spento a caldo, binding
  conservato), `restore`, `rotate` (password rigenerata e applicata),
  `unset`; API `POST /workloads/{vmid}/{revoke,restore,rotate,check}`,
  `GET /workloads/{vmid}`, `GET /workloads/permissions`; CLI
  `prm workload status/revoke/restore/rotate/check` e `--password`/`--perms`.
- **Network policy corretta**: destinazione = `guest_bind` (mai 127.0.0.1),
  regole `in`+`out` con `type` richiesto dall'API PVE, applicazione solo su
  risorse con firewall abilitato, idempotente e verificata.
- **Verifica di connettività reale**: `check_connectivity` esegue un test
  TCP DAL workload (`pct exec` per LXC, `qm guest exec` per QEMU).
- **Metriche connessioni/ACL**: `GET /instances/{name}/connections`
  (connessioni per utente ACL, rifiuti, errori), `GET /instances/{name}/acl/log`
  (violazioni ACL), colonne `rejected`/`errors` nelle serie metriche.
- GUI: card Workload con permessi preset, revoca/ripristino, test di
  connessione e stato; campo `guest_bind` in creazione/dettaglio istanza.
- Test: `tests/test_workloads.py` (preset, guest_bind, revoca, policy) e
  `tests/net_isolated.sh` (28 verifiche su VM cloud-init + 2 LXC temporanei:
  connessioni TCP reali, NOAUTH/WRONGPASS, isolamento chiavi, comandi
  negati, revoca, rotazione, restart Redis, link_down, regole firewall).
  Enforcement firewall sul nodo BLOCCATO: `pve-firewall` fallisce
  `iptables-restore` per modulo `xt_connmark` non caricato (problema del
  nodo, non dell'integrazione).

## [1.2.0] - 2026-12-05

Persistenza, backup e disaster recovery:

- **Profili di persistenza** completi: `cache` (persistenza opzionale),
  `standard` (RDB configurabile + AOF `everysec`, nuovo profilo built-in),
  `high-durability` (AOF `always` con controlli storage: filesystem non
  durevole segnalato, probe di fsync sulla directory dati).
- **Verifica conformità profilo ↔ configurazione reale** (disco + runtime):
  nuovo endpoint `GET /instances/{name}/persistence`, comando
  `prm instance persistence`, stato e drift mostrati nel dettaglio istanza
  della WebUI. Il profilo dichiarato viene aggiornato solo dopo
  l'applicazione riuscita della modifica.
- **Salute persistenza e allarmi** (`prm/health.py`): errori BGSAVE/AOF/
  fsync (PRS-001/002/003/009), coerenza `appendonly` (PRS-005), rischio
  perdita dati (PRS-006), spazio insufficiente (PRS-004), problemi di
  recovery nel log (PRS-008), istanza non attiva (PRS-007). Allarmi
  registrati nel DB metriche con transizioni nel log eventi, endpoint
  `GET /persistence/alerts`, valutazione periodica nel collettore metriche.
- **Backup automatici con timer systemd**: policy per istanza
  (`backup_policy`: enabled/frequency/mode/keep), unit
  `pveredis-backup-<istanza>.timer` + service (`RandomizedDelaySec`,
  `Persistent=true`), retention per istanza, API
  `GET/PUT /instances/{name}/backup-policy` e `POST .../backup-policy/run`,
  CLI `prm backup policy|run`, pulsanti "Policy backup" ed "Esegui ora"
  nella WebUI. Rimozione timer a eliminazione istanza e in disinstallazione.
- **Fix `LAST_BACKUP`**: il puntatore era un residuo che indicava directory
  di rollback del deploy. Ora è scritto solo dal modulo backup con percorso
  `backups/<istanza>/<id>` sempre convalidato (puntatori orfani scartati);
  azzerato su delete/retention; sanificato in upgrade/repair.
- **Backup rafforzati**: manifest `SHA256SUMS`, metadati dataset (DBSIZE per
  db), `format: 2`, verifica post-creazione immediata.
- **Restore completo**: su nuova istanza vengono importati anche
  configurazione e utenti ACL del backup (identità e credenziali sempre
  rigenerate); verifica post-restore del dataset (match atteso/effettivo)
  anche per il restore in loco.
- **Fix bug reali emersi dai test**: `RedisConf.set` serializzava valori
  vuoti senza argomenti (config non caricabile: `save ""`,
  `notify-keyspace-events ""`); il restore su nuova istanza parseava il
  percorso della config come testo; `prm config apply/rollback/list`
  falliva con "istanza 'None'"; `prm` non risolveva i symlink; CLI exit
  code non-zero su errore.
- **Metriche di latenza**: `GET /instances/{name}/latency` e
  `prm instance latency` calcolano p50/p75/p90/p95/p99/p99.9 dal
  `LATENCY HISTOGRAM` di Redis 8 (coppie usec/cumulato aggregate tra i
  comandi), senza alcun `LATENCY RESET`.
- **Test**: `tests/test_persistence.py` (profili, conformità, LAST_BACKUP,
  retention, parser ACL, timer) e `tests/test_backup_timer.py` (sync unit,
  policy) + `tests/dr_isolated.sh`: matrice DR su istanze temporanee
  isolate (T01–T13: profili, persistenza dopo restart, kill -9 con recovery
  AOF/RDB, cache volatile, backup/checksum/manifest, restore con match
  dataset, retention, timer systemd, spazio insufficiente, errori di
  scrittura con risoluzione allarme, drift profilo, throughput e latenza
  p50/p95/p99). Override `PRM_SYS_*`/`PRM_UNIT_PREFIX`/`PRM_TMPFILES_SKIP`
  per l'isolamento dei test.

## [1.1.0] - 2026-12-04

Distribuzione, installer e persistenza delle istanze dopo il riavvio:

- Fix backend (emerso dal test di riavvio obbligatorio): le istanze Redis non
  ripartivano dopo un riavvio del nodo perché `/run` viene cancellato e
  systemd falliva il setup del namespace (226/NAMESPACE) sulle directory
  `ReadWritePaths`. Aggiunta la voce `/etc/tmpfiles.d/pve-redis.conf`
  gestita dal manager (sincronizzata a startup, creazione ed eliminazione
  delle istanze): `/run/pve-redis/<istanza>` viene ricreato a ogni avvio.
- Installer con **rilevamento automatico dello stato**: caso A (installazione
  pulita), caso B (aggiornamento conservativo di versioni precedenti o
  installazioni incomplete: dati, segreti, store, istanze e unit
  `pveredis-*` mai toccati), caso C (già aggiornato: solo verifica di
  integrità, nessuna modifica e nessun riavvio).
- Rollback rafforzato: journal completo con **backup dei file sovrascritti**
  (ripristino esatto in caso di errore), stato enable dei servizi
  precedente conservato, copia del backend in **staging atomico** (nessuna
  finestra senza backend durante l'aggiornamento).
- `vm.overcommit_memory=1` applicato in installazione (BGSAVE/BGREWRITEAOF/
  replica senza warning), persistente e **ripristinato dall'uninstaller**
  (stato in `/etc/pve-redis/sysctl-overcommit.prev`).
- Preflight esteso: architettura x86_64 e Debian 13/trixie verificate
  (interruzione prima di qualsiasi modifica se non verificate).
- Verifica finale con **test di persistenza** (riavvio del manager e
  controllo di riattivazione), report dettagliato in
  `$PRM_HOME/var/install-report.txt`.
- Uninstaller sincronizzato: arresto esplicito di tutte le unit, ripristino
  sysctl, conservazione integrale dei dati Redis.
- Nuovo test E2E dell'installer in ambiente isolato
  (`tests/test-installer-e2e.sh`): 18 verifiche (installazione pulita,
  ripetuta, upgrade, checksum corrotto, servizi, Redis, API, auth,
  permessi, persistenza, disinstallazione, ripristino originali,
  conservazione dati, assenza orfani, modalità standalone curl|bash).
- Fix emerso dai test isolati: `umask 077` non più attivo per il resto
  dell'installazione e `/etc/pve-redis` creato esplicitamente 0755 (in
  un'installazione pulita la directory nasceva 0700 e le istanze Redis
  non potevano leggere la propria configurazione).
- Rimozione dal repository di un artefatto di archivio non valido.

## [1.0.3] - 2026-12-05

Fase 4 — fix delle anomalie dell'audit forense:

- F-001: redazione centralizzata dei segreti in tutte le risposte API
  (config, config/active, changes, history, diff, profili, eventi,
  errori); GUI con campi password mai precompilati.
- F-006: boot_test riservato a Sys.Modify; processo di test non-root
  (nobody), ambiente isolato 0700, cleanup mirato.
- F-007: proxy interno autenticato con HMAC-SHA256 (metodo|path|
  utente|ruolo) + vincolo loopback.
- F-003: rilevamento e cleanup verificato dei processi redis orfani.
- F-004: rilevamento incoerenza maxmemory/MemoryMax (API, GUI,
  blocco in staging quando supera il limite dell'unit).
- F-005: verifica AOF non distruttiva; riparazione esplicita su
  copia isolata con hash ricalcolati e originale conservato.
- F-002/F-008/F-009/F-011/F-012/F-013/F-014/F-015/F-016: correzioni
  minori (lock 0600, backfill settings, errori redatti, pulizia
  history/metriche, codice morto rimosso, percorso binario reale,
  pve_host locale).

## [1.0.2] - 2026-12-05

- Icona Redis ufficiale (icons8) nel menu del nodo.

## [1.0.1] - 2026-12-05

Fase 3 — fix definitivi P0/P1 (audit 2026-12-04 e 2026-12-05):

- Sicurezza: `user default` mai `nopass` (autenticazione obbligatoria con
  requirepass coerente, migrazione `auth/migrate` per istanze esistenti).
- `requirepass` a caldo e rollback con password attiva (mai quella su
  disco); ACL default sempre allineato.
- Clonazione transazionale con identità indipendenti: ACL riscritti,
  credenziali rigenerate, rollback pulito su errore.
- Backup/restore dedicato RDB/AOF/config/ACL con verifica integrità,
  retenzione, preview e conferma esplicita (API, CLI e GUI).
- Store JSON: lock di mutazione interprocesso (flock), reload
  cross-process, recupero da file corrotto via .bak, scritture atomiche.
- Fix porte (stesso valore ammesso), versione ricalcolata al cambio
  binario, dedupe regole firewall, profilo cache `save ""`, filtro
  `only_active` sui default, retention `history_keep`/`backup_keep`.
- Manifest checksum rigenerato con verifica esatta a 4 classi di errore.

## [1.0.0] - 2026-12-04

Prima release pubblica. Distribuisce fedelmente l'implementazione
sviluppata e verificata su Proxmox VE 9.3.1 (Debian 13.8, x86_64):

- Backend FastAPI completo (istanze, configurazione, ACL, profili,
  workload PVE, change management, metriche, aggiornamenti apt, CLI).
- Proxy Perl `PVE::API2::Redis` con autenticazione e permessi PVE nativi
  (`Sys.Audit` / `Sys.Modify`), segreto condiviso 0640 root:www-data.
- GUI ExtJS nativa: menu "Redis" nel nodo (tra Ceph e Replication),
  panoramica cluster tipo Sommario Datacenter, dashboard per istanza con
  7 grafici (griglia temporale identica all'asse Time di ExtJS: 1 min
  per l'Ora), zoom 2D, riepilogo con widget `pmxInfoWidget` nativi,
  stato aggiornamenti con spunta/punto interrogativo e collegamento al
  pannello Updates.
- Servizi systemd: `pve-redis-manager` (127.0.0.1:8443, cert PVE) e tre
  unit `path` di auto-ripristino dopo gli aggiornamenti di pve-manager e
  la rotazione del certificato.
- Installer idempotente con verifica delle ancore, backup degli originali
  PVE, rollback automatico, uninstaller con ripristino e conservazione
  dei dati.

Compatibilità verificata: Proxmox VE 9.3.1. Serie 9.x con verifica
automatica delle ancore. Non supportate: serie 8.x e precedenti.
