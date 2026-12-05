# Proxmox Redis Integration

> Integrazione nativa di **Redis** nella WebUI di **Proxmox VE**, indipendente e completa.

![Proxmox VE](https://img.shields.io/badge/Proxmox_VE-9.x-orange) ![Debian](https://img.shields.io/badge/Debian-13.x_(trixie)-red) ![License](https://img.shields.io/badge/License-MIT-blue) ![Version](https://img.shields.io/badge/Version-1.1.0-green)

**Sviluppato e mantenuto da bitfawkes.**

*Progetto indipendente: non è un'estensione ufficiale di Proxmox VE. Proxmox VE è un marchio di Proxmox Server Solutions GmbH.*

---

## Cos'è

Proxmox Redis Integration aggiunge a Proxmox VE una gestione completa di istanze **Redis**, nativamente integrata nella WebUI (ExtJS), con backend dedicato, API autenticate e un menu dedicato nel nodo:

- 📊 **Dashboard** per istanza: 7 grafici (CPU, memoria, operazioni/sec, client, hit/miss, comandi, chiavi) con griglia temporale identica ai grafici RRD del Sommario (1 minuto per la vista Ora, 30 min per Giorno/Settimana/Mese), zoom 2D, undo zoom;
- 🗄️ **Istanze**: creazione, avvio, arresto, riavvio, clonazione, eliminazione, log; ogni istanza è isolata (utente `rds-<nome>`, unit `pveredis-<nome>.service`, directory dati/log dedicate, limiti di risorse);
- ⚙️ **Configurazione**: modifica di bind, porta, binario, risorse e direttive, con validazione e anteprima diff, staging e applicazione tracciata;
- 👥 **ACL Redis**: utenti, password (solo hash SHA-256), canali, comandi e selettori, con applicazione atomica;
- 🗂️ **Profili**: modelli di configurazione riapplicabili con confronto dettagliato;
- 🖥️ **Workload PVE**: associazione delle istanze alle VM/CT di Proxmox (IP letti dalla config PVE);
- 🔄 **Modifiche** (change management): ogni modifica è staged, validata, applicata o annullata, con cronologia completa;
- 🛠️ **Impostazioni**: parametri globali e stato dei servizi;
- 📈 **Panoramica cluster** (voce "Redis" del menu): visualizzazione tipo Sommario Datacenter con stato, risorse aggregate (gauge nativi CPU/Memoria/Disco) e griglia delle istanze;
- 🔔 **Aggiornamenti**: la versione Redis nel riepilogo mostra la spunta verde se aggiornata, il punto interrogativo giallo se c'è un aggiornamento apt disponibile, con collegamento diretto al pannello Updates del nodo.

## Architettura

```text
WebUI PVE (ExtJS, /usr/share/pve-manager/js/pve-redis.js)
      │  /api2/json/redis/*  (auth e permessi PVE nativi)
      ▼
pveproxy (porta 8006)
      │  PVE::API2::Redis (proxy Perl, /usr/share/perl5/PVE/API2/Redis.pm)
      │  segreto condiviso /etc/pve-redis/proxy.secret
      ▼
pve-redis-manager (FastAPI + uvicorn, SOLO 127.0.0.1:8443, cert PVE)
      │  /opt/pve-redis-manager o /root/pve-redis-manager rilevato  (backend Python, store JSON, metriche SQLite)
      ▼
Istanze Redis (systemd pveredis-<nome>.service, utenti rds-<nome>, ACL SHA-256)
```

- **Nessuna porta aggiuntiva esposta**: l'API del manager è raggiungibile solo attraverso pveproxy, con l'autenticazione e i permessi PVE (`Sys.Audit` in lettura, `Sys.Modify` per le mutazioni).
- **Sopravvivenza agli aggiornamenti PVE**: tre unit `path` systemd riapplicano automaticamente i componenti UI/API2 dopo ogni aggiornamento di `pve-manager` e riavviano il manager alla rotazione del certificato.

## Versioni Proxmox supportate

| Versione pve-manager | Stato |
|---|---|
| **9.3.1** (Debian 13.8, x86_64) | ✅ verificata (ambiente di sviluppo) |
| Serie 9.x | installazione consentita con **verifica delle ancore**: se la struttura di `index.html.tpl` o `API2.pm` non corrisponde, l'installer si ferma **senza modificare nulla** |
| Serie 8.x e precedenti | ❌ non supportate |

Vedi [`manifest/compatibility.json`](manifest/compatibility.json).

## Requisiti

- Nodo **Proxmox VE 9.x** (testato su 9.3.1), architettura x86_64
- Accesso come **root**
- Connessione a Internet per apt e pip (solo in fase di installazione)
- Nessuna personalizzazione di `/usr/share/pve-manager/index.html.tpl` e `/usr/share/perl5/PVE/API2.pm` che rimuova le ancore native

## Installazione rapida

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/bitfawkes/Proxmox-Redis-Integration/main/install.sh)"
```

Oppure, clonando il repository:

```bash
git clone https://github.com/bitfawkes/Proxmox-Redis-Integration.git
cd Proxmox-Redis-Integration
./install.sh
```

> ⚠️ I comandi via `raw.githubusercontent.com` sono attivi dopo la pubblicazione del repository. Verificare sempre il contenuto dello script prima di eseguirlo.

### Modalità

| Comando | Descrizione |
|---|---|
| `./install.sh` | installazione con **rilevamento automatico dello stato**: caso A (pulita), caso B (aggiornamento conservativo), caso C (già aggiornata: solo verifica, nessuna modifica) |
| `./install.sh --dry-run` | solo verifiche e piano dei passi, nessuna modifica |
| `./install.sh --verify` | verifica di un'installazione esistente (read-only) |
| `./install.sh --patch-only` | riapplica solo UI e proxy (usato dalle path unit) |
| `./install.sh --rollback` | ripristina l'ultimo upgrade dal backup pre-upgrade |
| `./preflight.sh` | verifiche preliminari senza modificare nulla |
| `./upgrade.sh` | aggiornamento a una nuova versione (con rollback automatico) |
| `./upgrade.sh --check` | mostra versione installata, disponibile e backup presenti |
| `./upgrade.sh --rollback` | ripristina l'ultimo upgrade eseguito |
| `./uninstall.sh` | rimozione completa (conserva i dati) |
| `./tests/run-tests.sh` | test automatici (sintassi, checksum, patch, preflight, release) |
| `./tests/test_release_1.4.0.sh` | test isolati della release: install pulita, upgrade da 1.1.0/1.2.0/1.3.0, rollback, disinstallazione, reinstallazione (88 verifiche, sandbox in `/var/lib`) |
| `./tests/test-installer-e2e.sh` | test E2E dell'installer in **ambiente isolato** (18 verifiche; richiede un container/VM di test con `--prepare-sim`) |

### Casi A/B/C

L'installer riconosce automaticamente lo stato del nodo:

| Caso | Stato rilevato | Comportamento |
|---|---|---|
| **A** | Proxmox standard senza integrazione | installazione completa |
| **B** | versione precedente o installazione incompleta | aggiornamento conservativo: dati, segreti, store, istanze e unit `pveredis-*` non vengono mai toccati |
| **C** | integrazione già alla versione corrente e integra | solo verifica di integrità: nessuna modifica, nessun riavvio non necessario |

### Impostazioni di sistema

- L'installer imposta `vm.overcommit_memory=1` in modo persistente
  (`/etc/sysctl.d/99-redis-overcommit.conf`) per consentire
  BGSAVE/BGREWRITEAOF/replica senza warning; il valore precedente viene
  registrato e **ripristinato dall'uninstaller**.
- Al termine viene scritto un report dettagliato in
  `$PRM_HOME/var/install-report.txt` (oltre al log
  `/var/log/pve-redis-install.log`).
- La verifica finale include un **test di persistenza**: il manager viene
  riavviato e deve tornare attivo con l'API rispondente.

### Aggiornamento e rollback

Prima di ogni aggiornamento (casi B) viene creato automaticamente un backup
completo e ispezionabile in `$PRM_HOME/var/upgrade-backups/<timestamp>`:
codice del backend, CLI, GUI, proxy, patch, unit systemd, originali PVE e
versione precedente. Il backup **non contiene mai dati Redis** e gli ultimi 5
vengono conservati (`PRM_KEEP_UPGRADE_BACKUPS`).

```bash
./upgrade.sh --check      # versioni e backup disponibili
./upgrade.sh              # upgrade (rollback automatico se fallisce)
./upgrade.sh --rollback   # ripristino manuale dell'ultimo upgrade
```

Il rollback ripristina esattamente lo stato precedente (codice, GUI, proxy,
unit e file PVE) e non tocca `/etc/pve-redis`, `/var/lib/pve-redis` né le unit
`pveredis-*`.

`install.sh --verify` è **read-only**: non modifica file e non attiva rollback.

## Disinstallazione

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/bitfawkes/Proxmox-Redis-Integration/main/uninstall.sh)"
```

La disinstallazione:

- arresta e rimuove i servizi dell'integrazione;
- rimuove i file UI e proxy;
- **ripristina gli originali** di `index.html.tpl` e `API2.pm` (dai backup automatici);
- ripristina `vm.overcommit_memory` al valore precedente (solo se modificato dall'installer);
- **conserva tutti i dati Redis** (`/etc/pve-redis`, `/var/lib/pve-redis`, unit `pveredis-*`, utenti `rds-*`);
- con `--purge` rimuove anche il codice del manager (`$PRM_HOME`), ma mai i dati delle istanze.

## Verifica dell'installazione

```bash
systemctl status pve-redis-manager pve-redis-ui.path pve-redis-api2.path pve-redis-cert.path
pvesh get /redis/instances --output-format json
curl -sk "https://127.0.0.1:8006/" | grep pve-redis
```

Nella WebUI: **nodo pve → Redis** (tra Ceph e Replication).

## Risoluzione dei problemi

| Problema | Causa probabile | Soluzione |
|---|---|---|
| La voce Redis non compare | pveproxy non riavviato o cache browser | `systemctl restart pveproxy`, ricarica con Ctrl+Shift+R |
| `pvesh get /redis/...` fallisce | patch API2 non applicata | `./install.sh --patch-only` |
| Manager non parte | porta 8443 occupata o cert PVE assente | `journalctl -u pve-redis-manager -n 50` |
| La UI si rompe dopo un aggiornamento PVE | file PVE sostituiti | le path unit riapplicano la patch; in alternativa `./install.sh --patch-only` |
| "INCOMPATIBILE: ancora non trovata" | versione PVE non supportata | aggiornare l'integrazione o attendere una release compatibile |

## Sicurezza

- L'API del manager ascolta **solo su 127.0.0.1:8443** con il certificato di PVE; non va aperta nessuna porta sul firewall.
- Il proxy Perl applica i permessi PVE reali: `Sys.Audit` in lettura, `Sys.Modify` per le mutazioni.
- Il segreto condiviso (`/etc/pve-redis/proxy.secret`) è generato in installazione, `0640 root:www-data`.
- Le password ACL Redis sono memorizzate **solo come hash SHA-256** (`redis-cli` è invocato con `REDISCLI_AUTH`, mai password negli argomenti).
- Nessun segreto, token o credenziale è contenuto nel repository.

## Persistenza, backup e recovery (1.2.0)

**Profili di persistenza** applicabili a ogni istanza (creazione o via
`Istanza → Configurazione → profilo`):

| Profilo | RDB | AOF | fsync | Uso |
|---|---|---|---|---|
| `cache` | disabilitato (`save ""`) | no | — | cache volatile (persistenza opzionale) |
| `standard` | configurabile (`save 900 1 300 10`) | sì | `everysec` | uso generale |
| `high-durability` | `save 300 1` + `stop-writes-on-bgsave-error` | sì | `always` | dati critici |

La **conformità profilo ↔ configurazione reale** (disco + runtime) è
verificata da `GET /instances/{name}/persistence` (API), da
`prm instance persistence <nome>` (CLI) e mostrata nel dettaglio istanza
della WebUI: ogni divergenza (drift) è segnalata con l'elenco delle direttive
fuori profilo.

**Salute della persistenza e allarmi**: il manager controlla stato
BGSAVE/AOF (`rdb_last_bgsave_status`, `aof_last_write_status`,
`aof_last_bgrewrite_status`), coerenza `appendonly` runtime, rischio perdita
dati (scritture non salvate senza AOF), spazio libero (margine 2× maxmemory),
un probe di fsync nella directory dati e marker di errore di recovery nel log.
Gli allarmi (`PRS-001`…`PRS-010`) sono registrati con transizioni nel log
eventi e consultabili da `GET /persistence/alerts`. Con `appendfsync always`
il filesystem viene verificato (tmpfs/overlay/nfs non danno alcuna garanzia
contro la perdita di alimentazione: RPO 0 non è mai dichiarato per fede).

**Backup** (API `POST /instances/{name}/backups`, card Backup della WebUI,
`prm backup create`): BGSAVE/BGREWRITEAOF + copia consistente di RDB, AOF,
`redis.conf` e `users.acl`, con checksum SHA-256 per file, manifest
`SHA256SUMS`, verifica immediata (`redis-check-rdb`/`redis-check-aof`),
metadati del dataset e puntatore `$PRM_HOME/var/LAST_BACKUP` (sempre
convalidato: mai percorsi orfani o di rollback).

**Backup automatici**: policy per istanza (`GET/PUT
/instances/{name}/backup-policy`) con frequenza (`hourly`/`daily`/`weekly`),
modalità (`full`/`rdb`/`aof`) e retention dedicata; genera un **timer
systemd** `pveredis-backup-<istanza>.timer` (con `RandomizedDelaySec` e
`Persistent=true`) e il relativo service. `prm backup policy …`, pulsanti
"Policy backup" ed "Esegui ora" nella WebUI.

**Restore**: anteprima (integrità + compatibilità), conferma esplicita,
ripristino in loco con rollback automatico oppure su **nuova istanza
dedicata** (configurazione e utenti ACL del backup importati, credenziali
sempre rigenerate), verifica post-restore del dataset (DBSIZE atteso vs
effettivo). Riparazione AOF esplicita e separata (`repair`), mai sul file
originale.

Test di riferimento: `tests/dr_isolated.sh` (matrice DR su istanze
temporanee isolate: profili, persistenza dopo restart, kill -9 con recovery
AOF/RDB, backup/checksum/restore, retention, timer, spazio insufficiente,
errori di scrittura, drift, latenza p50/p95/p99).

## Rete privata e workload VM/LXC (1.3.0)

Le istanze Redis restano un **servizio nativo sull'host** e possono essere
raggiunte dai guest autorizzati SOLO su reti private:

- **`guest_bind`**: secondo bind opzionale sull'istanza (es. IP del nodo su
  vmbr1): `bind 127.0.0.1 <ip-privato>` nel `redis.conf`. Vengono rifiutati
  `0.0.0.0`, IP pubblici e IP non assegnati a interfacce locali: Redis non
  viene mai esposto su Internet. Applicabile in creazione
  (`prm instance create --guest-bind <ip>`, campo dedicato nella GUI) e via
  `PUT /instances/{name}`.
- **Workload VM/LXC** (card "Workload PVE"): ogni VM/CT autorizzato riceve
  identità Redis unica (utente `w<vmid>`, password indipendente, pattern
  chiavi, canali Pub/Sub) gestita per istanza.
- **Permessi least-privilege**: preset `rw`, `ro`, `pubsub` o comandi
  custom; `+@all` non è mai più il default e `@admin`/`@dangerous`/comandi
  pericolosi (`flushall`, `keys`, `save`, …) sono negati esplicitamente.
  I binding legacy mantengono i propri comandi finché non vengono
  riconfigurati.
- **Revoca immediata** (`POST /workloads/{vmid}/revoke`, pulsante in GUI):
  l'utente ACL viene spento a caldo senza cancellare il binding;
  `restore` lo riaccende; `rotate` rigenera la password.
- **Firewall PVE coerente**: `GET/POST /workloads/network-policy(/apply)`
  pianifica e applica sul guest firewall le regole `in`+`out` (TCP verso
  l'endpoint `guest_bind`), solo su risorse con firewall abilitato (non
  viene mai abilitato d'ufficio il firewall di VM/CT altrui).
- **Verifica reale**: `POST /workloads/{vmid}/check` esegue un test TCP
  DAL workload (pct exec / qm guest exec), non si limita alla
  configurazione; `GET /workloads/{vmid}` mostra connessioni attive,
  rifiuti e endpoint; `GET /instances/{name}/connections` e
  `GET /instances/{name}/acl/log` espongono connessioni per utente ACL,
  connessioni rifiutate ed errori di risposta.

Test di riferimento: `tests/net_isolated.sh` (VM + 2 LXC temporanei reali:
connessione autorizzata, negazioni ACL, isolamento chiavi, revoca,
rotazione, restart, link_down, firewall).

## Stato di enforcement del firewall (1.4.0)

Configurare una regola non significa che sia attiva. L'integrazione distingue
in modo dimostrabile tre stati e non dichiara mai sicura una connessione se
l'enforcement non è verificato (**fail-closed**):

| Stato | Significato |
|---|---|
| `configured` | Regole dichiarate in PVE (`pvesh`/file `.fw`), nessuna prova di applicazione |
| `enforced` | Regole presenti nel ruleset effettivo (`iptables -S` / `nft list ruleset`) e nessun errore di applicazione nel journal |
| `blocked` | Servizio fermo o in errore, errori `iptables-restore`/`nft`, moduli kernel mancanti, ruleset non leggibile, regole per-guest assenti |

`secure` vale `True` **solo** se `enforced` è `True`. Ogni condizione incerta
produce `blocked` con `secure=False` e una `reason` esplicita.

Verifiche eseguite (tutte di sola lettura):

- stato systemd di `pve-firewall` e `proxmox-firewall`;
- errori di applicazione nel journal degli ultimi 15 minuti;
- presenza di `/lib/modules/$(uname -r)` e dei moduli `connmark`,
  `conntrack`, `mark`, `physdev`, `set` (caricati o caricabili);
- contenuto reale del ruleset e presenza delle catene/rules per ogni VMID;
- backend in uso (iptables legacy, nftables o cambio forzato dal flag
  `/run/proxmox-nftables-firewall-force-disable`).

Uso:

```bash
prm firewall status
prm firewall status --vmids 101,102
curl -s --unix-socket /run/pve-redis/manager.sock \
  'http://localhost/api/v1/firewall/status?vmids=101' | jq
```

Lo stato è incluso anche in `/instances/{name}/persistence`,
`/workloads/network-policy` e in ogni risposta di
`/workloads/{vmid}` e `/workloads/{vmid}/check`. Nella GUI compare come
badge nella card "Workload PVE" (colonna **Sicurezza**: ✔ protetta /
⛔ NON protetta) e nel dettaglio dell'istanza.

> **Nota**: se il nodo esegue un kernel diverso da quello installato (es.
> dopo un aggiornamento senza riavvio) la directory `/lib/modules/<kernel-in-esecuzione>`
> può non esistere; in quel caso lo stato è `blocked` con motivazione
> esplicita e nessuna connessione viene dichiarata sicura.

## Backup e rollback

- Prima di ogni patch, l'installer salva gli originali in `$PRM_HOME/var/pve-ui/*.orig`.
- In caso di errore, `install.sh` esegue un **rollback automatico**: ogni file sovrascritto viene ripristinato dal backup, i file creati vengono rimossi, i servizi tornano allo stato precedente, l'eventuale sysctl viene ripristinato. I dati Redis non vengono mai toccati.
- Per il backup dei dati: copiare `/etc/pve-redis`, `/var/lib/pve-redis` e lo store del manager (`$PRM_HOME/var/store.json`).

## Struttura del progetto

```text
.
├── install.sh              # installer completo (idempotente, rollback)
├── uninstall.sh            # rimozione con ripristino originali PVE
├── upgrade.sh              # aggiornamento
├── preflight.sh            # verifiche preliminari
├── manifest/
│   ├── compatibility.json  # versioni verificate e policy di compatibilità
│   ├── dependencies.json   # dipendenze apt/python/perl/sistema
│   ├── files.json          # inventario dei file installati
│   └── checksums.sha256    # integrità del payload
├── payload/
│   ├── backend/            # backend Python (prm/) + CLI + requirements
│   ├── perl/PVE/Redis.pm   # proxy API2 per pveproxy
│   ├── gui/pve-redis.js    # estensione ExtJS della WebUI
│   ├── services/           # unit systemd (manager + 3 path unit)
│   └── patches/            # patch deterministiche e idempotenti
├── tests/                  # test automatici (run-tests.sh + E2E installer in ambiente isolato)
└── README.md / README.en.md
```

## Aggiornamento di Proxmox VE

Gli aggiornamenti di `pve-manager` possono sostituire `index.html.tpl` e `API2.pm`. Le unit `pve-redis-ui.path` e `pve-redis-api2.path` rilevano la modifica e riapplicano automaticamente le patch (verificando prima le ancore). Se una futura versione di Proxmox cambiasse la struttura interna, la patch **non verrà applicata** e il problema sarà segnalato nei log, senza compromettere il sistema.

## Riavvio del nodo

Le istanze Redis ripartono automaticamente dopo un riavvio: il manager mantiene
la voce `/etc/tmpfiles.d/pve-redis.conf` che ricrea le directory
`/run/pve-redis/<istanza>` (cancellate a ogni avvio perché `/run` è un tmpfs),
necessarie alle unit `pveredis-*` per il setup del namespace. La voce viene
sincronizzata a ogni avvio del manager e a ogni creazione/eliminazione di
istanza.

## Licenza

MIT — vedi [LICENSE](LICENSE).

## Autore e riconoscimenti

**Autore:** bitfawkes — sviluppo dell'integrazione Redis (architettura, backend, API, interfaccia grafica e sistema di distribuzione).

- **Proxmox VE** — piattaforma di virtualizzazione (© Proxmox Server Solutions GmbH): questa integrazione è un progetto indipendente che si installa su Proxmox VE.
- **Redis** — database in-memory (licenza RSALv2/SSPLv1 a seconda della versione): le istanze sono gestite con il pacchetto Redis della distribuzione.
- **FastAPI / Uvicorn / Pydantic** — framework del backend (MIT/BSD).
- **ExtJS / proxmox-widget-toolkit** — componenti UI della WebUI PVE.
- Modello di distribuzione ispirato a [Proxmox-Dark-Theme](https://github.com/shakes80/Proxmox-Dark-Theme) di shakes80.

### Credits & Acknowledgements

Sviluppato e mantenuto da **bitfawkes** · Repository ufficiale: [github.com/bitfawkes/Proxmox-Redis-Integration](https://github.com/bitfawkes/Proxmox-Redis-Integration)

Grazie ai progetti open source sopra citati, ai loro autori e alla community Proxmox.
