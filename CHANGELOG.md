# Changelog

Tutte le modifiche rilevanti di Proxmox Redis Integration.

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
