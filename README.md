# pve-redis-manager

Gestione nativa delle istanze Redis su Proxmox VE.

Stack: **Perl** per backend e API, **JavaScript/ExtJS** per l'interfaccia,
formati nativi PVE e Redis per configurazione e servizi.

## Architettura

```
Browser
  │  sessione PVE (ticket PVEAuthCookie + CSRFPreventionToken)
  ▼
pveproxy  ──►  PVE::API2::Redis   (/api2/json/redis)
                     │  ACL native: Sys.Audit (letture) / Sys.Modify (mutazioni)
                     ▼
              PVE::RedisManager::*  (src/PVE/RedisManager/*.pm)
                     │
                     ├─► systemd (unità per istanza)
                     ├─► redis-cli (127.0.0.1:<porta>)
                     └─► sqlite3 CLI (metriche, database esistente)
```

Non esiste alcun servizio HTTP aggiuntivo: l'API è servita in-process da
pveproxy tramite il framework nativo di PVE.

## Autenticazione

Proxmox VE è l'unico provider di identità. Non esistono utenti locali,
password locali o token JWT del manager. La scheda **Utenti** della WebGUI
mostra gli utenti PVE (sola lettura) e indirizza alla gestione nativa.

## Interfaccia WebGUI

La pagina **Redis** del nodo è una card a colonne (`layout: 'column'`,
`minWidth: 700`, `defaults: { padding: 5, columnWidth: 1 }`) con tre blocchi:

| Blocco | Struttura | Contenuto |
|---|---|---|
| **Stato** | `hbox` a 3 colonne, `height: 250` | `pveHealthWidget` complessivo, box `tpl` con Istanze attive/ferme, `pveHealthWidget` Aggiornamenti |
| **Risorse** | `hbox` a 3 colonne, `minHeight: 250` | tre `proxmoxGauge`: CPU, Memoria, Disco |
| **Istanze Redis** | griglia `columnWidth: 1` | stato, nome, porta, bind, versione, memoria, CPU, clienti, ops/sec, chiavi |

`Proxmox.Utils.updateColumnWidth` dispone i blocchi: sotto i 1400 px di
larghezza piena, sopra si affiancano a due a due. *Stato* e *Risorse* hanno la
stessa altezza (250 px) così restano allineati quando affiancati.

### Stato degli aggiornamenti

Il widget *Aggiornamenti* riflette `GET /api2/json/redis/updates/redis`, che
confronta la versione installata di `redis-server` con la candidata di apt:

| `state` | Significato | Visualizzazione |
|---|---|---|
| `up_to_date` | candidata non più recente | ✓ *Redis aggiornato (versione)* |
| `update_available` | candidata più recente | ⚠ *Aggiornamento disponibile: installata → candidata* |
| `not_installed` | `redis-server` assente | ✕ *non determinabile: redis-server non installato* |
| `unknown` | apt non risponde, candidata assente, versioni non confrontabili | ✕ *non determinabile: motivo* |

`update_available` è un **booleano JSON**, non `0/1`: il frontend confronta
con `=== true` / `=== false` e il numero `0` non supera nessuno dei due test.
Il campo `reason` riporta la causa diagnostica senza esporre segreti. Una
versione non determinabile non viene mai presentata come "aggiornato".

## Requisiti

- Proxmox VE 8.x o 9.x
- `perl`, `redis-server`, `redis-tools`, `openssl`, `sqlite3` (già presenti)
- Nessuna dipendenza Python, nessun CPAN, nessun nuovo database

## Installazione

```perl
perl payload/bin/prm-preflight    # controlli preliminari
perl payload/bin/prm-install      # installazione
perl payload/bin/prm-install --check
perl payload/bin/prm-install --dry-run
```

Aggiornamento e rimozione:

```perl
perl payload/bin/prm-upgrade
perl payload/bin/prm-uninstall            # conserva lo stato
perl payload/bin/prm-uninstall --purge    # rimuove anche lo stato
```

Le istanze Redis e i loro dati non vengono **mai** toccati dalla
disinstallazione.

## Interfaccia a riga di comando

```
prm system                          informazioni e conteggi
prm caps [--refresh]                binari Redis e report di capacità
prm firewall status [--vmids a,b]   stato firewall del nodo
prm instance list|create|delete|clone|start|stop|restart|enable|disable
            status|logs|show|auth-migrate|orphans|persistence|latency
            connections|acl-log
prm config   show|set|validate|apply|rollback|list
prm workload list|set|unset|regen|status|revoke|restore|rotate|check
prm backup   list|create|run|policy|last|verify|preview|restore|delete|repair
```

Output sempre in JSON. Codici di uscita: `0` successo, `1` errore,
`2` uso errato.

## Modello di modifica

Ogni cambiamento di configurazione passa da uno **staging** con diff,
validazione e impatto calcolato; l'applicazione avviene solo su richiesta
esplicita e mantiene un rollback automatico su errore.

```
prm config set <istanza> --set appendfsync no
prm config apply --change <id>
prm config rollback --change <id>
```

## Backup

Backup consistenti di RDB, AOF, configurazione e ACL, con checksum SHA-256
e verifica strutturale. Il ripristino richiede conferma esplicita e non può
mai sovrascrivere un'altra istanza: un target diverso crea una nuova
istanza dedicata con identità propria.

Policy automatiche tramite timer systemd per istanza:

```
prm backup policy <istanza> --policy-action enable --frequency daily --keep 7
```

## Test

```perl
prove -I src t/
```

I test coprono tutti i moduli (parità funzionale), la struttura dell'API,
il contratto della CLI, le patch di integrazione PVE e il frontend.
Girano su file system temporaneo e non toccano mai il Redis di produzione.

Suite completa: **47 file, 1719 test**.

## Changelog

### 1.4.7 (2026-12-09) — correttezza dello stato aggiornamenti e allineamento

**Corretto**
- **Stato aggiornamenti sempre "sconosciuto".** `redis_status()` restituiva
  `update_available` come `0`/`1` numerico, mentre il frontend confronta con
  `=== true` / `=== false`: in JavaScript `0 === false` è falso, quindi
  nessuno dei due rami veniva preso e la UI cadeva sempre sull'`else`. Il
  difetto dipendeva dal **tipo** del dato, non dal valore, e si manifestava
  sia con "aggiornato" sia con "aggiornamento disponibile". Ora il campo è
  un booleano JSON, con `state` e `reason` a corredo.
- **Versioni malformate trattate come valide.** `dpkg --compare-versions`
  non segnala una versione non valida con un exit code dedicato: emette un
  warning e restituisce `0`/`1` come se il confronto fosse legittimo. Aggiunta
  `valid_version()`, che valida il formato Debian prima del confronto.
- **Repository non raggiungibili mostrati come "aggiornato".** Se apt non
  espone una candidata il risultato è ora `state: 'unknown'`, mai
  `update_available: false`.
- **Altezza incoerente fra Stato e Risorse.** I due pannelli sono affiancati
  sulla stessa riga, ma *Stato* era alto 220 px e *Risorse* 250 px: si formava
  un gradino di 30 px. Portato anche *Stato* a 250.

**Verificato** in produzione: `state: "up_to_date"`, widget *Redis aggiornato
(5:8.0.2-3+deb13u3)*; pannelli affiancati e allineati a 1675×1108 e
1675×1450, impilati a larghezza piena sotto i 1400 px.

### 1.4.6 (2026-12-08)

- Rendering firewall: separatore codificato e XSS nel renderer.
- Verifica del taint mode reale su `_capture`.
- Conflitti di porta segnalati in fase di creazione.

## Licenza

Vedere `LICENSE`.
