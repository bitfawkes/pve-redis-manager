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

## Licenza

Vedere `LICENSE`.
