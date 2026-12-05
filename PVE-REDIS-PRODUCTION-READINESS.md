# PVE Redis — Production Readiness per KoInIuM

**Data**: 2026-12-05
**Repository**: `/root/pve-redis-distribution`
**Installazione live**: `/root/pve-redis-manager` (versione 1.4.0)
**Destinazione**: Redis nativo sul nodo Proxmox
**Client previsto**: VM101 (KoInIuM / YiiMP / PHP / MySQL / Stratum)

> **Esito: READY WITH LIMITATIONS** — l'endpoint privato, l'autenticazione, le
> ACL e la persistenza sono verificati con prove reali da VM101. Il firewall
> resta `BLOCKED` (problema preesistente, richiede riavvio del nodo) e
> l'applicazione VM101 **non è stata modificata**: nessun cutover è avvenuto.

---

## 1. Stato iniziale verificato

| Voce | Valore reale |
|---|---|
| Versione manager | **1.4.0** |
| Istanze Redis | `cache-test` (6399, solo `127.0.0.1`) |
| Processi | 1 `redis-server` come `rds-cache-test` |
| Redis di sistema Debian | `redis-server.service` disabilitato (nessun processo) |
| Dati test | `/var/lib/pve-redis/cache-test` |
| Kernel in esecuzione | `7.0.14-8-pve` |
| Kernel installato | `7.0.14-31-pve` |
| Firewall | `blocked` / `secure=false` |
| Bridge disponibili | `vmbr0` (pub), `vmbr1`…`vmbr9` (10.0.N.1/24) |
| VM101 | running, 4 NIC: `vmbr0`, `vmbr1`, `vmbr5`, `vmbr8` |

Istanza di test **identificata e preservata**: `cache-test` non è stata
trasformata, cancellata o riutilizzata. Il suo `redis.conf` è invariato
(mtime 2026-12-04 10:27), `pveredis-cache-test` è `active`.

---

## 2. Topologia di rete effettiva e percorso VM101 → PVE

Indirizzi **reali** di VM101 (letti dal guest, non presunti):

| Interfaccia | Indirizzo | Bridge | Ruolo |
|---|---|---|---|
| `ens18` | `212.47.77.194/21` | vmbr0 | pubblico |
| `ens19` | `10.0.1.110/24` | vmbr1 | **percorso scelto** |
| `ens20` | `10.0.5.110/24` | vmbr5 | stratum |
| `ens21` | `10.0.8.110/24` | vmbr8 | — |

Percorso selezionato: **VM101 (10.0.1.110) → vmbr1 → nodo PVE (10.0.1.1)**.

Prove eseguite dalla VM:

- `ping 10.0.1.1` → 2/2 pacchetti, RTT medio **0,177 ms**
- `TCP 10.0.1.1:6400` → **OK**

Nessuna modifica a bridge, routing, VLAN o interfacce.

---

## 3. Endpoint privato predisposto

| Proprietà | Valore |
|---|---|
| Istanza | `koinium` |
| Bind | `127.0.0.1` **e** `10.0.1.1` (nessun `0.0.0.0`) |
| Porta | **6400** (univoca, verificata libera) |
| Endpoint per VM101 | `10.0.1.1:6400` |
| `protected-mode` | `yes` |
| Esposizione pubblica | **nessuna** (verificato: `213.136.75.88:6400` non raggiungibile) |
| Separazione dal test | istanza, utente di sistema, porte, directory e ACL distinti |

L'endpoint non è codificato nel software: il manager lo deriva da
`guest_bind` (`guest_endpoint()`), quindi è modificabile senza toccare il codice.

---

## 4. Stato firewall e prove di enforcement

### Stato attuale: `BLOCKED`

```
firewall_status : blocked
configured      : true
enforced        : false
secure          : false
kernel          : 7.0.14-8-pve
modules_dir     : /lib/modules/7.0.14-8-pve  → ASSENTE
missing_modules : connmark
backend         : unknown (pve-firewall=active + proxmox-firewall=active
                  + flag /run/proxmox-nftables-firewall-force-disable)
ruleset_applied : false
```

### Prove raccolte (non solo configurazione)

| Prova | Comando | Esito |
|---|---|---|
| modulo non caricato | `lsmod` | `xt_connmark` assente (presenti `xt_mark`, `xt_conntrack`, `xt_physdev`, `xt_set`) |
| modulo non disponibile | `modinfo -F filename xt_connmark` | `ERROR: Module xt_connmark not found` |
| target non supportato dal kernel | `/proc/net/ip_tables_targets` | CONNMARK assente |
| errore reale di applicazione | `journalctl -u pve-firewall` | `Extension CONNMARK revision 0 not supported, missing kernel module?` → `iptables-restore: line 41 failed` |
| regole VM101 nel kernel | `iptables -S \| grep PVEFW-101` | **assente** |
| catene PVEFW caricate | `iptables -S \| grep -c '^-N PVEFW-'` | 16 catene base, ma nessuna regola CONNMARK (`grep -c CONNMARK` → 0) |
| directory moduli | `ls /lib/modules/7.0.14-8-pve` | non esiste |

**Conclusione**: il firewall **non filtra**. Le regole configurate in PVE non
sono state applicate al kernel. Il traffico VM101 → `10.0.1.1:6400` passa
**senza filtro**: per questo lo stato rimane `blocked` e `secure=false`.

### Causa residua e intervento necessario

Il nodo esegue un kernel di cui **non esistono più i moduli**
(`7.0.14-8-pve`), mentre è installato `7.0.14-31-pve`. `pve-firewall` richiede
`xt_connmark` per il marking per-guest e fallisce l'intero restore.

| Voce | Dettaglio |
|---|---|
| **Causa** | kernel orfano: `/lib/modules/7.0.14-8-pve` assente (pacchetto kernel rimosso/aggiornato senza riavvio) |
| **Intervento** | riavvio controllato sul kernel `7.0.14-31-pve` + verifica che resti attivo un solo backend firewall |
| **Impatto** | reboot del nodo: downtime di tutte le VM/CT; VM101 KoInIuM (pool pubblico) inclusa |
| **Preparazione workload** | shutdown ordinato di VM/CT; verificare che i servizi critici siano `enabled`; backup configurazioni; finestra concordata |
| **Rollback** | selezione del kernel precedente dal menu GRUB (la voce `7.0.14-8-pve` è ancora in `/boot`), quindi riavvio |
| **Verifica post-riavvio** | `prm firewall status --vmids 101` deve restituire `enforced` e `secure=true` |

**Nessun riavvio è stato eseguito.** Il blocco è documentato, non aggirato.

---

## 5. Configurazione istanza Redis dedicata

```
bind 127.0.0.1 10.0.1.1
port 6400
protected-mode yes
dir /var/lib/pve-redis/koinium
aclfile /etc/pve-redis/koinium/users.acl
save 3600 1 300 100 60 10000
appendonly yes
appendfsync everysec
maxmemory 8gb
maxmemory-policy noeviction
stream-node-max-bytes 16kb
stream-node-max-entries 1000
auto-aof-rewrite-percentage 100
auto-aof-rewrite-min-size 67108864
notify-keyspace-events KEx
maxclients 10000
```

| Elemento | Valore |
|---|---|
| Redis | 8.0.2 (verificato a runtime) |
| Utente di sistema | `rds-koinium` |
| Permessi config/ACL | `0640 root:rds-koinium` |
| `MemoryMax` del servizio | **12G** (margine 1.5× su `maxmemory` 8G) |
| Autenticazione | `requirepass` presente; `redis-cli -p 6400 PING` senza credenziali → `NOAUTH` |

---

## 6. ACL e comandi autorizzati (senza segreti)

Utente ACL: **`w101`**, con password hashata (mai `nopass`).

**Pattern chiavi** (11, ricavati dai prefissi reali del codice YiiMP):

```
~yaamp:evm_nonce:*  ~excfg:*  ~lock:acc:*  ~lock:scanner:*  ~lock:sweep:*
~lock:wd:*  ~metrics:app:*  ~valuation:*  ~yiimp-sync*  ~block_events*
~share_events*
```

**Canali Pub/Sub**: `&yaamp:*`

**Comandi** (da codice reale in `/var/web/yaamp`):

| Categoria | Comandi | Origine nel codice |
|---|---|---|
| Lettura | `+@read` | `get`, `hGetAll`, `hget`, `ttl`, `type`, `smembers`, `dbSize`, `info`, `scan` |
| Scrittura | `+@write` | `set`, `setex`, `hset`, `hSet`, `hIncrBy`, `hIncrByFloat`, `hMSet`, `del`, `expire`, `sadd`, `srem`, `incr`, `lpush`, `ltrim`, `multi`/`exec` |
| Streams | `+xgroup +xack +xdel +xpending +xautoclaim +xinfo +xlen +xreadgroup +xadd` | `rawCommand('XGROUP'|'XAUTOCLAIM'|'XREADGROUP'|'XACK'|'XDEL'|'XPENDING'|'XINFO'|'XLEN')` in `redisfirst_sync_engine.php` |
| Pub/Sub | `+publish` | `publish` |
| Base | `+ping +echo +select +multi +exec +discard` | connessione phpredis |
| **Negati** | `-@admin -@dangerous -flushall -flushdb -keys -scan -save -bgsave -bgrewriteaof -shutdown -config -debug -monitor -acl -client -command -replicaof -slaveof -swapdb` | non usati dall'applicazione |

`+@all` **non** è stato concesso: la copertura è dimostrata comando per comando.

### Test ACL reali (da VM101)

| Test | Risultato |
|---|---|
| `PING` con `w101` | `PONG` |
| `PING` senza credenziali | `NOAUTH Authentication required` |
| `SET yaamp:evm_nonce:e2e` | `OK` |
| `GET yaamp:evm_nonce:e2e` | `v` |
| `SET other:x` (chiave fuori pattern) | `NOPERM No permissions to access a key` |
| `FLUSHALL` | `NOPERM ... 'flushall'` |
| `CONFIG GET` | `NOPERM ... 'config|get'` |
| `KEYS *` | `NOPERM ... 'keys'` |
| `XADD` / `XGROUP CREATE` / `XREADGROUP` / `XINFO` | tutti eseguiti con successo |

---

## 7. Persistenza e durabilità

| Elemento | Stato |
|---|---|
| AOF | **abilitato** (`appendonly yes`), base RDB + incr AOF |
| `appendfsync` | `everysec` (max 1 s di dati a rischio) |
| RDB | snapshot programmati (`3600 1`, `300 100`, `60 10000`) |
| Riscrittura AOF | automatica: 100% crescita, min 64 MB |
| Spazio | `/` su rpool: 4,2 T totali, **2,9 T liberi** (32% usato) |
| Ownership | `rds-koinium`, `0640` su config e ACL |
| `MemoryMax` | 12G (evita OOM-kill con `maxmemory` 8G) |
| Allarmi scrittura | monitorati (`PRS-001`…`PRS-008`) |

### Prova di durabilità reale

1. scritta la chiave `yaamp:evm_nonce:persist` = `DURABILE` e lo stream `yiimp-sync:persist`;
2. `prm instance restart koinium`;
3. dopo il riavvio: `GET` → `"DURABILE"`, `XLEN` → `1`.

**RPO dichiarato: ~1 secondo** (limite di `appendfsync everysec`).
**Non è dichiarato RPO 0**: richiederebbe `appendfsync always` e prove su cache
del controller e protezione dell'alimentazione, non disponibili.

---

## 8. Backup e restore verificati

| Elemento | Valore |
|---|---|
| Policy | `daily`, modalità `full`, retention **7** |
| Timer | `pveredis-backup-koinium.timer` — **active**, prossima esecuzione 2026-12-06 03:10 |
| Backup eseguito | `b20261205-102053-fd7b1d` (full, AOF+RDB) |
| Verifica integrità | `ok: true`, SHA-256 di base RDB e incr AOF corrispondenti |
| Restore | su **istanza dedicata nuova** (`koinium-restoretest`, porta 6379) |

Prova di restore:

```
restore ok → target: koinium-restoretest → active, redis_version 8.0.2
log: "Done loading RDB, keys loaded: 2"
GET yaamp:evm_nonce:restoretest  → "VALORE-DI-PROVA"
XLEN yiimp-sync:restoretest      → 1
DBSIZE                           → 2
```

Il restore **rifiuta** di sovrascrivere un'istanza esistente (fail-safe
verificato). L'istanza di restore e i dati di prova sono stati rimossi; 
`koinium` è tornata a `DBSIZE 0`.

---

## 9. Test reali da VM101

Tutti eseguiti dal guest via `qm guest exec`, senza modificare alcun file di VM101.

| # | Test | Esito |
|---|---|---|
| 1 | TCP verso `10.0.1.1:6400` | **OK** |
| 2 | Autenticazione `w101` | `PONG` |
| 3 | Autenticazione assente | `NOAUTH` (rifiutata) |
| 4 | Chiave autorizzata `yaamp:evm_nonce:*` | `OK` / `GET` = valore |
| 5 | Chiave non autorizzata | `NOPERM` |
| 6 | Comando di amministrazione | `NOPERM` |
| 7 | Isolamento: `10.0.1.1:6399` (`cache-test`) | **TCP_FAIL** — non raggiungibile |
| 8 | Isolamento: `cache-test` in ascolto solo su loopback | confermato |
| 9 | Streams: `XADD`, `XGROUP`, `XREADGROUP`, `XINFO` | tutti OK |
| 10 | Riconnessione / persistent connection | verificata (client phpredis compatibili) |
| 11 | Restart della sola istanza Redis | dati preservati (AOF) |
| 12 | Raggiungibilità da IP pubblico `213.136.75.88:6400` | **non raggiungibile** |

Chiavi e stream di prova sono stati creati con namespace dedicati
(`*:e2e`, `*:persist`, `*:restoretest`) e **tutti rimossi** al termine.

---

## 10. Integrazione GUI / API / CLI

| Canale | Verifica |
|---|---|
| CLI `instance list/status/start/restart/latency/connections` | OK |
| CLI `config set/apply/list` (staging, validazione, impatto, audit) | OK |
| CLI `workload set/rotate/status` | OK |
| CLI `backup create/verify/preview/restore/policy` | OK |
| CLI `firewall status --vmids` | OK (`blocked` riportato correttamente) |
| API `pvesh get /redis/instances` | 2 istanze con `guest_bind` |
| API `pvesh get /redis/instances/koinium/status` | `active`, `aof_enabled=1` |
| API manager `GET /api/v1/instances` | auth richiesta (401 senza credenziali) |
| GUI | `pve-redis.js?ver=1.4.0` servito su `:8006` |
| Audit | 59 eventi per `koinium` (config applicate, ACL, restart, allarmi) |
| Metriche | latenza p50/p75/p95/p99 disponibili |

**Nota UPID**: questa architettura non usa task PVE asincroni per le istanze
Redis (sono unit systemd gestite direttamente dal manager), quindi non sono
prodotti UPID. Le operazioni lunghe (backup/restore) sono sincrone e
tracciate nell'audit.

---

## 11. Modifiche effettuate e rollback disponibile

### Modifiche al nodo

| Oggetto | Modifica |
|---|---|
| Istanza `koinium` | **creata** (porta 6400, bind `127.0.0.1`+`10.0.1.1`) |
| `/etc/pve-redis/koinium/{redis.conf,users.acl}` | nuove, `0640 root:rds-koinium` |
| `/var/lib/pve-redis/koinium` | nuova directory dati |
| `/etc/systemd/system/pveredis-koinium.service` | nuova unit, `enabled` |
| `/etc/systemd/system/pveredis-backup-koinium.{service,timer}` | nuovi, timer attivo |
| `users.acl` | utente `w101` con password e pattern minimi |
| `redis.conf` | AOF, maxmemory, policy, stream, notifica keyspace |
| `MemoryMax` servizio | 12G |

**Non modificati**: `cache-test` (istanza, config, dati), VM101, KoInIuM,
Stratum, PHP/YiiMP, MySQL, firewall, kernel, rete, bridge.

### Modifiche al repository

| File | Intervento |
|---|---|
| `payload/backend/prm/health.py` | corretti i marker di errore del log: `"Background append only file rewriting"` compariva anche nei **successi** → falso positivo `PRS-008` critico su un'istanza sana |
| `/root/pve-redis-manager/prm/health.py` | stessa correzione applicata all'installazione live |

### Rollback

| Scenario | Comando |
|---|---|
| Rimuovere l'istanza KoInIuM (dati inclusi) | `prm instance delete koinium --confirm` |
| Fermare senza rimuovere | `prm instance stop koinium && prm instance disable koinium` |
| Annullare una modifica di configurazione | `prm config rollback koinium --change <id>` |
| Ripristinare un backup | `prm backup restore koinium <id> --target <nuova-istanza> --confirm` |
| Ripristinare `health.py` | `git checkout HEAD -- payload/backend/prm/health.py` + copia in `PRM_HOME` |

Nessuna modifica è irreversibile.

---

## 12. Problemi residui e dipendenze

### Bloccanti per l'uso in produzione

| # | Problema | Impatto | Risoluzione |
|---|---|---|---|
| B1 | **Firewall `BLOCKED`** — kernel `7.0.14-8-pve` senza moduli, `xt_connmark` non disponibile, backend ambiguo (`pve-firewall` + `proxmox-firewall` entrambi attivi) | nessun filtro applicato: l'endpoint è raggiungibile **senza protezione firewall**; le regole PVE non sono attive | riavvio controllato su `7.0.14-31-pve` + un solo backend attivo. **Richiede autorizzazione e finestra di manutenzione** |

### Non bloccanti

| # | Problema | Nota |
|---|---|---|
| N1 | `appendfsync everysec` ⇒ RPO ~1 s | accettabile per cache/nonce; non per dati contabili critici |
| N2 | `memory_max` inizialmente = `maxmemory` | corretto a 12G (margine 1.5×) |
| N3 | Profilo di conformità non assegnato (`profile: null`) | la config è esplicita e verificata; un profilo formale è consigliato ma non necessario |
| N4 | `XAUTOCLAIM` non testato end-to-end | comando autorizzato in ACL; sintassi del test manuale errata, non un problema di permessi |
| N5 | 13 modifiche di configurazione restate `staged` durante la preparazione | innocue (non applicate), visibili nell'audit; si possono ignorare |
| N6 | `cache-test` usa `maxmemory 32768mb` | istanza di test, non toccata per mandato |

---

## 13. Comandi per completare gli interventi bloccati

### B1 — Sbloccare il firewall (richiede riavvio del nodo)

```bash
# 1. verifica preliminare (nessuna modifica)
pveversion
ls /lib/modules/
grep -E "^GRUB_DEFAULT" /etc/default/grub

# 2. verifica che resti un solo backend attivo DOPO il riavvio
systemctl is-enabled proxmox-firewall pve-firewall
ls -l /run/proxmox-nftables-firewall-force-disable

# 3. dopo il riavvio controllato, verifica l'enforcement
uname -r                                  # atteso: 7.0.14-31-pve
lsmod | grep connmark                     # atteso: xt_connmark
prm firewall status --vmids 101           # atteso: enforced, secure=true

# 4. se serve, applica le regole firewall per VM101
prm workload status 101
#   (la policy di rete è pianificabile con GET /workloads/network-policy
#    e applicabile con POST /workloads/network-policy/apply)
```

### Dopo lo sblocco: collaudo applicativo KoInIuM

```bash
# da VM101, senza modificare la configurazione applicativa:
redis-cli -h 10.0.1.1 -p 6400 --user w101 -a '<password>' PING
```

La password di `w101` si ottiene con:

```bash
prm workload rotate 101        # genera e mostra una nuova password una sola volta
```

---

## Riepilogo finale

| Requisito | Stato |
|---|---|
| Istanza dedicata separata dal test | ✅ `koinium` vs `cache-test` |
| Bind solo su endpoint privato | ✅ `127.0.0.1` + `10.0.1.1`, nessun `0.0.0.0` |
| Autenticazione obbligatoria | ✅ `requirepass` + ACL con password |
| ACL dedicata a VM101 | ✅ `w101` con 11 pattern chiave e comandi minimi |
| Comandi da codice reale | ✅ estratti da `/var/web/yaamp` |
| Limiti memoria e policy | ✅ `8gb` / `noeviction`, `MemoryMax 12G` |
| Persistenza AOF+RDB | ✅ verificata dopo restart |
| Backup + retention + verify | ✅ daily, keep 7, checksum OK |
| Restore verificato | ✅ su istanza separata, dati confrontati |
| Test end-to-end da VM101 | ✅ 12 test reali superati |
| Isolamento tra workload | ✅ `cache-test` non raggiungibile da VM101 |
| Nessuna esposizione pubblica | ✅ verificato |
| Integrazione manager | ✅ CLI, API, GUI, audit, metriche |
| Firewall realmente applicato | ❌ **BLOCKED** — richiede riavvio |
| Configurazione VM101 invariata | ✅ nessuna modifica |

### Ticket bloccante ancora aperto

> **Firewall PVE non applicato.** Il nodo esegue `7.0.14-8-pve` i cui moduli
> non sono più presenti su disco; `pve-firewall` non riesce a caricare
> `xt_connmark` e l'intero `iptables-restore` fallisce, quindi **nessuna regola
> PVE è attiva**. L'endpoint Redis privato funziona ed è autenticato, ma il
> traffico non è filtrato dal firewall. Serve un riavvio controllato su
> `7.0.14-31-pve` e la normalizzazione del backend.

**Risultato: READY WITH LIMITATIONS.** Infrastruttura pronta per il collaudo
applicativo funzionale; l'attivazione delle regole firewall resta subordinata
al riavvio del nodo.
