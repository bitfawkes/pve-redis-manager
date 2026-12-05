# Report: stato di enforcement del firewall Redis (fase 7)

**Data**: 2026-12-06
**Versione integrazione**: 1.4.0 (precedente: 1.3.0)
**Nodo verificato**: Proxmox VE 9.3.1 / Debian 13.8
**Ambito**: distinguere in modo affidabile `CONFIGURED` / `ENFORCED` / `BLOCKED`
per il firewall che protegge gli endpoint Redis, con politica **fail-closed**.

---

## 1. Problema

Il manager Redis applicava regole firewall tramite `pvesh` e riportava
`applied: true` in base al solo esito dell'accettazione API. Questo non è una
prova che le regole siano **effettivamente attive nel kernel**:

- `pvesh create .../firewall/rules` scrive la configurazione;
- l'applicazione reale la fa `pve-firewall` (o `proxmox-firewall`), e può
  fallire silenziosamente (`iptables-restore: line N failed`, moduli netfilter
  assenti, servizio fermo, backend non allineato).

Risultato: una connessione poteva essere dichiarata "sicura" mentre il traffico
era di fatto non filtrato, oppure bloccato senza che il manager lo sapesse.

---

## 2. Implementazione

### 2.1 Nuovo modulo `payload/backend/prm/fwstatus.py`

Punto unico di verifica, **sola lettura**, che non modifica mai firewall, rete o
servizi.

**Stati**

| Costante | Valore | Significato |
|---|---|---|
| `CONFIGURED` | `configured` | regole dichiarate, nessuna prova di applicazione |
| `ENFORCED` | `enforced` | regole presenti nel ruleset effettivo, nessun errore di applicazione |
| `BLOCKED` | `blocked` | enforcement non dimostrabile |

**Verifiche eseguite**

| Verifica | Comando / sorgente | Se negativa |
|---|---|---|
| servizio attivo | `systemctl is-active pve-firewall\|proxmox-firewall` | nessuno attivo o esito non determinabile → `BLOCKED` |
| errori applicazione | `journalctl -u <unit> --since "15 min ago"` filtrato su marker (`iptables-restore: line`, `nft: failed`, `failed to apply`, `could not load match`, `can't initialize`, `No chain/target/match`, `ERROR:`) | `BLOCKED` |
| kernel in esecuzione | `uname -r` | se vuoto → `BLOCKED` |
| directory moduli | `/lib/modules/<kernel-in-esecuzione>` | assente → `BLOCKED` |
| moduli netfilter | `lsmod` + `modinfo` per `connmark`, `conntrack`, `mark`, `physdev`, `set` | mancante → `BLOCKED`; non determinabile → `BLOCKED` |
| ruleset iptables | `iptables -S` | rc≠0 o output vuoto → `BLOCKED` |
| ruleset nftables | `nft list ruleset` | rc≠0 o output vuoto → `BLOCKED` |
| **regole PVE applicate** | presenza catene base `PVEFW-FORWARD`/`PVEFW-INPUT`/`PVEFW-OUTPUT` nel ruleset iptables, oppure tabella Proxmox nel ruleset nft | assenti → `BLOCKED` (un servizio attivo senza ruleset NON è enforcement) |
| regole per guest | presenza catena `PVEFW-<vmid>-IN/OUT` con marking CONNMARK (iptables) o riferimento al vmid (nft) | assente → `BLOCKED` |
| backend | flag `/run/proxmox-nftables-firewall-force-disable`, presenza di `/usr/libexec/proxmox/proxmox-firewall`, stato dei due servizi | **ambiguo/incoerente → `BLOCKED`** (mai un default per comodità) |

**Invariante fail-closed**

```python
enforced = (firewall_status == ENFORCED)
return {..., "secure": bool(enforced)}   # mai True se non dimostrato
```

Ogni condizione incerta produce `blocked` **e** una `reason` leggibile che
identifica la causa esatta (kernel, modulo, servizio, vmid).

### 2.2 Integrazione API

| Endpoint | Modifica |
|---|---|
| `GET /api/v1/firewall/status?vmids=101,102` | **nuovo**: stato completo (nodo o per-vmid) |
| `GET /api/v1/instances/{name}/persistence` | aggiunto blocco `firewall` |
| `GET /api/v1/workloads/network-policy` | aggiunto `firewall` per ogni entry |
| `GET /api/v1/workloads/{vmid}` | `workload_status()` include i campi di sicurezza |
| `POST /api/v1/workloads/{vmid}/check` | `check_connectivity()` include i campi su **tutti** i percorsi di ritorno |
| `POST /api/v1/workloads/network-policy/apply` | `apply_network_policy()` distingue `applied` (accettazione PVE) da `enforced` (verifica nel ruleset) |

### 2.3 CLI e GUI

- `prm firewall status [--vmids 101,102]`
- GUI: `PVE.redis.Utils.firewallMeta()` mappa gli stati su
  `CONFIGURED`→warning, `ENFORCED`→ok, `BLOCKED`→error;
  colonna **Sicurezza** nella card "Workload PVE" (✔ protetta /
  ⛔ NON protetta), banner di allerta, campo nel dettaglio istanza.

---

## 3. Test

`tests/test_fwstatus.py` — 22 casi, tutti verdi. Il modulo esegue comandi
**reali**; nei test viene sostituito solo il punto unico `_run` con risposte
controllate, lasciando in esecuzione l'intera logica di valutazione.

| # | Scenario | Esito atteso | Stato |
|---|---|---|---|
| 1 | Firewall funzionante, regole applicate | `enforced` | OK |
| 2 | Stato nodo senza VMID | `enforced` | OK |
| 3 | Servizio `pve-firewall` fermo | `blocked` | OK |
| 4 | Errore `iptables-restore` recente | `blocked` | OK |
| 5 | Errore di applicazione nft | `blocked` | OK |
| 6 | Modulo `connmark` mancante | `blocked` + nome modulo in `reason` | OK |
| 7 | Directory `/lib/modules/<kernel>` assente | `blocked` | OK |
| 8 | Regole configurate ma non applicate | `blocked`, `configured=True` | OK |
| 9 | Regole applicate | `enforced`, `per_vmid` positivo | OK |
| 10 | Ruleset `iptables -S` non leggibile | `blocked` | OK |
| 11 | `uname -r` vuoto | `blocked` | OK |
| 12 | Backend nftables con regole | `enforced`, backend `nftables` | OK |
| 13 | Backend nftables senza regole guest | `blocked` | OK |
| 14 | Flag force-disable nft presente | backend `iptables` | OK |
| 15 | Binario `proxmox-firewall` assente | fallback a `iptables` | OK |
| 16 | **Invariante**: nessuno stato incerto è `enforced` | mai `enforced` | OK |
| 17 | **Invariante**: `secure ⇒ enforced` | sempre vero | OK |
| 18 | Solo lo stato pulito è `enforced` | `enforced` | OK |
| 19 | `security_state()` espone solo i campi compatti | 6 chiavi | OK |
| 20 | Match catena iptables `PVEFW-<vmid>` | positivo/negativo | OK |
| 21 | Match catena nft `guest-<vmid>` | positivo/negativo | OK |
| 22 | Campi obbligatori della risposta | presenti | OK |

Suite completa: `bash tests/run-tests.sh` → **35 ok, 0 ko**.

### NOTA METODOLOGICA

> I test unitari **non** dimostrano che il firewall del nodo sia in
> enforcement. Dimostrano che il **classificatore** non può dichiarare
> `ENFORCED` in condizioni incerte. La verifica di `ENFORCED` richiede il
> controllo reale del ruleset sul nodo (§4).

---

## 4. Stato reale del nodo (verifica eseguita)

```
firewall_status : blocked
configured      : true
enforced        : false
secure          : false
checked_at      : 2026-12-05T03:54:52
kernel          : 7.0.14-8-pve      (in esecuzione)
modules_dir     : /lib/modules/7.0.14-8-pve  → ASSENTE
missing_modules : connmark
backend         : unknown  (pve-firewall=active, proxmox-firewall=active,
                  flag force-disable presente → backend ambiguo)
ruleset_applied : false
reason          : backend firewall non determinabile: pve-firewall e
                  proxmox-firewall entrambi attivi; moduli kernel
                  mancanti per il kernel in esecuzione (7.0.14-8-pve):
                  connmark — directory assente; vmid 101: backend non
                  determinabile
```

**Causa**: il nodo esegue kernel `7.0.14-8-pve` (avviato 2026-08-05), mentre il
kernel installato è `7.0.14-31-pve` (2026-11-29). La directory dei moduli del
kernel in esecuzione non esiste, quindi `pve-firewall` non può caricare
`xt_connmark` e fallisce l'applicazione del ruleset. È un **orfano di kernel**,
non un difetto della configurazione.

**Conseguenza**: le regole risultano configurate in PVE ma non attive. Il
manager ora lo riporta correttamente come `blocked` invece di dichiarare sicure
le connessioni.

**Azione risolutiva** (unica, richiede approvazione): riavvio controllato del
nodo per passare a `7.0.14-31-pve`. Nessuna modifica a firewall, rete, servizi o
istanze è stata effettuata in questa fase.

---

## 5. Limiti residui

1. **Enforcement non rilevabile senza nodo sano**: finché il kernel in
   esecuzione non ha i moduli, lo stato resterà `blocked`. È il comportamento
   corretto (fail-closed), non un bug.
2. **Ritardo di riconciliazione**: `pve-firewall` applica con una latenza
   (`status update error` / polling). Immediatamente dopo l'apply la verifica
   può risultare `blocked`: è voluto, per non dichiarare sicuro ciò che non è
   ancora dimostrato.
3. **nftables**: il backend nft è rilevato e verificato, ma sul nodo attuale è
   disattivato dal flag di force-disable; i test nft usano dati controllati e
   non sono stati validati su un nodo con nft realmente attivo.
4. **Errori nel journal**: la finestra di osservazione è di 15 minuti e si basa
   su marker testuali; un errore con messaggio non previsto non verrebbe
   rilevato. Il rischio è mitigato dal controllo diretto del ruleset, che è
   l'evidenza primaria.
5. **`configured`**: deriva dalla presenza di servizio attivo o di VMID
   richiesti; non rilegge i file `.fw`. È intenzionale: il valore che conta è
   `enforced`.
6. Il manager continua a funzionare con firewall `blocked`, ma **non**
   dichiara mai sicura una connessione in quello stato.

---

## 6. File modificati

| File | Intervento |
|---|---|
| `payload/backend/prm/fwstatus.py` | nuovo modulo (classificazione fail-closed) |
| `payload/backend/prm/api.py` | `/firewall/status`, campi in persistence e network-policy |
| `payload/backend/prm/cli.py` | comando `firewall status` |
| `payload/backend/prm/workloads.py` | campi di sicurezza in status/check/apply |
| `payload/gui/pve-redis.js` | badge, colonna Sicurezza, banner, campo dettaglio |
| `tests/test_fwstatus.py` | nuovo, 33 casi (22 iniziali + 11 anti-falso-positivo) |
| `tests/test_phase2.py` | adattato al nuovo flusso di verifica |
| `tests/run-tests.sh` | aggiunto il test enforcement |
| `README.md`, `README.en.md` | sezione "Stato di enforcement del firewall" |
| `CHANGELOG.md` | voce 1.4.0 |
| `manifest/compatibility.json`, `manifest/files.json` | `integration_version` → 1.4.0 |
| `manifest/checksums.sha256` | rigenerato (38 file) |

---

## 7. Vincoli rispettati

- Nessun riavvio del nodo.
- Nessun `modprobe` / `insmod`.
- Nessuna scrittura su `iptables` / `nft`.
- Nessun riavvio di servizi.
- Nessuna modifica di configurazione firewall o rete live.
- Nessun deploy.
- Nessuna modifica a VM101/KoInIuM o ai binding esistenti.
- Commit effettuati solo dopo il completo passaggio dei test.

---

## 8. Conclusione

Il manager ora **distingue in modo verificabile** configurazione ed enforcement e
applica una politica rigorosamente fail-closed: nessuna connessione è dichiarata
sicura se l'enforcement non è dimostrato. Sul nodo attuale lo stato corretto è
`blocked`, con causa puntuale e unica azione risolutiva nota (riavvio controllato
sul kernel `7.0.14-31-pve`).
