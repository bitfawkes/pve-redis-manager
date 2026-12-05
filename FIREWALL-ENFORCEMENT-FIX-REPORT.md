# Report: audit e correzione firewall enforcement (fase 5)

**Data**: 2026-12-05
**Repository**: `/root/pve-redis-distribution`
**Ambito**: chiusura fase 1.4.0 — eliminazione dei falsi positivi nel
rilevamento `CONFIGURED / ENFORCED / BLOCKED`.

---

## 1. Difetti trovati e corretti

### D1 — Falso `ENFORCED` con servizio attivo e ruleset assente (CRITICO)

`status()` considerava `ENFORCED` il solo fatto che un servizio fosse attivo e
i moduli caricati; il ruleset non veniva mai richiesto quando `vmids` era
vuoto. **Riprodotto**: `iptables -S` vuoto + moduli ok → `enforced=True`,
`secure=True`.

**Correzione**: nuovo controllo `ruleset_applied`. In `ENFORCED` serve la prova
che il ruleset sia quello gestito da PVE:

- iptables: presenza di almeno una catena base `PVEFW-FORWARD`,
  `PVEFW-INPUT`, `PVEFW-OUTPUT`;
- nftables: presenza della tabella Proxmox.

Catene di terzi (docker, fail2ban) non valgono come enforcement.

### D2 — Falso `ENFORCED` con comando fallito ma output parziale (CRITICO)

`iptables -S` con `rc != 0` e output non vuoto veniva accettato (veniva
restituito il testo). Ora `rc != 0` **o** output vuoto ⇒ ruleset non
leggibile ⇒ `BLOCKED`, con l'errore riportato nella `reason`.

### D3 — Falso `ENFORCED` con backend incerto (ALTO)

`_backend_info()` ripiegava su `iptables` in modo implicito: un nodo con
situazione ambigua veniva verificato contro il ruleset sbagliato (e poteva
risultare "enforced" per coincidenza). Ora:

- `pve-firewall` **e** `proxmox-firewall` entrambi attivi → `unknown`;
- flag `force-disable` presente ma servizio nft ancora attivo → `unknown`;
- `unknown` ⇒ `BLOCKED` con motivazione esplicita.

Il controllo delle regole per-vmid usa il backend reale; con backend `unknown`
nessuna verifica viene fatta passare.

### D4 — Moduli con stato "non determinabile" trattati come ok (MEDIO)

Se `lsmod`/`modinfo` non erano eseguibili, `modules_available()` restituiva
`missing` solo per coincidenza; un `lsmod` vuoto per errore veniva letto come
"nessun modulo caricato" e i moduli risultavano `available` tramite `modinfo`,
producendo un esito positivo non fondato. Ora esiste lo stato `unknown` per
`rc` inatteso (comando assente, timeout) che porta a `BLOCKED`.

### D5 — `systemctl` non eseguibile interpretato come "servizio inattivo" (MEDIO)

`_service_state()` usava `out.strip() or "unknown"` senza guardare `rc`: un
errore di esecuzione poteva produrre un valore ambiguo. Ora `rc` inatteso
(≠ 0/3 per `is-active`, ≠ 0/1 per `is-enabled`) ⇒ `unknown` +
`indeterminate: True`, che concorre a `BLOCKED`.

### D6 — `apply_network_policy()` poteva perdere l'esito (ALTO)

Il ricontrollo post-applicazione chiamava `security_state()` senza protezione:
un'eccezione faceva fallire l'intera operazione dopo che le regole erano già
state accettate da PVE, e `enforced` veniva derivato da `checked["enforced"]`
senza richiedere anche `secure`. Ora:

- il ricontrollo è in `try/except` e in caso di errore produce `BLOCKED`;
- `enforced = applied AND enforced AND secure`;
- `secure = enforced`;
- `reason` distingue "accettata da PVE" da "verificata nel ruleset";
- nessun `int()` non protetto su vmid malformati.

### D7 — `/workloads/network-policy` poteva fallire su vmid malformati (BASSO)

`int(e["vmid"])` non protetto in `api.py`: una entry anomala faceva fallire
l'intera risposta. Ora i vmid non validi vengono saltati e la verifica procede
sugli altri.

### D8 — GUI: stato obsoleto o contraddittorio (MEDIO)

- se `/firewall/status` falliva, il banner manteneva il testo precedente
  (potenzialmente `ENFORCED`), lasciando uno stato obsoleto;
- risposte fuori ordine potevano sovrascrivere uno stato più recente;
- un valore `firewall_status` sconosciuto veniva mostrato così com'era;
- nel dettaglio istanza, `firewall` assente produceva `N/D` invece di
  "NON protetta";
- dopo `network-policy/apply` la UI non si ricaricava, mostrando lo stato
  precedente all'applicazione.

Correzioni: `normalizeFirewall()` (valori sconosciuti o non `enforced` ⇒
`blocked`, `secure=false`), `isSecure()`, sequenza anti-race `fwSeq`, errore di
rete ⇒ "Stato firewall non determinabile (NON protetta)", `reload()` esplicito
dopo l'apply, distinzione tra "applicate e verificate" e "accettate ma con
enforcement NON verificato".

---

## 2. File modificati

| File | Intervento |
|---|---|
| `payload/backend/prm/fwstatus.py` | D1–D5: `ruleset_applied`, `_ruleset_managed_iptables`, `MANAGED_RULESET_MARKERS`, `iptables_ruleset`/`nft_ruleset` più severi, backend `unknown`, stato moduli `unknown`, `indeterminate` in `_service_state` |
| `payload/backend/prm/workloads.py` | D6: ricontrollo protetto, `enforced = applied AND enforced AND secure`, `reason` esplicita |
| `payload/backend/prm/api.py` | D7: parsing vmid protetto in `/workloads/network-policy` |
| `payload/gui/pve-redis.js` | D8: `normalizeFirewall`, `isSecure`, anti-race `fwSeq`, errore ⇒ NON protetta, reload dopo apply, messaggio "enforcement NON verificato" |
| `tests/test_fwstatus.py` | fixture con catene PVE base + 11 nuovi casi anti-falso-positivo (22 → 33) |
| `FIREWALL-ENFORCEMENT-REPORT.md` | tabella verifiche aggiornata, stato nodo aggiornato |
| `FIREWALL-ENFORCEMENT-FIX-REPORT.md` | questo report |
| `manifest/checksums.sha256` | rigenerato |

---

## 3. Risultati dei test

```
python3 tests/test_fwstatus.py            → Ran 33 tests … OK
bash tests/run-tests.sh                   → RISULTATO: 35 ok, 0 ko
python3 -m compileall -q payload/backend/prm → OK
node --check payload/gui/pve-redis.js     → OK
```

Nuovi casi aggiunti (classe `TestDangerousFalsePositives` + varianti):

| Caso | Atteso |
|---|---|
| servizio attivo senza ruleset | `blocked`, `ruleset_applied=false` |
| ruleset con sole catene di terzi (docker/fail2ban) | `blocked` |
| `iptables -S` fallito con output parziale | `blocked` |
| `iptables -S` con output vuoto/spazi | `blocked` |
| moduli non determinabili (`lsmod`/`modinfo` rc=127) | `blocked`, `unknown_modules` non vuoto |
| backend ambiguo (entrambi i servizi attivi) | `blocked` |
| `systemctl` non eseguibile | `blocked` |
| nft senza tabella Proxmox | `blocked` |
| nft non leggibile | `blocked` |
| nodo senza vmid ma con ruleset applicato | `enforced` |
| flag force-disable con servizio nft ancora attivo | `blocked` |

Tutti i casi sono stati aggiunti anche all'invariante generale
`test_never_enforced_when_uncertain` (13 scenari).

---

## 4. Stato effettivo del firewall sul nodo

```
firewall_status : blocked
configured      : true
enforced        : false
secure          : false
kernel          : 7.0.14-8-pve   (in esecuzione; installato 7.0.14-31-pve)
modules_dir     : /lib/modules/7.0.14-8-pve → ASSENTE
missing_modules : connmark
backend         : unknown   (pve-firewall=active, proxmox-firewall=active,
                             flag force-disable presente → ambiguo)
ruleset_applied : false
```

Motivazioni riportate dal classificatore:

1. backend firewall non determinabile: `pve-firewall` e `proxmox-firewall`
   entrambi attivi;
2. moduli kernel mancanti per il kernel in esecuzione (`7.0.14-8-pve`):
   `connmark` — directory `/lib/modules/7.0.14-8-pve` assente.

**Resta `BLOCKED`**: la risoluzione richiede il riavvio del nodo sul kernel
installato (`7.0.14-31-pve`) e la normalizzazione del backend; entrambe sono
operazioni escluse dai vincoli di questa fase. Nessuna forzatura è stata
introdotta per ottenere un `ENFORCED` artificiale.

---

## 5. Commit e deploy

- **Nessun commit** effettuato.
- **Nessun deploy** effettuato: il manager in esecuzione non è stato toccato
  (resta la versione installata; istanza `cache-test` su porta 6399 intatta).

---

## 6. Conferma: nessun componente live modificato

- Nessun riavvio.
- Nessun `modprobe` / `insmod` / caricamento di moduli kernel.
- Nessuna scrittura su `iptables` / `nft` / `pve-firewall`.
- Nessuna modifica alla configurazione di rete.
- Nessun riavvio o ricaricamento di servizi.
- Nessun intervento su VM101, KoInIuM o sui relativi binding.
- Nessuna modifica a file installati (`/usr/share/pve-manager`,
  `/usr/share/perl5/PVE`, unit systemd): le modifiche sono confinate al
  repository `/root/pve-redis-distribution`.
