# FIREWALL — ROOT CAUSE REPORT
### `pve-firewall` non applica le regole: `xt_connmark` non disponibile

- **Data**: 2026-12-05
- **Nodo**: `pve` (`pve.bitfawkes.com`)
- **Ambito**: sola diagnosi. Nessuna modifica al nodo, nessun `modprobe`, nessun comando `iptables`/`nft` di scrittura, nessun riavvio, nessun deploy, nessun commit.
- **Autore**: agente Proxmox Redis Integration

---

## 0. TL;DR

La causa **non** è “manca il modulo `xt_connmark`” in senso assoluto: il modulo **esiste ed è installato** nel kernel supportato (`7.0.14-31-pve`) e il suo autoload è configurato. Il problema è che il nodo sta **eseguendo un kernel vecchio (`7.0.14-8-pve`) per il quale non esistono moduli sul filesystem** (l’unica directory `modules/` presente è `7.0.14-31-pve`). Quindi ogni estensione netfilter che richiede il caricamento di un modulo figlio non riesce a caricarlo, `iptables-restore` fallisce e `pve-firewall` non può applicare alcuna regola.

Prova decisiva:

```text
# modprobe -n -v xt_connmark   (dry-run: non carica nulla)
modprobe: FATAL: Module xt_connmark not found in directory /lib/modules/7.0.14-8-pve
```

Al contempo:

```text
# find /lib/modules/7.0.14-31-pve -name xt_connmark.ko
/lib/modules/7.0.14-31-pve/kernel/net/netfilter/xt_connmark.ko
```

Il kernel installato (e configurato nei bootloader UEFI) è il **31**, ma il nodo è **attivo da 121 giorni** sul kernel **-8** (boot del **2026-08-05 16:14**), quindi non ha mai eseguito il reboot che avrebbe caricato il kernel con i moduli presenti.

---

## 1. Evidenze e comandi eseguiti

### 1.1 Versioni

| Comando | Output (estratto) |
|---|---|
| `pveversion` | `pve-manager/9.3.1/4cbab754a7da645d (running kernel: 7.0.14-8-pve)` |
| `cat /etc/debian_version` | `13.8` |
| `uname -a` | `Linux pve 7.0.14-8-pve #1 SMP PREEMPT_DYNAMIC PMX 7.0.14-8 (2026-07-28T10:28Z) x86_64` |
| `dpkg -l \| grep proxmox-kernel` | `proxmox-kernel-7.0 7.0.14-31`, `proxmox-kernel-7.0.14-31-pve-signed 7.0.14-31` |

### 1.2 Mismatch kernel in esecuzione ↔ moduli installati

| Comando | Output |
|---|---|
| `ls -la /lib/modules/` | **unica** directory: `7.0.14-31-pve` |
| `ls /boot/ \| grep vmlinuz` | `vmlinuz-7.0.14-31-pve`, `initrd.img-7.0.14-31-pve` |
| `find /lib/modules/7.0.14-31-pve -name 'xt_connmark*'` | `/lib/modules/7.0.14-31-pve/kernel/net/netfilter/xt_connmark.ko` |
| `find /lib/modules/7.0.14-31-pve -name 'xt_conntrack*'` | `/lib/modules/7.0.14-31-pve/kernel/net/netfilter/xt_conntrack.ko` |
| `grep xt_connmark /lib/modules/7.0.14-31-pve/modules.dep` | `kernel/net/netfilter/xt_connmark.ko: x_tables.ko nf_conntrack.ko nf_defrag_ipv6.ko nf_defrag_ipv4.ko` |
| `grep -i connmark /lib/modules/7.0.14-31-pve/modules.alias` | `alias ipt_connmark xt_connmark`, `alias ip6t_connmark xt_connmark` |
| `grep -c . /lib/modules/7.0.14-31-pve/modules.dep` | `6903` moduli catalogati |

### 1.3 Lookup del kernel in esecuzione (dry-run, nessuna modifica)

| Comando | Output |
|---|---|
| `modinfo xt_connmark` | `modinfo: ERROR: Module xt_connmark not found.` |
| `modprobe -n -v xt_connmark` | `modprobe: FATAL: Module xt_connmark not found in directory /lib/modules/7.0.14-8-pve` |
| `cat /proc/sys/kernel/modprobe` | `/sbin/modprobe` (→ `../bin/kmod`, pacchetto kmod 34.2-2) — l’autoload è configurato correttamente |

### 1.4 Stato netfilter effettivo

| Comando | Output |
|---|---|
| `ls -la /usr/sbin/iptables` | symlink → `/etc/alternatives/iptables` |
| `iptables --version` | `iptables v1.8.11 (legacy)` |
| `iptables -j CONNMARK --help` | `Warning: Extension CONNMARK revision 0 not supported, missing kernel module?` |
| `iptables -m connmark --help` | `Warning: Extension connmark revision 0 not supported, missing kernel module?` |
| `iptables -m conntrack --help` | OK (`--ctstate`, `--ctstatus`, …) → `xt_conntrack` è caricato |
| `lsmod \| grep -E 'xt_connmark\|xt_conntrack\|xt_mark'` | presente `xt_conntrack`, `xt_mark`, **assente `xt_connmark`** |

Nota: il messaggio “Extension X not supported” **non** è un errore del comando `iptables` (restituisce `rc=0`), ma la segnalazione che l’estensione userspace non trova il modulo kernel corrispondente. È identico al warning emesso da `iptables-restore`.

### 1.5 Errore di `pve-firewall`

Pacchetti: `pve-firewall 6.0.9`, `proxmox-firewall 1.2.7`, `iptables 1.8.11-2`, `nftables 1.1.3-1`, `ipset 7.22-1+b1`.
Servizio: `pve-firewall.service` `active (running)` da `2026-10-31 09:14:57`, PID 365634.

```text
# journalctl -u pve-firewall  (ripetuto ogni ~10 s)
status update error: Warning: Extension CONNMARK revision 0 not supported, missing kernel module?
                     Warning: Extension CONNMARK is not supported, missing kernel module?
                     Warning: Extension mac revision 0 not supported, missing kernel module?
                     iptables_restore_cmdlist: iptables-restore: line 24 failed
```

### 1.6 Codice che genera la regola

`/usr/share/perl5/PVE/Firewall.pm:2782` nella funzione `ruleset_create_vm_chain`:

```perl
# needs to be first, to ensure that it gets always applied
ruleset_addrule($ruleset, $chain, "", "-j CONNMARK --set-mark $vmid");
```

Ogni catena di firewall di una VM/CT inizia con una regola **CONNMARK --set-mark &lt;vmid&gt;** (marking conntrack per identificare il traffico della risorsa; è il meccanismo base del firewall per-guest, anche indipendentemente dal fatto che l’utente abbia definito regole). Per questo il fallimento compare **appena esiste almeno una VM/CT con firewall abilitato** e riguarda sempre la medesima riga del ruleset generato.

### 1.7 Backend firewall: due servizi attivi, di cui uno non effettivo

| Evidenza | Output |
|---|---|
| `ls -la /run/proxmox-nftables-firewall-force-disable` | **presente** (creato `Aug 5 16:14` = ora di boot) |
| `sed` di `PVE/Firewall.pm` (default opzione) | `nftables => { default => 0 }` → backend nft **opt-in** |
| `grep nftables /etc/pve/nodes/pve/host.fw /etc/pve/firewall/cluster.fw` | nessuna opzione impostata |
| `nft list tables` | solo `table inet f2b-table` (fail2ban) — **nessuna tabella Proxmox** |
| `proxmox-firewall.service` | `active (running)`, ma nessun log negli ultimi 10 minuti e nessuna regola nft PVE |
| `iptables -S \| wc` | 177 regole `-A`, 16 catene `-N` (impostazione iptables legacy precedente al problema) |

Conclusione: il nodo usa il backend **iptables legacy** di `pve-firewall`; `proxmox-firewall` (nft) è installato e attivo come servizio ma **disabilitato come backend** (flag `force-disable` + opzione `nftables` non attiva). Quindi l’errore viene da `pve-firewall` e non è aggirabile semplicemente “attivando” l’altro servizio senza una scelta esplicita di configurazione.

### 1.8 Cronologia del boot

| Comando | Output |
|---|---|
| `uptime` | `up 121 days` |
| `who -b` | `system boot 2026-08-05 16:14` |
| `last reboot` | `7.0.14-8-pve  Wed Aug 5 16:14 - still running` (precedente: `7.0.6-2-pve`) |
| `cat /proc/cmdline` | `initrd=\EFI\proxmox\7.0.14-8-pve\initrd.img-7.0.14-8-pve root=ZFS=rpool/ROOT/pve-1 …` |
| `proxmox-boot-tool status` | tutti gli ESP configurati con versioni `7.0.14-31-pve` |
| `dpkg` install list | `proxmox-kernel-7.0.14-31-pve-signed` installato il **2026-11-29 04:00** |
| `efibootmgr -v` | `BootCurrent: 001F` — entry “Linux Boot Manager” (EFI ESP diversa da quella che ospita `\EFI\proxmox\7.0.14-8-pve`, lasciata dal vecchio bootloader) |

I kernel `7.0.14-8-pve` e `7.0.6-2-pve` **non sono più presenti** nel filesystem (né moduli né immagini): sono stati rimossi dagli aggiornamenti (es. `proxmox-kernel-helper`), ma il nodo non è mai stato riavviato dal 5 agosto. Il kernel `-31` è installato e configurato dall’autunno, ma non è ancora stato eseguito.

---

## 2. Root cause

### 2.1 Catena causale dimostrata

1. `pve-firewall` (backend iptables legacy, attivo) compila il ruleset e, per ogni catena di VM/CT, emette `-j CONNMARK --set-mark <vmid>` (`Firewall.pm:2782`).
2. Il comando `iptables-restore` interroga l’estensione userspace `ipt_CONNMARK.so` per la revisione 0; questa deve caricare via autoload il modulo kernel `xt_connmark`.
3. `modprobe` cerca `xt_connmark` nella directory del kernel **in esecuzione**, `/lib/modules/7.0.14-8-pve`.
4. Quella directory **non esiste**: `/lib/modules` contiene solo `7.0.14-31-pve` (kernel installato, non in esecuzione).
5. Il caricamento fallisce → l’estensione è “not supported” → `iptables-restore` rifiuta il ruleset alla riga 24 con la regola CONNMARK.
6. `pve-firewall` interrompe l’apply e ritenta ogni ~10 s: **nessuna regola PVE viene applicata**, comprese le regole dei workload Redis.

### 2.2 Perché manca il modulo

Non è un pacchetto mancante: `xt_connmark.ko` è presente nel pacchetto kernel installato (`proxmox-kernel-7.0.14-31-pve-signed`), elencato in `modules.dep` e aliasato in `modules.alias`. Manca solo **per il kernel in esecuzione**, che è una release precedente i cui file sono stati rimossi dagli aggiornamenti. Le altre estensioni netfilter funzionano perché sono **compilate nel kernel (`=y`)** o già caricate da altri servizi (es. `xt_conntrack`, `xt_mark`, `xt_set`, `nf_conntrack` compaiono in `lsmod` con il loro path `Live`), mentre `xt_connmark` risulta `=m` e richiede il caricamento.

### 2.3 Natura del difetto

- **Non** è un bug di Proxmox VE 9.3 né una regressione del pacchetto `pve-firewall 6.0.9`: il comportamento è corretto (fallisce esplicitamente se un’estensione richiesta non è disponibile).
- **Non** è un problema di `CONNMARK` in sé: è un **disallineamento kernel in esecuzione / moduli installati**, tipico di un nodo rimasto acceso durante aggiornamenti kernel che hanno rimosso le versioni precedenti.
- Concausa: il nodo **non è mai stato riavviato** dal 2026-08-05, quindi continua a girare su un kernel “orfano” di moduli. Il bootloader UEFI attualmente in uso (`BootCurrent 001F`) punta a un’immagine di boot che carica ancora il kernel `-8`, mentre `proxmox-boot-tool` ha aggiornato gli ESP con il `-31`: serve un riavvio (con verifica del boot corretto) per allineare tutto.

### 2.4 Livello di certezza

| Affermazione | Stato |
|---|---|
| `xt_connmark` assente per il kernel in esecuzione `-8` e presente per il `-31` | **DIMOSTRATO** (output `modprobe -n`, `find`, `ls -la /lib/modules`) |
| `pve-firewall` fallisce a causa dell’estensione CONNMARK | **DIMOSTRATO** (warning dedicato + `iptables-restore` line 24 + codice `Firewall.pm:2782`) |
| Le regole PVE non sono applicate | **DIMOSTRATO** (nessuna tabella nft PVE; errori di apply continui; catene iptables ferme allo stato precedente) |
| Il nodo gira su kernel vecchio da un riavvio mancante | **DIMOSTRATO** (`uptime`, `last reboot`, `/proc/cmdline`, `proxmox-boot-tool status`, data pacchetto kernel) |
| Perché il firmware UEFI ha selezionato `BootCurrent 001F` (ESP con loader `-8`) | **NON DETERMINATO** — richiederebbe la lettura degli ESP, non montati nel namespace corrente; non incide sulla causa (basta che il prossimo boot usi `-31`) |

---

## 3. Soluzioni compatibili, ordinate per sicurezza

> Tutte le soluzioni richiedono **un riavvio del nodo** (o almeno un cambio kernel): nessuna può essere applicata a caldo senza moduli del kernel `-8` (che non esistono più). Il riavvio del nodo **non è mai** un’operazione leggera in un ambiente con VM/LXC attive: va pianificato con lo spegnimento/migrazione controllata dei guest.

### S1 — Riavvio controllato del nodo sul kernel installato `7.0.14-31-pve` (raccomandata)

- **Cosa**: pianificare un riavvio; accertarsi che il bootloader carichi `7.0.14-31-pve` (già configurato in `proxmox-boot-tool status`); verificare al boot `uname -r` = `7.0.14-31-pve`, `lsmod | grep xt_connmark` e `pve-firewall` senza errori.
- **Compatibilità PVE 9.3**: totale (kernel ufficiale firmato, già installato).
- **Impatto**: VM/LXC vanno fermate o migrate; il nodo è offline per il tempo del reboot. Nessuna modifica a rete/firewall/config.
- **Riavvio richiesto**: sì (è la soluzione).
- **Rischio**: medio — dipende dalla corretta sequenza di spegnimento dei guest e dal verificare che il boot UEFI scelga il kernel `-31`.
- **Rollback**: nessuna modifica persistente; in caso di problemi si può riavviare scegliendo la voce `-31` dal menu di boot UEFI (già presente).
- **Riferimenti**: Proxmox — "Proxmox VE Administration Guide → Firmware Updates / System Booting" e note di release `proxmox-kernel-helper` (gestione automatica kernel precedenti).

### S2 — Aggiornare il pacchetto kernel tramite `apt` e poi riavviare

- **Cosa**: `apt update && apt dist-upgrade` per assicurarsi che `proxmox-kernel-7.0` sia allineato, poi riavvio.
- **Compatibilità PVE 9.3**: totale (percorso ufficiale).
- **Impatto**: come S1, più eventuali aggiornamenti di altri pacchetti (richiede finestra di manutenzione più ampia e attenzione ai servizi PVE che richiedono riavvio).
- **Riavvio richiesto**: sì.
- **Rischio**: medio-alto (aggiornamento esteso + riavvio).
- **Rollback**: snapshot/backup di sistema prima dell’upgrade; boot sul kernel precedente solo se presente.
- **Riferimenti**: Proxmox — "Package Repositories / System Software Updates".

### S3 — Attivare il backend nftables `proxmox-firewall` in modo esplicito

- **Cosa**: impostare l’opzione `nftables: 1` nelle opzioni firewall del nodo (host.fw) e allineare la configurazione; il flag `/run/proxmox-nftables-firewall-force-disable` viene rimosso automaticamente da `pve-firewall` quando il backend nft è selezionato.
- **Compatibilità PVE 9.3**: supportata (`proxmox-firewall 1.2.7` installato, binario presente), ma è un cambio di backend che richiede conoscenza delle differenze semantiche (es. gestione delle regole, conntrack, log).
- **Impatto**: sostituisce l’intero meccanismo di firewall del nodo; richiede test approfonditi di tutte le regole esistenti (host.fw, cluster.fw, VM/LXC).
- **Riavvio richiesto**: no, ma richiede `pve-firewall` restart e verifica; tuttavia **non risolve** il deficit di moduli per il kernel `-8` se altre estensioni richiedono moduli assenti (l’nft backend usa `nft` e non `iptables`, quindi aggira `xt_connmark`).
- **Rischio**: alto (cambio di architettura firewall su un nodo con molte VM/CT e regole custom).
- **Rollback**: rimuovere `nftables: 1`, riavviare `pve-firewall`; il flag force-disable viene ricreato.
- **Riferimenti**: PVE 9 — "Firewall: nftables" (opzione `nftables`, `proxmox-firewall`).

### S4 — Solo riavvio di `pve-firewall` (NON risolutiva)

- **Cosa**: `systemctl restart pve-firewall`.
- **Esito atteso**: **fallisce di nuovo** con lo stesso errore, perché il modulo resta assente per il kernel `-8`. Da non intraprendere come soluzione; utile solo a conferma.
- **Rischio**: nullo ma inutile.

### S5 — Caricare manualmente i moduli per il kernel in esecuzione (NON percorribile)

- **Cosa**: `modprobe xt_connmark` o copia di `.ko` dal kernel `-31`.
- **Esito**: impossibile — non esistono moduli `-8`; copiare quelli `-31` produce errori di version-magic. **Da non fare** (e vietato dai vincoli di questa indagine).

---

## 4. Rischi e rollback

| Soluzione | Rischio principale | Rollback |
|---|---|---|
| S1 riavvio su `-31` | fermo macchina; errato kernel al boot | nessuna modifica persistente; selezione manuale voce `-31` |
| S2 apt + riavvio | aggiornamento di altri pacchetti PVE | backup/snapshot di sistema pre-upgrade |
| S3 backend nft | regressioni di policy firewall su tutti i guest | rimozione opzione `nftables` + restart `pve-firewall` |

**Rischio trasversale**: la finestra di riavvio deve prevedere lo **spegnimento controllato** dei guest (soprattutto KoInIuM e i CT miner) e la verifica post-boot dell’integrazione Redis; nessun cutover applicativo è richiesto.

---

## 5. Raccomandazione tecnica

1. **S1** (riavvio controllato sul kernel `7.0.14-31-pve` già installato) è la soluzione corretta, minima e ufficiale. Il nodo è rimasto su un kernel orfano per ~121 giorni: il riavvio allinea kernel e moduli e sblocca `pve-firewall` e i workload Redis.
2. Prima del riavvio: verificare (sola lettura) che non ci siano aggiornamenti critici pendenti; pianificare la finestra con i guest; prendere nota dell’attuale `efibootmgr`/`proxmox-boot-tool status`.
3. Dopo il riavvio verificare: `uname -r` = `7.0.14-31-pve`, `lsmod | grep xt_connmark` presente, `journalctl -u pve-firewall` senza errori, `pve-firewall status` `enabled/running`, e solo allora riprendere il test di enforcement Redis (T10b).
4. **S3** (nft) **non è raccomandata ora**: è un cambio architetturale su un nodo con 25+ VM/LXC e regole custom; valutarla separatamente come progetto.
5. Non tentare caricamenti manuali o copie di moduli: sarebbe inefficace e rischioso.

---

## 6. Condizioni necessarie per autorizzare l’intervento

Per autorizzare l’esecuzione di S1 (riavvio) serve:

- [ ] conferma della finestra di manutenzione e della procedura di spegnimento dei guest (VM101 e CT miner inclusi);
- [ ] esplicita autorizzazione al **riavvio del nodo** (unica operazione che risolve);
- [ ] verifica preliminare che il bootloader UEFI scelga `7.0.14-31-pve` (es. boot entry/test su un nodo gemello o verifica degli ESP);
- [ ] assenza di aggiornamenti kernel in corso o pacchetti in stato inconsistente (`dpkg -C` pulito);
- [ ] piano di verifica post-boot (kernel, moduli connmark, pve-firewall, workload Redis, servizi miner).

Per autorizzare S3 (nft) invece servirebbero: analisi d’impatto completa delle regole esistenti, ambiente di test, rollback verificato.

---

## 7. Impatto sull’integrazione Redis e proposte di correzione (NON implementate)

Stato attuale del manager rispetto al problema:

| Capacità richiesta | Stato nel repository locale v1.3.0 | Note |
|---|---|---|
| Rilevare un firewall non funzionante | **parziale** | `apply_network_policy` controlla solo l’esito della creazione regola, non lo stato di `pve-firewall` né `conntrack`/moduli |
| Distinguere `CONFIGURED` da `ENFORCED` | **parziale** | il piano distingue `applied` da `planned`, ma non verifica la catena kernel effettiva |
| Mostrare `CONFIGURED`/`ENFORCED`/`BLOCKED` | **assente** | oggi solo `applied: true/false` nel piano |
| Impedire di dichiarare sicura una connessione senza enforcement | **parziale** | `check_connectivity` verifica il TCP reale (bene), ma non distingue “raggiungibile perché regole applicate” da “raggiungibile perché il firewall non è attivo” |

Proposte (da implementare in un loop successivo, con test isolati):

1. **`firewall_status()`** in `workloads.py`: interrogare `pve-firewall status`/`journalctl -u pve-firewall` (errori `iptables-restore`), presenza di `/run/proxmox-nftables-firewall-force-disable`, moduli netfilter richiesti (`xt_connmark`, `xt_conntrack`) per il kernel in esecuzione.
2. **Stato a tre valori** (`enforced` / `configured` / `blocked`) in `plan_network_policy`/`GET /workloads/network-policy` e nella GUI della card Workload.
3. **`check_connectivity` arricchito**: se il firewall della risorsa è abilitato ma l’enforcement del nodo è `blocked`, non dichiarare “sicuro” un accesso: riportare `secure: false` con motivo.
4. **Health/alert** (modulo `health.py`): nuovo alert `PRS-011 firewall non applicato` con `critical`, basato su errori `pve-firewall` e assenza di moduli.
5. **Documentazione** del requisito kernel/moduli in `preflight.sh` e README.

---

## 8. Riepilogo finale (breve)

- **Cosa è dimostrato**: il nodo esegue il kernel `7.0.14-8-pve`, ma ha moduli solo per `7.0.14-31-pve`; quindi `xt_connmark` (necessario alla regola `CONNMARK --set-mark <vmid>` generata da `pve-firewall` per ogni catena di VM/CT) non è caricabile, `iptables-restore` fallisce e **nessuna** regola del firewall PVE (workload Redis inclusi) viene applicata. Il difetto deriva dal **mancato riavvio** dal 2026-08-05 e dalla rimozione dei vecchi kernel/moduli.
- **Cosa è ancora incerto**: perché l’UEFI abbia selezionato l’entry di boot `001F` (loader `-8`) invece delle entry `proxmox-boot-tool` aggiornate al `-31` — verificabile solo leggendo gli ESP (non montati); non cambia la causa, perché il `-31` è già l’unico kernel con moduli disponibili.
- **Unica operazione che richiede autorizzazione**: **un riavvio controllato del nodo** (S1) sul kernel `7.0.14-31-pve`, con spegnimento/migrazione pianificata dei guest e verifica post-boot. Nessuna altra modifica è necessaria, e nulla è stato applicato in questa diagnosi.
