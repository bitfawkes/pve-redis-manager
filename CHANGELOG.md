# Changelog

Tutte le modifiche rilevanti di Proxmox Redis Integration.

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
