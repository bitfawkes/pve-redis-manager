# Mappatura endpoint — prm/api.py → PVE::API2::Redis

Route registrate: **86** (87 decoratori; `/api/v1/` e la radice `/` coincidono)

## Stato dipendenze Perl (aggiornato)

| Modulo Python | Funzioni | Modulo Perl | Test | Stato |
|---|---:|---|---:|---|
| `acl.py` | 14 | `Acl.pm` | 42 | ✅ |
| `auth.py` | 16 | `Auth.pm` | 48 | ⚠️ da ridurre (Decisione A) |
| `backup.py` | 38 | `Backup.pm` | 135 | ✅ |
| `caps.py` | 11 | `Caps.pm` | 14 | ✅ |
| `change.py` | 16 | `Change.pm` | 45 | ✅ |
| `diff.py` | 2 | `Diff.pm` | 31 | ✅ |
| `directives.py` | 6 | `Directives.pm` | 10 | ✅ |
| `fwstatus.py` | 18 | `FWStatus.pm` | 54 | ✅ |
| `health.py` | 8 | `Health.pm` | 52* | ✅ |
| `instances.py` | 44 | `Instances.pm` | 134 | ✅ |
| `lock.py` | 1 | `Lock.pm` | (store) | ✅ |
| `metrics.py` | 14 | `Metrics.pm` | 48 | ✅ |
| `paths.py` | 2 | `Paths.pm` | (foundation) | ✅ |
| `profiles.py` | 15 | `Profiles.pm` | 70 | ✅ |
| `redisconf.py` | 2 | `RedisConf.pm` | 37 | ✅ |
| `secrets.py` | 6 | `Secrets.pm` | (foundation) | ✅ |
| `storage.py` | 1 | `Store.pm` | 32 | ✅ |
| `updates.py` | 4 | `Updates.pm` | 52* | ✅ |
| `validate.py` | 9 | `Validate.pm` | 31 | ✅ |
| `workloads.py` | 21 | `Workloads.pm` | 45 | ✅ |

`*` `Health` e `Updates` condividono `t/perl-updates-health-parity.t`.

**Tutti i moduli di dominio sono migrati.** Restano non migrati solo:
- `api.py` (95 funzioni, strato HTTP) → sostituito da `PVE::API2::Redis` + `PVE::Redis::Proxy`
- `cli.py` (13 funzioni, entry point CLI) → sostituito da `bin/prm`

## Blocchi rimossi

Tutti i 33 endpoint precedentemente bloccati sono ora sbloccati:
`Change.pm` (9), `Workloads.pm` (12), `Backup.pm` (10), `FWStatus.pm` (3).

## Nota Decisione A (autenticazione)

Gli endpoint `/auth/*` **non verranno migrati come autenticazione locale**.
`/auth/login`, `/auth/users` (POST/DELETE/PUT) sono da rimuovere: PVE e'
l'unico provider di identita'. `/auth/check` e `/auth/pve-sso` restano come
verifica del ticket PVE. `Auth.pm` mantiene `verify_proxy`/`proxy_sign`
per la compatibilita' con i token gia' emessi.

| # | Metodo | Percorso | Funzione | Dipendenze | Bloccato da |
|---|---|---|---|---|---|
| 1 | POST | `/api/v1/auth/login` | `login` | auth | **pronto** |
| 2 | POST | `/api/v1/auth/pve-sso` | `pve_sso` | auth | **pronto** |
| 3 | GET | `/api/v1/auth/check` | `auth_check` | — | **pronto** |
| 4 | GET | `/api/v1/auth/users` | `list_users` | auth | **pronto** |
| 5 | POST | `/api/v1/auth/users` | `add_user` | auth | **pronto** |
| 6 | DELETE | `/api/v1/auth/users/{username}` | `del_user` | auth | **pronto** |
| 7 | PUT | `/api/v1/auth/users/{username}/password` | `set_password` | auth | **pronto** |
| 8 | GET | `/api/v1/system/info` | `system_info` | caps, paths | **pronto** |
| 9 | GET | `/api/v1/capabilities` | `capabilities` | caps | **pronto** |
| 10 | POST | `/api/v1/capabilities/refresh` | `capabilities_refresh` | caps | **pronto** |
| 11 | GET | `/api/v1/capabilities/{version}` | `capability` | caps | **pronto** |
| 12 | GET | `/api/v1/directives/catalog` | `directive_catalog` | directives | **pronto** |
| 13 | GET | `/api/v1/instances` | `instances_list` | instances | **pronto** |
| 14 | POST | `/api/v1/instances` | `instance_create` | instances | **pronto** |
| 15 | GET | `/api/v1/instances/{name}` | `instance_get` | instances | **pronto** |
| 16 | PUT | `/api/v1/instances/{name}` | `instance_update` | instances | **pronto** |
| 17 | DELETE | `/api/v1/instances/{name}` | `instance_delete` | instances | **pronto** |
| 18 | GET | `/api/v1/instances/{name}/status` | `instance_status` | instances | **pronto** |
| 19 | GET | `/api/v1/instances/{name}/logs` | `instance_logs` | instances | **pronto** |
| 20 | GET | `/api/v1/instances/{name}/connections` | `instance_connections` | instances | **pronto** |
| 21 | GET | `/api/v1/instances/{name}/acl/log` | `instance_acl_log` | acl | **pronto** |
| 22 | POST | `/api/v1/instances/{name}/clone` | `instance_clone` | instances | **pronto** |
| 23 | POST | `/api/v1/instances/{name}/auth/migrate` | `instance_auth_migrate` | instances | **pronto** |
| 24 | GET | `/api/v1/instances/{name}/config` | `instance_config` | — | **pronto** |
| 25 | GET | `/api/v1/instances/{name}/config/active` | `instance_config_active` | instances, secrets | **pronto** |
| 26 | PUT | `/api/v1/instances/{name}/config` | `instance_config_set` | change, instances, secrets | Change |
| 27 | PUT | `/api/v1/instances/{name}/config/raw` | `instance_config_raw` | change, instances, secrets | Change |
| 28 | POST | `/api/v1/instances/{name}/config/validate` | `instance_config_validate` | instances, validate | **pronto** |
| 29 | POST | `/api/v1/instances/{name}/config/diff` | `instance_config_diff` | instances, secrets | **pronto** |
| 30 | GET | `/api/v1/instances/{name}/acl` | `acl_list` | acl | **pronto** |
| 31 | PUT | `/api/v1/instances/{name}/acl/users/{username}` | `acl_upsert` | acl | **pronto** |
| 32 | DELETE | `/api/v1/instances/{name}/acl/users/{username}` | `acl_delete` | acl | **pronto** |
| 33 | GET | `/api/v1/instances/{name}/acl/effective` | `acl_effective` | acl | **pronto** |
| 34 | POST | `/api/v1/instances/{name}/acl/apply` | `acl_apply` | acl | **pronto** |
| 35 | GET | `/api/v1/profiles` | `profiles_list` | profiles, secrets | **pronto** |
| 36 | POST | `/api/v1/profiles` | `profile_create` | profiles, secrets | **pronto** |
| 37 | GET | `/api/v1/profiles/compare` | `profile_compare` | profiles, secrets | **pronto** |
| 38 | GET | `/api/v1/profiles/{pid}` | `profile_get` | profiles, secrets | **pronto** |
| 39 | PUT | `/api/v1/profiles/{pid}` | `profile_update` | profiles, secrets | **pronto** |
| 40 | DELETE | `/api/v1/profiles/{pid}` | `profile_delete` | profiles | **pronto** |
| 41 | POST | `/api/v1/profiles/{pid}/duplicate` | `profile_duplicate` | profiles, secrets | **pronto** |
| 42 | GET | `/api/v1/profiles/{pid}/export` | `profile_export` | profiles, secrets | **pronto** |
| 43 | POST | `/api/v1/profiles/import` | `profile_import` | profiles, secrets | **pronto** |
| 44 | POST | `/api/v1/profiles/{pid}/apply-preview` | `profile_apply_preview` | profiles, secrets | **pronto** |
| 45 | POST | `/api/v1/instances/{name}/profiles/apply` | `profile_apply` | change, profiles, secrets | Change |
| 46 | GET | `/api/v1/instances/{name}/persistence` | `instance_persistence` | fwstatus, health, instances, profiles | FWStatus |
| 47 | GET | `/api/v1/instances/{name}/latency` | `instance_latency` | instances | **pronto** |
| 48 | GET | `/api/v1/persistence/alerts` | `persistence_alerts` | metrics | **pronto** |
| 49 | GET | `/api/v1/firewall/status` | `firewall_status` | fwstatus | FWStatus |
| 50 | GET | `/api/v1/instances/{name}/backup-policy` | `backup_policy_get` | backup | Backup |
| 51 | PUT | `/api/v1/instances/{name}/backup-policy` | `backup_policy_set` | backup | Backup |
| 52 | POST | `/api/v1/instances/{name}/backup-policy/run` | `backup_policy_run` | backup | Backup |
| 53 | GET | `/api/v1/workloads` | `workloads_list` | workloads | Workloads |
| 54 | PUT | `/api/v1/workloads/{vmid}` | `workload_set` | workloads | Workloads |
| 55 | DELETE | `/api/v1/workloads/{vmid}` | `workload_unset` | workloads | Workloads |
| 56 | POST | `/api/v1/workloads/regenerate` | `workload_regenerate` | workloads | Workloads |
| 57 | GET | `/api/v1/workloads/network-policy` | `workload_network` | fwstatus, workloads | FWStatus, Workloads |
| 58 | POST | `/api/v1/workloads/network-policy/apply` | `workload_network_apply` | workloads | Workloads |
| 59 | GET | `/api/v1/workloads/permissions` | `workloads_permissions` | workloads | Workloads |
| 60 | GET | `/api/v1/workloads/{vmid}` | `workload_get` | workloads | Workloads |
| 61 | POST | `/api/v1/workloads/{vmid}/revoke` | `workload_revoke` | workloads | Workloads |
| 62 | POST | `/api/v1/workloads/{vmid}/restore` | `workload_restore` | workloads | Workloads |
| 63 | POST | `/api/v1/workloads/{vmid}/rotate` | `workload_rotate` | workloads | Workloads |
| 64 | POST | `/api/v1/workloads/{vmid}/check` | `workload_check` | workloads | Workloads |
| 65 | GET | `/api/v1/changes` | `changes_list` | change | Change |
| 66 | GET | `/api/v1/changes/{cid}` | `change_get` | change, secrets | Change |
| 67 | POST | `/api/v1/changes/{cid}/apply` | `change_apply` | change | Change |
| 68 | POST | `/api/v1/changes/{cid}/rollback` | `change_rollback` | change | Change |
| 69 | DELETE | `/api/v1/changes/{cid}` | `change_drop` | lock | **pronto** |
| 70 | GET | `/api/v1/history` | `history` | change | Change |
| 71 | GET | `/api/v1/history/{instance}/{entry}/config` | `history_config` | paths, secrets | **pronto** |
| 72 | POST | `/api/v1/history/{instance}/{entry}/restore` | `history_restore` | change, paths, secrets | Change |
| 73 | GET | `/api/v1/instances/{name}/backups` | `backups_list` | backup, instances | Backup |
| 74 | POST | `/api/v1/instances/{name}/backups` | `backup_create` | backup | Backup |
| 75 | GET | `/api/v1/instances/{name}/backups/{bid}` | `backup_get` | backup | Backup |
| 76 | GET | `/api/v1/instances/{name}/backups/{bid}/preview` | `backup_preview` | backup | Backup |
| 77 | POST | `/api/v1/instances/{name}/backups/{bid}/restore` | `backup_restore` | backup | Backup |
| 78 | POST | `/api/v1/instances/{name}/backups/{bid}/repair` | `backup_repair` | backup | Backup |
| 79 | DELETE | `/api/v1/instances/{name}/backups/{bid}` | `backup_delete` | backup | Backup |
| 80 | GET | `/api/v1/settings` | `settings_get` | — | **pronto** |
| 81 | PUT | `/api/v1/settings` | `settings_set` | lock | **pronto** |
| 82 | GET | `/api/v1/events` | `events` | — | **pronto** |
| 83 | GET | `/api/v1/metrics/overview` | `metrics_overview` | instances, metrics | **pronto** |
| 84 | GET | `/api/v1/metrics/{name}` | `metrics_series` | metrics | **pronto** |
| 85 | GET | `/api/v1/updates/redis` | `updates_redis` | updates | **pronto** |
| 86 | GET | `/` | `root` | — | **pronto** |
