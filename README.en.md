# pve-redis-manager

Native management of Redis instances on Proxmox VE.

Stack: **Perl** for backend and API, **JavaScript/ExtJS** for the interface,
native PVE and Redis formats for configuration and services.

## Architecture

```
Browser
  │  PVE session (PVEAuthCookie ticket + CSRFPreventionToken)
  ▼
pveproxy  ──►  PVE::API2::Redis   (/api2/json/redis)
                     │  native ACL: Sys.Audit (reads) / Sys.Modify (mutations)
                     ▼
              PVE::RedisManager::*  (src/PVE/RedisManager/*.pm)
                     │
                     ├─► systemd (one unit per instance)
                     ├─► redis-cli (127.0.0.1:<port>)
                     └─► sqlite3 CLI (metrics, existing database)
```

There is no additional HTTP service: the API is served in-process by
pveproxy through the native PVE framework.

## Authentication

Proxmox VE is the only identity provider. There are no local users, local
passwords or manager-issued JWTs. The WebGUI **Users** tab shows PVE users
(read-only) and points to the native management UI.

## WebGUI

The node **Redis** page is a column card (`layout: 'column'`, `minWidth: 700`,
`defaults: { padding: 5, columnWidth: 1 }`) with three blocks:

| Block | Structure | Content |
|---|---|---|
| **Status** | `hbox`, 3 columns, `height: 250` | overall `pveHealthWidget`, `tpl` box with running/stopped instances, updates `pveHealthWidget` |
| **Resources** | `hbox`, 3 columns, `minHeight: 250` | three `proxmoxGauge`: CPU, Memory, Disk |
| **Redis instances** | grid `columnWidth: 1` | state, name, port, bind, version, memory, CPU, clients, ops/sec, keys |

`Proxmox.Utils.updateColumnWidth` lays the blocks out: full width below
1400 px, side by side above. *Status* and *Resources* share the same height
(250 px) so they stay aligned when placed side by side.

### Update status

The *Updates* widget reflects `GET /api2/json/redis/updates/redis`, which
compares the installed `redis-server` version with the apt candidate:

| `state` | Meaning | Display |
|---|---|---|
| `up_to_date` | candidate not newer | ✓ *Redis aggiornato (version)* |
| `update_available` | candidate is newer | ⚠ *Aggiornamento disponibile: installed → candidate* |
| `not_installed` | `redis-server` missing | ✕ *non determinabile: redis-server non installato* |
| `unknown` | apt unreachable, no candidate, versions not comparable | ✕ *non determinabile: reason* |

`update_available` is a **JSON boolean**, not `0/1`: the frontend compares
with `=== true` / `=== false` and the number `0` satisfies neither. The
`reason` field carries the diagnostic cause without exposing secrets. An
undeterminable state is never shown as "up to date".

## Requirements

- Proxmox VE 8.x or 9.x
- `perl`, `redis-server`, `redis-tools`, `openssl`, `sqlite3` (already present)
- No Python dependency, no CPAN, no new database

## Installation

```perl
perl payload/bin/prm-preflight    # preliminary checks
perl payload/bin/prm-install      # install
perl payload/bin/prm-install --check
perl payload/bin/prm-install --dry-run
```

Upgrade and removal:

```perl
perl payload/bin/prm-upgrade
perl payload/bin/prm-uninstall            # keeps state
perl payload/bin/prm-uninstall --purge    # removes state too
```

Redis instances and their data are **never** touched by uninstall.

## Command line

```
prm system                          info and counters
prm caps [--refresh]                Redis binaries and capability reports
prm firewall status [--vmids a,b]   node firewall status
prm instance list|create|delete|clone|start|stop|restart|enable|disable
            status|logs|show|auth-migrate|orphans|persistence|latency
            connections|acl-log
prm config   show|set|validate|apply|rollback|list
prm workload list|set|unset|regen|status|revoke|restore|rotate|check
prm backup   list|create|run|policy|last|verify|preview|restore|delete|repair
```

Output is always JSON. Exit codes: `0` success, `1` error, `2` usage error.

## Change model

Every configuration change goes through **staging** with diff, validation
and computed impact; it is applied only on explicit request and keeps
automatic rollback on error.

```
prm config set <instance> --set appendfsync no
prm config apply --change <id>
prm config rollback --change <id>
```

## Backup

Consistent backups of RDB, AOF, configuration and ACL, with SHA-256
checksums and structural verification. Restore requires explicit
confirmation and can never overwrite another instance: a different target
creates a new dedicated instance with its own identity.

Automatic policies via systemd timers per instance:

```
prm backup policy <instance> --policy-action enable --frequency daily --keep 7
```

## Tests

```perl
prove -I src t/
```

Tests cover every module (functional parity), API structure, CLI contract,
PVE integration patches and the frontend. They run on a temporary
filesystem and never touch production Redis.

Full suite: **47 files, 1719 tests**.

## Changelog

### 1.4.7 (2026-12-09) — update status correctness and alignment

**Fixed**
- **Update status always "unknown".** `redis_status()` returned
  `update_available` as a numeric `0`/`1`, while the frontend compares with
  `=== true` / `=== false`: in JavaScript `0 === false` is false, so neither
  branch was taken and the UI always fell through to `else`. The defect was
  about the **type** of the value, not its content, and affected both "up to
  date" and "update available". The field is now a JSON boolean, with
  `state` and `reason` alongside.
- **Malformed versions treated as valid.** `dpkg --compare-versions` does not
  flag an invalid version with a dedicated exit code: it prints a warning and
  returns `0`/`1` as if the comparison were legitimate. Added
  `valid_version()`, validating the Debian format before comparing.
- **Unreachable repositories shown as "up to date".** When apt exposes no
  candidate the result is now `state: 'unknown'`, never
  `update_available: false`.
- **Mismatched height between Status and Resources.** Both panels sit on the
  same row, but *Status* was 220 px tall while *Resources* was 250 px, leaving
  a visible 30 px step. *Status* raised to 250.

**Verified** in production: `state: "up_to_date"`, *Redis aggiornato
(5:8.0.2-3+deb13u3)* widget; panels side by side and aligned at 1675×1108 and
1675×1450, stacked full width below 1400 px.

### 1.4.6 (2026-12-08)

- Firewall rendering: encoded separator and XSS in the renderer.
- Real taint-mode verification on `_capture`.
- Port conflicts reported at creation time.

## License

See `LICENSE`.
