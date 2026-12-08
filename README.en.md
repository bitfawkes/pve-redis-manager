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

## License

See `LICENSE`.
