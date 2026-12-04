# Proxmox Redis Integration

> A complete, independent, native **Redis** integration for the **Proxmox VE** web UI.

![Proxmox VE](https://img.shields.io/badge/Proxmox_VE-9.x-orange) ![Debian](https://img.shields.io/badge/Debian-13.x_(trixie)-red) ![License](https://img.shields.io/badge/License-MIT-blue) ![Version](https://img.shields.io/badge/Version-1.0.0-green)

**Developed and maintained by bitfawkes.**

*Independent project: this is not an official Proxmox VE extension. Proxmox VE is a trademark of Proxmox Server Solutions GmbH.*

---

## What it is

Proxmox Redis Integration adds complete **Redis** instance management to Proxmox VE, natively integrated into the web UI (ExtJS), with a dedicated backend, authenticated APIs and a dedicated node menu:

- 📊 **Per-instance Dashboard**: 7 charts (CPU, memory, ops/sec, clients, hit/miss, commands, keys) with a time grid identical to the native RRD charts of the PVE Summary (1 minute for the Hour view, 30 minutes for Day/Week/Month), 2D zoom, undo zoom;
- 🗄️ **Instances**: create, start, stop, restart, clone, delete, logs; every instance is isolated (user `rds-<name>`, unit `pveredis-<name>.service`, dedicated data/log directories, resource limits);
- ⚙️ **Configuration**: edit bind, port, binary, resources and directives, with validation and diff preview, staging and tracked apply;
- 👥 **Redis ACL**: users, passwords (SHA-256 hashes only), channels, commands and selectors, applied atomically;
- 🗂️ **Profiles**: reusable configuration templates with detailed comparison;
- 🖥️ **PVE Workloads**: bind instances to Proxmox VMs/CTs (IPs read from the PVE config);
- 🔄 **Change management**: every change is staged, validated, applied or reverted, with full history;
- 🛠️ **Settings**: global parameters and service status;
- 📈 **Cluster overview** (the "Redis" menu entry): Datacenter-Summary-style view with status, aggregated resources (native CPU/Memory/Disk gauges) and the instances grid;
- 🔔 **Updates**: the Redis version row shows a green check when up to date, a yellow question mark when an apt update is available, with a direct link to the node Updates panel.

## Architecture

```text
PVE WebUI (ExtJS, /usr/share/pve-manager/js/pve-redis.js)
      │  /api2/json/redis/*  (native PVE auth and permissions)
      ▼
pveproxy (port 8006)
      │  PVE::API2::Redis (Perl proxy, /usr/share/perl5/PVE/API2/Redis.pm)
      │  shared secret /etc/pve-redis/proxy.secret
      ▼
pve-redis-manager (FastAPI + uvicorn, 127.0.0.1:8443 ONLY, PVE certificate)
      │  /opt/pve-redis-manager  (Python backend, JSON store, SQLite metrics)
      ▼
Redis instances (systemd pveredis-<name>.service, rds-<name> users, SHA-256 ACL)
```

- **No extra port is exposed**: the manager API is reachable only through pveproxy, with PVE authentication and permissions (`Sys.Audit` for reads, `Sys.Modify` for mutations).
- **Survives PVE updates**: three systemd path units automatically re-apply the UI/API2 components after every `pve-manager` update and restart the manager on PVE certificate rotation.

## Supported Proxmox versions

| pve-manager version | Status |
|---|---|
| **9.3.1** (Debian 13.8, x86_64) | ✅ verified (development environment) |
| 9.x series | installation allowed with **anchor verification**: if the structure of `index.html.tpl` or `API2.pm` does not match, the installer stops **without touching anything** |
| 8.x and earlier | ❌ not supported |

See [`manifest/compatibility.json`](manifest/compatibility.json).

## Requirements

- A **Proxmox VE 9.x** node (tested on 9.3.1), x86_64
- **root** access
- Internet access for apt and pip (installation only)
- No customizations of `/usr/share/pve-manager/index.html.tpl` and `/usr/share/perl5/PVE/API2.pm` that remove the native anchors

## Quick install

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/bitfawkes/Proxmox-Redis-Integration/main/install.sh)"
```

Or by cloning the repository:

```bash
git clone https://github.com/bitfawkes/Proxmox-Redis-Integration.git
cd Proxmox-Redis-Integration
./install.sh
```

> ⚠️ The `raw.githubusercontent.com` commands become active after the repository is published. Always inspect the script before running it.

### Modes

| Command | Description |
|---|---|
| `./install.sh` | full installation (idempotent) |
| `./install.sh --dry-run` | checks and plan only, no changes |
| `./install.sh --verify` | verify an existing installation |
| `./install.sh --patch-only` | re-apply UI and proxy only (used by the path units) |
| `./preflight.sh` | pre-install checks, no changes |
| `./upgrade.sh` | upgrade to a new version |
| `./upgrade.sh --check` | show installed and available version |
| `./uninstall.sh` | complete removal (data preserved) |
| `./tests/run-tests.sh` | automated tests (syntax, checksums, patches, preflight) |

## Uninstall

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/bitfawkes/Proxmox-Redis-Integration/main/uninstall.sh)"
```

Uninstall:

- stops and removes the integration services;
- removes the UI and proxy files;
- **restores the original** `index.html.tpl` and `API2.pm` (from automatic backups);
- **preserves all Redis data** (`/etc/pve-redis`, `/var/lib/pve-redis`, `pveredis-*` units, `rds-*` users);
- with `--purge` also removes the manager code (`/opt/pve-redis-manager`), but never the instance data.

## Verifying the installation

```bash
systemctl status pve-redis-manager pve-redis-ui.path pve-redis-api2.path pve-redis-cert.path
pvesh get /redis/instances --output-format json
curl -sk "https://127.0.0.1:8006/" | grep pve-redis
```

In the web UI: **node pve → Redis** (between Ceph and Replication).

## Troubleshooting

| Problem | Likely cause | Solution |
|---|---|---|
| Redis entry missing | pveproxy not restarted or browser cache | `systemctl restart pveproxy`, hard-reload the page |
| `pvesh get /redis/...` fails | API2 patch not applied | `./install.sh --patch-only` |
| Manager does not start | port 8443 busy or missing PVE cert | `journalctl -u pve-redis-manager -n 50` |
| UI breaks after a PVE update | PVE files replaced | the path units re-apply the patch; otherwise `./install.sh --patch-only` |
| "INCOMPATIBILE: anchor not found" | unsupported PVE version | upgrade the integration or wait for a compatible release |

## Security

- The manager API listens **only on 127.0.0.1:8443** with the PVE certificate; no firewall port needs to be opened.
- The Perl proxy enforces real PVE permissions: `Sys.Audit` for reads, `Sys.Modify` for mutations.
- The shared secret (`/etc/pve-redis/proxy.secret`) is generated at install time, `0640 root:www-data`.
- Redis ACL passwords are stored **only as SHA-256 hashes** (`redis-cli` is invoked with `REDISCLI_AUTH`, never with passwords in arguments).
- No secret, token or credential is stored in the repository.

## Backup and rollback

- Before every patch, the installer saves the originals to `/opt/pve-redis-manager/var/pve-ui/*.orig`.
- On failure, `install.sh` performs an **automatic rollback** (services disabled, created files removed, originals restored). Redis data is never touched.
- To back up data: copy `/etc/pve-redis`, `/var/lib/pve-redis` and the manager store (`/opt/pve-redis-manager/var/store.json`).

## Project structure

```text
.
├── install.sh              # full installer (idempotent, rollback)
├── uninstall.sh            # removal with PVE originals restoration
├── upgrade.sh              # upgrade
├── preflight.sh            # pre-install checks
├── manifest/
│   ├── compatibility.json  # verified versions and compatibility policy
│   ├── dependencies.json   # apt/python/perl/system dependencies
│   ├── files.json          # installed files inventory
│   └── checksums.sha256    # payload integrity
├── payload/
│   ├── backend/            # Python backend (prm/) + CLI + requirements
│   ├── perl/PVE/Redis.pm   # API2 proxy for pveproxy
│   ├── gui/pve-redis.js    # ExtJS web UI extension
│   ├── services/           # systemd units (manager + 3 path units)
│   └── patches/            # deterministic, idempotent patches
├── tests/                  # automated tests
└── README.md / README.en.md
```

## Proxmox VE updates

`pve-manager` updates may replace `index.html.tpl` and `API2.pm`. The `pve-redis-ui.path` and `pve-redis-api2.path` units detect the change and re-apply the patches automatically (after verifying the anchors). If a future Proxmox version changes the internal structure, the patch will **not** be applied and the issue will be logged, without breaking the system.

## License

MIT — see [LICENSE](LICENSE).

## Author and acknowledgements

**Author:** bitfawkes — development of the Redis integration (architecture, backend, APIs, graphical interface and distribution system).

- **Proxmox VE** — virtualization platform (© Proxmox Server Solutions GmbH): this integration is an independent project that installs on top of Proxmox VE.
- **Redis** — in-memory database (RSALv2/SSPLv1 depending on the version): instances are managed with the distribution's Redis package.
- **FastAPI / Uvicorn / Pydantic** — backend framework (MIT/BSD).
- **ExtJS / proxmox-widget-toolkit** — PVE web UI components.
- Distribution model inspired by [Proxmox-Dark-Theme](https://github.com/shakes80/Proxmox-Dark-Theme) by shakes80.

### Credits & Acknowledgements

Developed and maintained by **bitfawkes** · Official repository: [github.com/bitfawkes/Proxmox-Redis-Integration](https://github.com/bitfawkes/Proxmox-Redis-Integration)

Thanks to the open-source projects above, their authors and the Proxmox community.
