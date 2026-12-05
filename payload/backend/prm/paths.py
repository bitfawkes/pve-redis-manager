"""Percorsi e costanti di installazione.

In sviluppo si usa la directory del progetto; in produzione /opt/pve-redis-manager.
Override possibile con variabile d'ambiente PRM_HOME.
"""
import os

PRM_HOME = os.environ.get("PRM_HOME", "/opt/pve-redis-manager")
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# In sviluppo (sorgenti in workspace) usiamo la root del progetto
if PRM_HOME == "/opt/pve-redis-manager" and not os.path.isdir("/opt/pve-redis-manager"):
    PRM_HOME = PROJECT_ROOT

VAR = os.path.join(PRM_HOME, "var")
ETC = os.path.join(PRM_HOME, "etc")
STORE = os.path.join(VAR, "store.json")
SECRET_KEY = os.path.join(ETC, "secret.key")
CAPS_DIR = os.path.join(VAR, "caps")
HISTORY_DIR = os.path.join(VAR, "history")
TMP_DIR = os.path.join(VAR, "tmp")
LOG_DIR = os.path.join(VAR, "log")

# Percorsi di sistema per le istanze Redis gestite.
# Override via ambiente per ambienti di TEST ISOLATI (PRM_SYS_*): permettono
# di creare istanze temporanee senza toccare i percorsi di produzione.
SYS_CONF_DIR = os.environ.get("PRM_SYS_CONF_DIR", "/etc/pve-redis")
SYS_DATA_DIR = os.environ.get("PRM_SYS_DATA_DIR", "/var/lib/pve-redis")
SYS_LOG_DIR = os.environ.get("PRM_SYS_LOG_DIR", "/var/log/pve-redis")
SYS_RUN_DIR = os.environ.get("PRM_SYS_RUN_DIR", "/run/pve-redis")
SYS_UNIT_DIR = os.environ.get("PRM_SYS_UNIT_DIR", "/etc/systemd/system")
UNIT_PREFIX = os.environ.get("PRM_UNIT_PREFIX", "pveredis-")
INSTANCE_USER_PREFIX = os.environ.get("PRM_INSTANCE_USER_PREFIX", "rds-")
# PRM_TMPFILES_SKIP=1: non scrivere /etc/tmpfiles.d/pve-redis.conf (test isolati)
TMPFILES_SKIP = os.environ.get("PRM_TMPFILES_SKIP", "") == "1"
MANAGER_USER = "redismgr"

# Porte e bind di default del manager
DEFAULT_BIND = os.environ.get("PRM_BIND", "127.0.0.1")
DEFAULT_PORT = int(os.environ.get("PRM_PORT", "8383"))

# Segreto condiviso con il proxy Perl (PVE::API2::Redis) in pveproxy
PROXY_SECRET_FILE = "/etc/pve-redis/proxy.secret"


def proxy_secret():
    """Segreto per autenticare il proxy interno di pveproxy."""
    try:
        with open(PROXY_SECRET_FILE) as f:
            return f.read().strip()
    except OSError:
        return ""
# Default per le istanze Redis
DEFAULT_REDIS_PORT_BASE = 6379
DEFAULT_REDIS_BIND = "127.0.0.1"

# Backup: root directory e puntatore all'ultimo backup valido
BACKUP_DIR = os.path.join(VAR, "backups")
LAST_BACKUP_FILE = os.path.join(VAR, "LAST_BACKUP")

# Timer di backup automatici (systemd), un timer per istanza
BACKUP_TIMER_PREFIX = UNIT_PREFIX + "backup-"


def ensure_dirs():
    for d in (VAR, ETC, CAPS_DIR, HISTORY_DIR, TMP_DIR, LOG_DIR):
        os.makedirs(d, exist_ok=True, mode=0o750)
