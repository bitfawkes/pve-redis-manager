package PVE::RedisManager::Paths;

# Percorsi e costanti di installazione per pve-redis-manager.
#
# Porting 1:1 di prm/paths.py.
# Override possibile con variabile d'ambiente PRM_HOME.

use strict;
use utf8;
use warnings;

use Cwd ();
use File::Path qw(make_path);

# ---------------------------------------------------------------------------
# Radice dell'installazione
# ---------------------------------------------------------------------------

sub _env {
    my ($name, $default) = @_;
    my $v = $ENV{$name};
    return defined($v) && $v ne '' ? $v : $default;
}

# Come _env, ma per i percorsi che determinano DOVE si scrive e, soprattutto,
# cosa si cancella. Un valore arbitrario (relativo, con "..", con caratteri
# strani) sposterebbe le radici gestite e renderebbe inefficaci le guardie di
# _safe_remove_tree, che confrontano il percorso da rimuovere proprio con
# queste radici.
#
# Le variabili PRM_SYS_* sono legittime solo per isolare i test: un valore
# accettabile e' quindi un percorso assoluto "semplice". Tutto il resto
# ricade sul default di produzione, che e' sempre sicuro.
my $PATH_ENV_RE = qr{\A(/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+)\z};

sub _path_env {
    my ($name, $default) = @_;
    my $v = $ENV{$name};
    return $default if !defined $v || $v eq '';
    my ($clean) = "$v" =~ $PATH_ENV_RE;
    return $default if !defined $clean;
    # "." e ".." non sono ammessi in nessuna posizione.
    for my $seg (split(m{/}, $clean)) {
        next if $seg eq '';
        return $default if $seg eq '.' || $seg eq '..';
    }
    return $clean;
}

# PRM_HOME: usata PRM_HOME se impostata, altrimenti /opt/pve-redis-manager.
# Se si usa il default e /opt/pve-redis-manager non esiste, si ricade sulla
# directory del progetto (comportamento identico a paths.py).
# Directory dati di sistema. Deve essere:
#  - scrivibile dal proprietario del servizio di manutenzione (root);
#  - LEGGIBILE (e attraversabile) da www-data, perche' pveproxy esegue
#    l'API Redis in-process come utente www-data.
# /root non soddisfa il secondo requisito: e' 0700. Per questo i dati NON
# stanno sotto la home dell'utente ma in /var/lib.
sub data_home { return _env('PRM_DATA_HOME', '/var/lib/pve-redis-manager') }

sub prm_home {
    my $home = _env('PRM_HOME', '');
    return $home if $home ne '';
    # PRM_HOME coincide con la directory dati: e' li' che vivono var/ ed etc/.
    # In questo modo sia root (manutenzione) sia www-data (API via pveproxy)
    # lavorano sugli stessi file senza toccare /root.
    return data_home();
}

# Radice del progetto ricavata dalla posizione del file su disco.
# .../src/PVE/RedisManager/Paths.pm -> ...
# Usa %INC: durante il caricamento del modulo la voce non esiste ancora,
# quindi si ricade sul percorso noto della sorgente.
sub _project_root {
    my $f = $INC{'PVE/RedisManager/Paths.pm'};
    $f = 'src/PVE/RedisManager/Paths.pm' if !defined $f;
    $f =~ s{/?src/PVE/RedisManager/Paths\.pm$}{} or return undef;
    $f = '.' if $f eq '';
    my $abs = Cwd::abs_path($f);
    return defined $abs ? $abs : $f;
}

# NOTA: la radice NON viene memorizzata all'import. Un valore fisso rendeva
# impossibile isolare i test dopo il caricamento del modulo (PRM_HOME
# impostata a posteriori non aveva effetto) e rischiava di far scrivere i
# test sulla directory reale. Il calcolo e' identico, ma ripetuto.
sub home       { return prm_home() }
sub var_dir    { return home() . "/var" }
sub etc_dir    { return home() . "/etc" }
sub store_file { return home() . "/var/store.json" }
sub secret_key { return home() . "/etc/secret.key" }
sub caps_dir   { return home() . "/var/caps" }
sub history_dir { return home() . "/var/history" }
sub tmp_dir    { return home() . "/var/tmp" }
sub log_dir    { return home() . "/var/log" }
sub lock_dir   { return home() . "/var/locks" }

# ---------------------------------------------------------------------------
# Percorsi di sistema per le istanze Redis gestite
# ---------------------------------------------------------------------------

sub sys_conf_dir  { return _path_env('PRM_SYS_CONF_DIR', '/etc/pve-redis') }
sub sys_data_dir  { return _path_env('PRM_SYS_DATA_DIR', '/var/lib/pve-redis') }
sub sys_log_dir   { return _path_env('PRM_SYS_LOG_DIR', '/var/log/pve-redis') }
sub sys_run_dir   { return _path_env('PRM_SYS_RUN_DIR', '/run/pve-redis') }
sub sys_unit_dir  { return _path_env('PRM_SYS_UNIT_DIR', '/etc/systemd/system') }
sub unit_prefix   { return _env('PRM_UNIT_PREFIX', 'pveredis-') }
sub instance_user_prefix { return _env('PRM_INSTANCE_USER_PREFIX', 'rds-') }

sub tmpfiles_skip { return _env('PRM_TMPFILES_SKIP', '') eq '1' ? 1 : 0 }

sub manager_user { return 'redismgr' }

# Porte e bind di default del manager
sub default_bind { return _env('PRM_BIND', '127.0.0.1') }
sub default_port { return 0 + _env('PRM_PORT', 8383) }

# Segreto condiviso con il proxy Perl (PVE::API2::Redis) in pveproxy
sub proxy_secret_file { return '/etc/pve-redis/proxy.secret' }

sub proxy_secret {
    my $file = proxy_secret_file();
    my $secret = '';
    if (open(my $fh, '<', $file)) {
        local $/ = undef;
        my $txt = <$fh>;
        close($fh);
        if (defined $txt) {
            $txt =~ s/^\s+//;
            $txt =~ s/\s+$//;
            $secret = $txt;
        }
    }
    return $secret;
}

# Default per le istanze Redis
sub default_redis_port_base { return 6379 }
sub default_redis_bind      { return '127.0.0.1' }

# Backup
sub backup_dir            { return "" . home() . "/var/backups" }
sub last_backup_file      { return "" . home() . "/var/LAST_BACKUP" }
sub backup_timer_prefix   { return unit_prefix() . 'backup-' }

# ---------------------------------------------------------------------------
# Creazione directory
# ---------------------------------------------------------------------------

sub ensure_dirs {
    my @dirs = (var_dir(), etc_dir(), caps_dir(), history_dir(),
                tmp_dir(), log_dir());
    for my $d (@dirs) {
        next if -d $d;
        # 0750 = proprietario root, gruppo www-data in lettura/scrittura.
        # Serve a pveproxy, i cui worker girano come www-data.
        make_path($d, { mode => 0750, error => \my $err });
        if ($err && @$err) {
            die "impossibile creare $d: $err->[0]{error}\n";
        }
    }
    return 1;
}

1;
