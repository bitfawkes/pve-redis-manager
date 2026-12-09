package PVE::API2::Redis;

# API nativa Proxmox VE per pve-redis-manager.
#
# Implementazione PERL PURA: nessun servizio HTTP alternativo, nessun
# backend Python. Il modulo registra le route su /api2/json/redis e chiama
# direttamente i moduli PVE::RedisManager::*, applicando l'autenticazione e
# l'autorizzazione native di PVE (Sys.Audit per le letture, Sys.Modify per
# le mutazioni).
#
# AUTENTICAZIONE (Decisione A): PVE e' l'unico provider di identita'.
# Non esistono /auth/login ne' /auth/users locali. La gestione utenti usa
# le API native PVE; la scheda Utenti della WebGUI legge gli utenti PVE.

use strict;
use warnings;

use JSON::PP;
use POSIX ();

use PVE::RESTHandler;
use PVE::RESTEnvironment;
use PVE::RPCEnvironment;
use PVE::Exception;

# I moduli PVE::RedisManager::* sono INSTALLATI in /usr/share/perl5/PVE/
# RedisManager, che fa gia' parte dell'@INC standard di Perl. Non serve
# (e non va fatto) modificare @INC qui: pveproxy gira con -T e i suoi
# worker girano come www-data, che non puo' attraversare /root. Aggiungere
# quella directory a @INC faceva fallire la ricerca di QUALSIASI modulo
# (es. AnyEvent::Log) con "Permission denied", mandando in crash-loop
# pveproxy e rendendo irraggiungibile l'intera WebGUI.
#
# L'installazione copia i moduli con prm-install (vedi payload/bin/prm-install).

use PVE::RedisManager::Paths;
use PVE::RedisManager::Store;
use PVE::RedisManager::Acl;
use PVE::RedisManager::Auth;
use PVE::RedisManager::Backup;
use PVE::RedisManager::Caps;
use PVE::RedisManager::Change;
use PVE::RedisManager::Diff;
use PVE::RedisManager::Directives;
use PVE::RedisManager::FWStatus;
use PVE::RedisManager::Health;
use PVE::RedisManager::Instances;
use PVE::RedisManager::Metrics;
use PVE::RedisManager::Profiles;
use PVE::RedisManager::RedisConf;
use PVE::RedisManager::Secrets;
use PVE::RedisManager::Updates;
use PVE::RedisManager::Validate;
use PVE::RedisManager::Workloads;

use base qw(PVE::RESTHandler);

our $JSON = JSON::PP->new->canonical->allow_nonref;

# ---------------------------------------------------------------------------
# Errori
# ---------------------------------------------------------------------------

sub _raise {
    my ($msg, $code) = @_;
    $code //= 400;
    # F-001/F-011: nessun segreto nei messaggi
    $msg = PVE::RedisManager::Secrets::redact_text(defined $msg ? $msg : 'errore');
    $msg =~ s/\s+$//;
    die PVE::Exception->new($msg, code => $code);
}

sub _guard {
    my ($code_ref) = @_;
    my @ret;
    my $ok = eval {
        if (wantarray) { @ret = $code_ref->(); }
        else { $ret[0] = $code_ref->(); }
        1;
    };
    my $err = $@;
    return wantarray ? @ret : $ret[0] if $ok;

    if (ref($err) && eval { $err->isa('PVE::Exception') }) {
        die $err;
    }
    my $msg = "$err";
    $msg =~ s/\s+$//;
    _raise($msg, 400);
}

our $INSTANCE_RE = qr{^[a-z][a-z0-9-]{1,30}$};
our $ENTRY_RE    = qr{^[A-Za-z0-9._-]{1,80}$};

sub _check_instance {
    my ($name) = @_;
    return if defined $name && $name =~ $INSTANCE_RE;
    _raise('nome istanza non valido', 400);
}

sub _check_entry {
    my ($entry) = @_;
    return if defined $entry && $entry =~ $ENTRY_RE;
    _raise('identificativo history non valido', 400);
}

# ---------------------------------------------------------------------------
# Accesso allo store e utilità sui parametri
# ---------------------------------------------------------------------------

sub _store { return PVE::RedisManager::Store::get_store() }
sub _data  { return PVE::RedisManager::Store::get_store()->data() }

sub _bool {
    my ($v, $default) = @_;
    return $default if !defined $v;
    return 0 if "$v" eq '' || "$v" eq '0' || lc("$v") eq 'false';
    return 1;
}

sub _str { return defined $_[0] ? "$_[0]" : undef }

sub _json_hash {
    my ($v) = @_;
    return $v if ref $v eq 'HASH';
    if (defined $v && !ref $v && $v =~ /^\s*\{/) {
        my $d = eval { $JSON->decode($v) };
        return $d if ref $d eq 'HASH';
    }
    return {};
}

sub _json_list {
    my ($v) = @_;
    return $v if ref $v eq 'ARRAY';
    if (defined $v && !ref $v && $v =~ /^\s*\[/) {
        my $d = eval { $JSON->decode($v) };
        return $d if ref $d eq 'ARRAY';
    }
    return [];
}

sub _manager_version {
    my $p = PVE::RedisManager::Paths::home() . '/VERSION';
    my $v;
    if (open(my $fh, '<', $p)) {
        local $/ = undef;
        $v = <$fh>;
        close($fh);
    }
    return '1.0.0' if !defined $v;
    $v =~ s/^\s+//; $v =~ s/\s+$//;
    return $v eq '' ? '1.0.0' : $v;
}

sub _pve_version {
    my $out = eval {
        my $fh;
        my $pid = open($fh, '-|');
        return undef if !defined $pid;
        if ($pid == 0) {
            open(STDERR, '>', '/dev/null');
            # exec non ritorna: silenzia il warning "Statement unlikely
            # to be reached", che sporcherebbe l'output dei comandi.
            {
                no warnings 'exec';
                exec('pvesh', 'get', '/version', '--output-format', 'json');
            }
            POSIX::_exit(127);
        }
        local $/ = undef;
        my $o = <$fh>;
        close($fh);
        $o;
    };
    return undef if !defined $out || $out eq '';
    my $d = eval { $JSON->decode($out) };
    return ref $d eq 'HASH' ? $d : undef;
}

sub _now { return POSIX::strftime('%Y-%m-%dT%H:%M:%S', localtime()) }

sub _principal {
    my ($param) = @_;
    my $rpc = PVE::RPCEnvironment->get();
    my $user = eval { $rpc->get_user() } // '';
    my $is_admin = 0;
    if (defined $user && $user ne '') {
        $is_admin = eval { $rpc->check($user, '/', ['Sys.Modify'], 1) ? 1 : 0 } || 0;
    }
    return {
        username => ($user ne '' ? $user : 'root@pam'),
        role     => $is_admin ? 'admin' : 'viewer',
        auth     => 'pve',
    };
}

# ---------------------------------------------------------------------------
# Registrazione
# ---------------------------------------------------------------------------

our $str_opt = { type => 'string',  optional => 1 };
our $bool_opt = { type => 'boolean', optional => 1 };
our $obj_opt = { type => 'object',  optional => 1 };
our $arr_opt = { type => 'array',   optional => 1 };
our $int_opt = { type => 'integer', optional => 1 };

sub _register {
    my (%r) = @_;
    my $method = $r{method} // 'GET';
    my $mutating = ($method eq 'GET') ? 0 : 1;
    my $readonly_post = $r{readonly_post} ? 1 : 0;
    my $priv = ($mutating && !$readonly_post) ? 'Sys.Modify' : 'Sys.Audit';

    # PERCORSO PRIVILEGIATO NATIVO DI PROXMOX VE
    # ------------------------------------------
    # pveproxy termina TLS e serve la WebGUI come www-data, ma NON esegue
    # le operazioni che richiedono privilegi: PVE::HTTPServer::rest_handler
    # controlla
    #
    #     my $euid = $>;
    #     if ($info->{protected} && ($euid != 0)) {
    #         $resp = { proxy => 'localhost', proxy_params => $params };
    #         return;
    #     }
    #
    # e inoltra la richiesta a pvedaemon (127.0.0.1:85, root) via
    # proxy_request(), che propaga cookie/CSRF e PVEClientIP per l'audit
    # trail. Gli endpoint nativi che devono toccare file o servizi di
    # sistema dichiarano semplicemente 'protected => 1' (es.
    # PVE::API2::AccessControl per lo shadow file).
    #
    # pvedaemon carica gia' PVE::API2::Redis (PVE::API2), quindi la stessa
    # rotta viene eseguita la' come root: e' ESATTAMENTE lo stesso
    # meccanismo, nessun sudoers e nessun helper privilegiato aggiuntivo.
    #
    # Senza questo flag ogni handler girava nel worker www-data e
    # chown()/systemctl/useradd fallivano per mancanza di privilegi (il
    # difetto per cui la creazione di istanze era impossibile).
    #
    # Si applica solo alle mutazioni con effetti di sistema. Le GET restano
    # nel proxy (piu' veloci, nessun fork) e restituiscono solo dati che
    # www-data puo' gia' leggere.
    #
    # Nota: la dichiarazione deve essere incondizionata. Con
    # "my $protected = 1 if $cond;" la variabile resta non dichiarata
    # quando la condizione e' falsa e il flag non arriva mai a
    # register_method.
    my $protected = exists $r{protected} ? $r{protected} : ($mutating ? 1 : 0);

    __PACKAGE__->register_method({
        name        => $r{name},
        path        => ($r{path} // ''),
        method      => $method,
        description => ($r{description} // $r{name}),
        permissions => { check => ['perm', '/', [$priv]] },
        parameters  => {
            additionalProperties => ($r{additionalProperties} ? 1 : 0),
            properties => ($r{properties} // {}),
        },
        returns => ($r{returns} // { type => 'object' }),
        # 'protected' e' letto da PVE::HTTPServer::rest_handler.
        protected => $protected,
        code => sub {
            my ($param) = @_;
            return _guard(sub { $r{code}->($param) });
        },
    });
    return;
}

our %BASE = ();


# NOTA sul routing (vincolo PVE::RESTHandler):
# il framework non consente un segmento FISSO e uno a REGEX allo stesso
# livello. In quei casi le raccolte "speciali" usano un prefisso proprio
# invece di un segmento annidato:
#   /profiles/compare        -> /profiles-compare
#   /profiles/import         -> /profiles-import
#   /workloads/network-policy(+/apply) -> /workloads-network-policy(/apply)
#   /workloads/permissions   -> /workloads-permissions
#   /workloads/regenerate    -> /workloads-regenerate
#   /metrics/overview        -> /metrics-overview
#   /capabilities/{version}  -> /capabilities?version=...
# Ogni funzione resta raggiungibile: nessun endpoint viene perso.

# ===========================================================================
# AUTH (Decisione A)
# ===========================================================================

_register(
    name        => 'auth_check',
    path        => 'auth/check',
    method      => 'GET',
    description => 'Verifica che la sessione PVE sia autenticata.',
    returns     => {
        type       => 'object',
        properties => {
            authenticated => { type => 'boolean' },
            username      => { type => 'string' },
            role          => { type => 'string' },
            auth          => { type => 'string' },
        },
    },
    code => sub {
        my ($param) = @_;
        my $p = _principal($param);
        return {
            authenticated => 1,
            username      => $p->{username},
            role          => $p->{role},
            auth          => $p->{auth},
        };
    },
);

_register(
    name        => 'auth_users',
    path        => 'auth/users',
    method      => 'GET',
    description => 'Elenco degli utenti PVE (scheda Utenti della WebGUI).',
    returns     => {
        type  => 'array',
        items => { type => 'object' },
    },
    code => sub {
        my ($param) = @_;
        my @out;
        my $cfg = eval { PVE::Cluster::cfs_read_file('user.cfg') } // {};
        my $users = (ref $cfg eq 'HASH' && ref $cfg->{users} eq 'HASH')
            ? $cfg->{users} : {};
        for my $userid (sort keys %$users) {
            my $u = $users->{$userid} // {};
            my $at = index($userid, '@');
            push @out, {
                userid  => $userid,
                comment => (defined $u->{comment} ? "$u->{comment}" : ''),
                email   => (defined $u->{email} ? "$u->{email}" : ''),
                enable  => (defined $u->{enable} ? _bool($u->{enable}, 1) : 1),
                realm   => ($at >= 0 ? substr($userid, $at + 1) : ''),
                type    => 'user',
            };
        }
        return \@out;
    },
);

# ===========================================================================
# SISTEMA E CAPACITA'
# ===========================================================================

_register(
    name        => 'system_info',
    path        => 'system/info',
    method      => 'GET',
    description => 'Informazioni sul nodo, sui binari Redis e sui report.',
    returns     => {
        type       => 'object',
        properties => {
            manager_version    => { type => 'string' },
            node               => { type => 'string' },
            perl               => { type => 'string' },
            pve                => { type => 'object' },
            redis_binaries     => { type => 'object' },
            capability_reports => { type => 'array' },
            instances          => { type => 'integer' },
            profiles           => { type => 'integer' },
            workloads          => { type => 'integer' },
            server_time        => { type => 'string' },
            euid               => { type => 'integer' },
            egid               => { type => 'integer' },
            user               => { type => 'string' },
            protected_route    => { type => 'integer' },
        },
    },
    code => sub {
        my ($param) = @_;
        my $d = _data();
        my $instances = (ref $d->{instances} eq 'HASH') ? scalar keys %{ $d->{instances} } : 0;
        my $profiles  = (ref $d->{profiles}  eq 'HASH') ? scalar keys %{ $d->{profiles} }  : 0;
        my $workloads = (ref $d->{workloads} eq 'HASH') ? scalar keys %{ $d->{workloads} } : 0;
        return {
            manager_version    => _manager_version(),
            node               => scalar((POSIX::uname())[1]),
            perl               => "$]",
            pve                => _pve_version(),
            redis_binaries     => PVE::RedisManager::Caps::find_binaries(),
            capability_reports => PVE::RedisManager::Caps::list_reports(),
            instances          => $instances,
            profiles           => $profiles,
            workloads          => $workloads,
            server_time        => _now(),
            # Diagnostica dei privilegi: mostra con quale EUID/EGID gira
            # l'handler. 0 = pvedaemon (percorso privilegiato), 33 =
            # www-data (worker pveproxy, nessun privilegio).
            euid               => $>,
            egid               => int($)),
            user               => scalar((POSIX::uname())[6] // ''),
            protected_route    => 1,
        };
    },
);

_register(
    name        => 'capabilities_refresh',
    path        => 'capabilities/refresh',
    method      => 'POST',
    description => 'Rigenera il report di capacità da un binario redis-server.',
    properties  => { binary => $str_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $binary = _str($param->{binary});
        my $report;
        my $ok = eval {
            if (defined $binary && $binary ne '') {
                $report = PVE::RedisManager::Caps::calibrate($binary);
            }
            else {
                my $bins = PVE::RedisManager::Caps::find_binaries();
                for my $path (sort keys %{ (ref $bins eq 'HASH' ? $bins : {}) }) {
                    my $r = eval { PVE::RedisManager::Caps::calibrate($path) };
                    if ($r) { $report = $r; last; }
                }
            }
            1;
        };
        my $e = $@;
        _raise("calibrazione fallita: $e") if !$ok;
        _raise('nessun binario redis-server calibrabile') if !$report;
        my $st = _store();
        eval {
            $st->log_event('info',
                "report capacità rigenerato per Redis $report->{redis_version}");
        };
        return $report;
    },
);

# NOTA sul routing: PVE::RESTHandler non consente un path fisso e una regex
# sullo stesso segmento. 'capabilities' espone quindi la versione come
# parametro (capabilities?version=8.0.2) invece di /capabilities/{version}.
# Il contratto HTTP resta equivalente: la GUI usa il parametro.
_register(
    name        => 'capability',
    path        => 'capabilities',
    method      => 'GET',
    description => 'Binari e report; con version restituisce quel report.',
    properties  => { version => $str_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $version = _str($param->{version});
        # senza version: elenco (comportamento di /capabilities)
        if (!defined $version || $version eq '') {
            return {
                binaries => PVE::RedisManager::Caps::find_binaries(),
                reports  => PVE::RedisManager::Caps::list_reports(),
            };
        }
        my $caps = PVE::RedisManager::Caps::capabilities_for($version);
        _raise("report capacità per Redis $version non trovato", 404) if !$caps;
        return $caps;
    },
);

_register(
    name        => 'directive_catalog',
    path        => 'directives/catalog',
    method      => 'GET',
    description => 'Catalogo delle direttive (overlay) usato dalla GUI.',
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        return PVE::RedisManager::Directives::save_overlay();
    },
);

# ===========================================================================
# ISTANZE
# ===========================================================================

our @PUBLIC_LIST = qw(name port bind guest_bind version description enabled profile);
our @PUBLIC_GET  = qw(name port bind guest_bind version binary description enabled profile);

sub _public_fields {
    my ($inst, $fields) = @_;
    my %out;
    for my $k (@$fields) {
        $out{$k} = $inst->{$k} if exists $inst->{$k};
    }
    return \%out;
}

sub _instance_view {
    my ($st, $name, $fields) = @_;
    my $inst = PVE::RedisManager::Instances::get_instance($st, $name);
    _raise("istanza '$name' non trovata", 404) if !$inst;
    my $stt = PVE::RedisManager::Instances::status($st, $name);
    my $view = _public_fields($inst, $fields);
    $view->{status} = $stt->{active};
    $view->{live}   = $stt->{info};
    return $view;
}

_register(
    name        => 'instances_list',
    path        => 'instances',
    method      => 'GET',
    description => 'Elenco delle istanze con stato ed eventuali info live.',
    returns     => { type => 'array', items => { type => 'object' } },
    code => sub {
        my ($param) = @_;
        my $st = _store();
        my $all = PVE::RedisManager::Instances::list_instances($st);
        my @out;
        for my $name (sort keys %{ (ref $all eq 'HASH' ? $all : {}) }) {
            my $stt = PVE::RedisManager::Instances::status($st, $name);
            my $view = _public_fields($all->{$name}, \@PUBLIC_LIST);
            $view->{status} = $stt->{active};
            $view->{live}   = $stt->{info};
            push @out, $view;
        }
        return \@out;
    },
);

_register(
    name        => 'instance_create',
    path        => 'instances',
    method      => 'POST',
    description => 'Crea una nuova istanza Redis.',
    properties  => {
        name          => { type => 'string' },
        binary        => $str_opt,
        port          => $int_opt,
        bind          => $str_opt,
        guest_bind    => $str_opt,
        resources     => $obj_opt,
        description   => $str_opt,
        apply_profile => $str_opt,
        start         => $bool_opt,
        enable        => $bool_opt,
    },
    returns => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $st = _store();
        my %spec;
        for my $k (qw(name binary port bind guest_bind resources
                      description apply_profile)) {
            $spec{$k} = $param->{$k} if defined $param->{$k};
        }
        $spec{resources} = _json_hash($param->{resources})
            if defined $param->{resources};
        my $start  = exists $param->{start}  ? _bool($param->{start}, 1)  : 1;
        my $enable = exists $param->{enable} ? _bool($param->{enable}, 1) : 1;
        return PVE::RedisManager::Instances::create_instance(
            $st, \%spec,
            { start => $start, enable => $enable,
              apply_profile => $param->{apply_profile} });
    },
);

_register(
    name        => 'instance_get',
    path        => 'instances/{name}',
    method      => 'GET',
    description => 'Dettaglio di una istanza.',
    properties  => { name => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        return _instance_view(_store(), $name, \@PUBLIC_GET);
    },
);

_register(
    name        => 'instance_update',
    path        => 'instances/{name}',
    method      => 'PUT',
    description => "Aggiorna i campi modificabili di una istanza.",
    additionalProperties => 1,
    # Le proprieta' modificabili vanno DICHIARATE: con properties vuote
    # pvesh non genera alcuna opzione e la route diventa irraggiungibile
    # ("Unknown option: port"), rendendo update_instance di fatto morto.
    properties  => {
        name       => { type => 'string' },
        port       => { type => 'integer', optional => 1, minimum => 1,
                        maximum => 65535, description => 'Porta di ascolto.' },
        bind       => { type => 'string', optional => 1,
                        description => 'Indirizzo di ascolto.' },
        guest_bind => { type => 'string', optional => 1,
                        description => 'Indirizzo aggiuntivo (bind multiplo).' },
        binary     => { type => 'string', optional => 1,
                        description => 'Percorso di redis-server.' },
        version    => { type => 'string', optional => 1,
                        description => 'Versione dichiarata del binario.' },
        resources  => { type => 'string', optional => 1,
                        description => 'Risorse systemd (JSON).' },
        description => { type => 'string', optional => 1,
                         description => 'Descrizione libera.' },
    },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        my $st = _store();
        my %patch = %$param;
        delete $patch{name};
        delete $patch{path};
        $patch{resources} = _json_hash($patch{resources})
            if exists $patch{resources};
        return PVE::RedisManager::Instances::update_instance($st, $name, \%patch);
    },
);

_register(
    name        => 'instance_delete',
    path        => 'instances/{name}',
    method      => 'DELETE',
    description => "Elimina una istanza (keep_data=1 conserva i dati).",
    properties  => { name => { type => 'string' }, keep_data => $bool_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        my $keep = _bool($param->{keep_data}, 0);
        return PVE::RedisManager::Instances::delete_instance(_store(), $name, $keep);
    },
);

for my $action (qw(start stop restart enable disable)) {
    _register(
        name        => "instance_$action",
        path        => "instances/{name}/$action",
        method      => 'POST',
        description => "Azione '$action' sull'istanza.",
        properties  => { name => { type => 'string' } },
        returns     => { type => 'object' },
        code => sub {
            my ($param) = @_;
            my $name = _str($param->{name});
            _check_instance($name);
            return PVE::RedisManager::Instances::control(_store(), $name, $action);
        },
    );
}

_register(
    name        => 'instance_status',
    path        => 'instances/{name}/status',
    method      => 'GET',
    description => 'Stato del servizio e informazioni live.',
    properties  => { name => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        return PVE::RedisManager::Instances::status(_store(), $name);
    },
);

_register(
    name        => 'instance_logs',
    path        => 'instances/{name}/logs',
    method      => 'GET',
    description => 'Ultime righe del journal dell\'unità systemd.',
    properties  => { name => { type => 'string' }, lines => $int_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        my $lines = defined $param->{lines} ? int($param->{lines}) : 200;
        return { logs => PVE::RedisManager::Instances::journal(_store(), $name, $lines) };
    },
);

_register(
    name        => 'instance_connections',
    path        => 'instances/{name}/connections',
    method      => 'GET',
    description => 'Connessioni per utente ACL e rifiuti globali.',
    properties  => { name => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        return PVE::RedisManager::Instances::connections(_store(), $name);
    },
);

_register(
    name        => 'instance_acl_log',
    path        => 'instances/{name}/acl/log',
    method      => 'GET',
    description => 'Ultime violazioni ACL (ACL LOG).',
    properties  => { name => { type => 'string' }, count => $int_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        my $count = defined $param->{count} ? int($param->{count}) : 20;
        return PVE::RedisManager::Acl::acl_log(_store(), $name, $count);
    },
);

_register(
    name        => 'instance_clone',
    path        => 'instances/{name}/clone',
    method      => 'POST',
    description => 'Clona una istanza in una nuova (facoltativamente con dati).',
    properties  => {
        name => { type => 'string' }, new_name => { type => 'string' },
        copy_data => $bool_opt,
    },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        my $nname = _str($param->{new_name}) // '';
        my $copy = _bool($param->{copy_data}, 0);
        return PVE::RedisManager::Instances::clone_instance(
            _store(), $name, $nname, $copy);
    },
);

_register(
    name        => 'instance_auth_migrate',
    path        => 'instances/{name}/auth/migrate',
    method      => 'POST',
    description => "Applica autenticazione obbligatoria (default mai nopass).",
    properties  => { name => { type => 'string' }, password => $str_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        return PVE::RedisManager::Instances::ensure_instance_auth(
            _store(), $name, $param->{password});
    },
);

# ===========================================================================
# CONFIGURAZIONE (Standard / Advanced / Expert)
# ===========================================================================

# Vista della configurazione: disco, attiva, catalogo e confronto.
sub _config_view {
    my ($name) = @_;
    my $st = _store();
    my $inst = PVE::RedisManager::Instances::get_instance($st, $name);
    _raise("istanza '$name' non trovata", 404) if !$inst;

    my $disk_text = '';
    if (open(my $fh, '<', $inst->{conf_path})) {
        local $/ = undef;
        $disk_text = <$fh>;
        close($fh);
    }
    $disk_text = '' if !defined $disk_text;

    my $disk_conf = PVE::RedisManager::RedisConf->new(text => $disk_text);
    my $caps = PVE::RedisManager::Caps::capabilities_for($inst->{version});
    my $known = ($caps && ref $caps->{directives} eq 'HASH')
        ? $caps->{directives} : {};

    my $active;
    my $status = PVE::RedisManager::Instances::status($st, $name);
    if (($status->{active} // '') eq 'active') {
        $active = eval { PVE::RedisManager::Instances::live_config($st, $name) };
        $active = undef if ref $active ne 'HASH';
    }

    my @directives;
    for my $e (@{ $disk_conf->entries() }) {
        next if ref $e ne 'HASH';
        next if ($e->{kind} // '') ne 'directive';
        my $n = $e->{name} // '';
        my $args = ref $e->{args} eq 'ARRAY' ? join(' ', @{ $e->{args} })
                                             : ($e->{value} // '');
        my $meta = $known->{$n};
        my $is_secret = PVE::RedisManager::Secrets::is_secret_directive($n);
        my $aval = $active ? $active->{$n} : undef;
        push @directives, {
            name   => $n,
            value  => $is_secret
                        ? PVE::RedisManager::Secrets::masked_value($args)
                        : $args,
            line   => $e->{line_no},
            known  => (exists $known->{$n} ? JSON::PP::true : JSON::PP::false),
            secret => ($is_secret ? JSON::PP::true : JSON::PP::false),
            section     => $meta ? ($meta->{section} // 'Custom') : 'Custom',
            type        => $meta ? ($meta->{type} // 'string') : 'string',
            enum        => $meta ? $meta->{enum} : undef,
            description => $meta ? $meta->{description} : undef,
            hot         => ($meta && $meta->{hot} && !$meta->{restart_recommended})
                             ? JSON::PP::true : JSON::PP::false,
            requires_restart => ($meta ? ($meta->{restart_recommended} // 1) : 1)
                                  ? JSON::PP::true : JSON::PP::false,
            default     => $meta ? $meta->{default} : undef,
            deprecated  => ($meta && $meta->{migration})
                             ? JSON::PP::true : JSON::PP::false,
            migration   => $meta ? $meta->{migration} : undef,
            active_value => $is_secret
                              ? PVE::RedisManager::Secrets::masked_value($aval)
                              : $aval,
        };
    }

    my %sections;
    push @{ $sections{ $_->{section} } }, $_ for @directives;

    # Confronto attiva vs disco (A07): 'only_active' elenca solo le
    # direttive il cui valore attivo differisce dal default della versione.
    my %comparison;
    if ($active) {
        my (@only_active, @different);
        for my $k (sort keys %$active) {
            my $av = $active->{$k};
            if (!$disk_conf->has($k)) {
                my $meta = $known->{$k};
                if (!$meta) { push @only_active, $k; next; }
                my $def = $meta->{default};
                my $na = PVE::RedisManager::RedisConf::normalize_redis_value($k, $av);
                my $nd = PVE::RedisManager::RedisConf::normalize_redis_value($k, $def);
                my $same = (defined $na && defined $nd) ? ("$na" eq "$nd" ? 1 : 0)
                                                        : (!defined $na && !defined $nd ? 1 : 0);
                push @only_active, $k if !$same;
                next;
            }
            my $dv = $disk_conf->get($k);
            my $na = PVE::RedisManager::RedisConf::normalize_redis_value($k, $av);
            my $nd = PVE::RedisManager::RedisConf::normalize_redis_value($k, $dv);
            my $same = (defined $na && defined $nd) ? ("$na" eq "$nd" ? 1 : 0)
                                                    : (!defined $na && !defined $nd ? 1 : 0);
            push @different, {
                name => $k, active => $av, disk => $dv,
                normalized_active => $na, normalized_disk => $nd,
            } if !$same;
        }
        $comparison{active_vs_disk} = {
            only_active => \@only_active,
            different   => \@different,
        };
    }

    return {
        instance   => $name,
        version    => $inst->{version},
        running    => ($active ? JSON::PP::true : JSON::PP::false),
        disk_text  => PVE::RedisManager::Secrets::redact_text($disk_text),
        directives => \@directives,
        sections   => \%sections,
        active     => PVE::RedisManager::Secrets::redact_value($active),
        comparison => \%comparison,
        caps       => {
            version      => ($caps ? $caps->{redis_version} : undef),
            directives   => scalar(keys %$known),
            generated_at => ($caps ? $caps->{generated_at} : undef),
        },
        known_names => [ sort keys %$known ],
    };
}

_register(
    name        => 'instance_config',
    path        => 'instances/{name}/config',
    method      => 'GET',
    description => 'Configurazione effettiva con catalogo, sezioni e confronto.',
    properties  => { name => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        return _config_view($name);
    },
);

_register(
    name        => 'instance_config_active',
    path        => 'instances/{name}/config/active',
    method      => 'GET',
    description => "Configurazione attiva a runtime (segreti redatti).",
    properties  => { name => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        my $lc = PVE::RedisManager::Instances::live_config(_store(), $name);
        return PVE::RedisManager::Secrets::redact_value($lc);
    },
);

_register(
    name        => 'instance_config_set',
    path        => 'instances/{name}/config',
    method      => 'PUT',
    description => 'Prepara una modifica di direttive (staging, nessuna applicazione).',
    additionalProperties => 1,
    properties  => {
        name => { type => 'string' },
        directives => $obj_opt,
        comment => $str_opt,
    },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        my $st = _store();
        PVE::RedisManager::Instances::get_instance($st, $name);
        my $p = _principal($param);
        my $payload = {
            directives => _json_hash($param->{directives}),
            comment    => _str($param->{comment}) // '',
        };
        my $staged = PVE::RedisManager::Change::stage_config(
            $name, $payload,
            { actor => $p->{username}, comment => $payload->{comment} });
        return PVE::RedisManager::Secrets::redact_value($staged);
    },
);

_register(
    name        => 'instance_config_raw',
    path        => 'instances/{name}/config/raw',
    method      => 'PUT',
    description => 'Prepara la sostituzione completa del file (staging).',
    additionalProperties => 1,
    properties  => {
        name => { type => 'string' }, text => $str_opt, comment => $str_opt,
    },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        my $st = _store();
        PVE::RedisManager::Instances::get_instance($st, $name);
        my $p = _principal($param);
        my $text = _str($param->{text}) // '';
        my $comment = _str($param->{comment}) // '';
        my $staged = PVE::RedisManager::Change::stage_config(
            $name, { text => $text, comment => $comment },
            { actor => $p->{username}, comment => $comment });
        return PVE::RedisManager::Secrets::redact_value($staged);
    },
);

_register(
    name        => 'instance_config_validate',
    path        => 'instances/{name}/config/validate',
    method      => 'POST',
    description => 'Valida una configurazione proposta senza applicarla.',
    readonly_post => 1,
    additionalProperties => 1,
    properties  => {
        name => { type => 'string' }, text => $str_opt,
        directives => $obj_opt, boot_test => $bool_opt,
    },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        my $st = _store();
        my $inst = PVE::RedisManager::Instances::get_instance($st, $name);
        _raise("istanza '$name' non trovata", 404) if !$inst;

        my $boot_test = _bool($param->{boot_test}, 0);
        # F-006: il boot test avvia un processo redis-server temporaneo:
        # operazione PRIVILEGIATA, negata ai viewer (difesa in profondita').
        if ($boot_test) {
            my $p = _principal($param);
            _raise('boot_test richiede privilegi Sys.Modify', 403)
                if $p->{role} ne 'admin';
        }

        my $text;
        if (defined $param->{directives}) {
            my $disk = '';
            if (open(my $fh, '<', $inst->{conf_path})) {
                local $/ = undef; $disk = <$fh>; close($fh);
            }
            my $conf = PVE::RedisManager::RedisConf->new(text => ($disk // ''));
            my $dirs = _json_hash($param->{directives});
            $conf->set($_, $dirs->{$_}) for sort keys %$dirs;
            $text = $conf->text();
        }
        else {
            $text = _str($param->{text}) // '';
        }

        my $res = PVE::RedisManager::Validate::validate_conf(
            $text,
            version   => $inst->{version},
            boot_test => $boot_test,
            binary    => $inst->{binary},
        );
        delete $res->{conf} if ref $res eq 'HASH';
        return $res;
    },
);

_register(
    name        => 'instance_config_diff',
    path        => 'instances/{name}/config/diff',
    method      => 'POST',
    description => 'Confronto tra configurazione attuale e testo proposto.',
    readonly_post => 1,
    additionalProperties => 1,
    properties  => { name => { type => 'string' }, text => $str_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        my $st = _store();
        my $inst = PVE::RedisManager::Instances::get_instance($st, $name);
        _raise("istanza '$name' non trovata", 404) if !$inst;
        my $disk = '';
        if (open(my $fh, '<', $inst->{conf_path})) {
            local $/ = undef; $disk = <$fh>; close($fh);
        }
        $disk = '' if !defined $disk;
        my $target = _str($param->{text}) // '';
        my $a = PVE::RedisManager::RedisConf->new(text => $disk);
        my $b = PVE::RedisManager::RedisConf->new(text => $target);
        return PVE::RedisManager::Secrets::redact_value({
            structured => PVE::RedisManager::Diff::structured_diff($a, $b),
            unified    => PVE::RedisManager::Diff::unified_diff(
                $disk, $target,
                a_label => 'attuale (disco)',
                b_label => 'proposta'),
        });
    },
);

# ===========================================================================
# ACL
# ===========================================================================

_register(
    name        => 'acl_list',
    path        => 'instances/{name}/acl',
    method      => 'GET',
    description => 'Utenti ACL dell\'istanza (credenziali oscurate).',
    properties  => { name => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        my $users = PVE::RedisManager::Acl::list_users(_store(), $name);
        return { users => PVE::RedisManager::Secrets::redact($users) };
    },
);

_register(
    name        => 'acl_upsert',
    path        => 'instances/{name}/acl/users/{username}',
    method      => 'PUT',
    description => "Crea o aggiorna un utente ACL e lo applica.",
    additionalProperties => 1,
    properties  => {
        name => { type => 'string' }, username => { type => 'string' },
        on => $bool_opt, nopass => $bool_opt, password => $str_opt,
        keys => $arr_opt, channels => $arr_opt, commands => $str_opt,
        selectors => $arr_opt,
    },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        my $user = _str($param->{username});
        _check_instance($name);
        _raise('nome utente ACL non valido', 400)
            if !defined $user || $user !~ m{^[A-Za-z0-9._-]{1,64}$};
        my $st = _store();
        my %spec = %$param;
        delete $spec{name};
        delete $spec{username};
        delete $spec{path};
        $spec{name} = $user;
        my $res = PVE::RedisManager::Acl::upsert_user($st, $name, \%spec);
        PVE::RedisManager::Acl::apply_acl($st, $name);
        return PVE::RedisManager::Secrets::redact($res);
    },
);

_register(
    name        => 'acl_delete',
    path        => 'instances/{name}/acl/users/{username}',
    method      => 'DELETE',
    description => "Elimina un utente ACL e riapplica il file.",
    properties  => { name => { type => 'string' }, username => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        my $user = _str($param->{username});
        _check_instance($name);
        my $st = _store();
        PVE::RedisManager::Acl::delete_user($st, $name, $user);
        PVE::RedisManager::Acl::apply_acl($st, $name);
        return { ok => JSON::PP::true };
    },
);

_register(
    name        => 'acl_effective',
    path        => 'instances/{name}/acl/effective',
    method      => 'GET',
    description => 'Utenti ACL effettivi a runtime.',
    properties  => { name => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        return PVE::RedisManager::Acl::effective_users(_store(), $name);
    },
);

_register(
    name        => 'acl_apply',
    path        => 'instances/{name}/acl/apply',
    method      => 'POST',
    description => "Riscrive il file ACL e lo ricarica nell'istanza.",
    properties  => { name => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        return PVE::RedisManager::Acl::apply_acl(_store(), $name);
    },
);

# ===========================================================================
# PROFILI
# ===========================================================================

_register(
    name        => 'profiles_list',
    path        => 'profiles',
    method      => 'GET',
    description => 'Elenco dei profili (segreti redatti).',
    returns     => { type => 'array', items => { type => 'object' } },
    code => sub {
        my ($param) = @_;
        return PVE::RedisManager::Secrets::redact(
            PVE::RedisManager::Profiles::list_profiles(_store()));
    },
);

_register(
    name        => 'profile_create',
    path        => 'profiles',
    method      => 'POST',
    description => 'Crea un profilo di configurazione.',
    additionalProperties => 1,
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my %spec = %$param;
        delete $spec{path};
        $spec{directives} = _json_hash($spec{directives})
            if exists $spec{directives};
        return PVE::RedisManager::Secrets::redact(
            PVE::RedisManager::Profiles::create_profile(_store(), \%spec));
    },
);

# NOTA: /profiles/compare precede /profiles/{pid} per non essere catturata.
_register(
    name        => 'profile_compare',
    path        => 'profiles-compare',
    method      => 'GET',
    description => 'Confronta due profili.',
    properties  => { a => { type => 'string' }, b => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $a = _str($param->{a}) // '';
        my $b = _str($param->{b}) // '';
        return PVE::RedisManager::Secrets::redact(
            PVE::RedisManager::Profiles::compare_profiles(_store(), $a, $b));
    },
);

_register(
    name        => 'profile_get',
    path        => 'profiles/{pid}',
    method      => 'GET',
    description => 'Dettaglio di un profilo.',
    properties  => { pid => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $pid = _str($param->{pid}) // '';
        return PVE::RedisManager::Secrets::redact(
            PVE::RedisManager::Profiles::get_profile(_store(), $pid));
    },
);

_register(
    name        => 'profile_update',
    path        => 'profiles/{pid}',
    method      => 'PUT',
    description => 'Aggiorna un profilo.',
    additionalProperties => 1,
    properties  => { pid => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $pid = _str($param->{pid}) // '';
        my %spec = %$param;
        delete $spec{pid};
        delete $spec{path};
        $spec{directives} = _json_hash($spec{directives})
            if exists $spec{directives};
        return PVE::RedisManager::Secrets::redact(
            PVE::RedisManager::Profiles::update_profile(_store(), $pid, \%spec));
    },
);

_register(
    name        => 'profile_delete',
    path        => 'profiles/{pid}',
    method      => 'DELETE',
    description => 'Elimina un profilo.',
    properties  => { pid => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $pid = _str($param->{pid}) // '';
        return PVE::RedisManager::Profiles::delete_profile(_store(), $pid);
    },
);

_register(
    name        => 'profile_duplicate',
    path        => 'profiles/{pid}/duplicate',
    method      => 'POST',
    description => 'Duplica un profilo con un nuovo nome.',
    additionalProperties => 1,
    properties  => { pid => { type => 'string' }, name => $str_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $pid = _str($param->{pid}) // '';
        my $new = _str($param->{name});
        return PVE::RedisManager::Secrets::redact(
            PVE::RedisManager::Profiles::duplicate_profile(_store(), $pid, $new));
    },
);

_register(
    name        => 'profile_export',
    path        => 'profiles/{pid}/export',
    method      => 'GET',
    description => 'Esporta un profilo come testo.',
    properties  => { pid => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $pid = _str($param->{pid}) // '';
        my $txt = PVE::RedisManager::Profiles::export_profile(_store(), $pid);
        return { profile => PVE::RedisManager::Secrets::redact_text($txt) };
    },
);

_register(
    name        => 'profile_import',
    path        => 'profiles-import',
    method      => 'POST',
    description => 'Importa un profilo da testo.',
    additionalProperties => 1,
    properties  => { profile => $str_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $txt = _str($param->{profile}) // '';
        return PVE::RedisManager::Secrets::redact(
            PVE::RedisManager::Profiles::import_profile(_store(), $txt));
    },
);

_register(
    name        => 'profile_apply_preview',
    path        => 'profiles/{pid}/apply-preview',
    method      => 'POST',
    description => "Anteprima dell'applicazione di un profilo a un'istanza.",
    readonly_post => 1,
    additionalProperties => 1,
    properties  => { pid => { type => 'string' }, instance => $str_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $pid = _str($param->{pid}) // '';
        my $inst = _str($param->{instance}) // '';
        _check_instance($inst);
        my $st = _store();
        my $i = PVE::RedisManager::Instances::get_instance($st, $inst);
        _raise("istanza '$inst' non trovata", 404) if !$i;
        my $disk = '';
        if (open(my $fh, '<', $i->{conf_path})) {
            local $/ = undef; $disk = <$fh>; close($fh);
        }
        $disk = '' if !defined $disk;
        my ($new_text, $meta) = PVE::RedisManager::Profiles::apply_profile_to_text(
            $disk, $pid);
        my $a = PVE::RedisManager::RedisConf->new(text => $disk);
        my $b = PVE::RedisManager::RedisConf->new(text => $new_text);
        return PVE::RedisManager::Secrets::redact_value({
            profile  => $pid,
            instance => $inst,
            meta     => $meta,
            structured => PVE::RedisManager::Diff::structured_diff($a, $b),
            unified    => PVE::RedisManager::Diff::unified_diff(
                $disk, $new_text,
                a_label => 'attuale (disco)', b_label => "profilo $pid"),
        });
    },
);

_register(
    name        => 'profile_apply',
    path        => 'instances/{name}/profiles/apply',
    method      => 'POST',
    description => 'Applica un profilo a una istanza (produce una modifica).',
    additionalProperties => 1,
    properties  => {
        name => { type => 'string' }, profile => $str_opt, mode => $str_opt,
    },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        my $pid = _str($param->{profile}) // '';
        my $mode = _str($param->{mode});
        return PVE::RedisManager::Secrets::redact(
            PVE::RedisManager::Profiles::apply_profile(_store(), $name, $pid, $mode));
    },
);

# ===========================================================================
# PERSISTENZA, FIREWALL
# ===========================================================================

_register(
    name        => 'instance_persistence',
    path        => 'instances/{name}/persistence',
    method      => 'GET',
    description => 'Conformità profilo, salute persistenza e stato firewall.',
    properties  => { name => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        my $st = _store();
        PVE::RedisManager::Instances::get_instance($st, $name);
        my $vmids = PVE::RedisManager::FWStatus::vmids_for_instance($st, $name);
        return {
            conformance => PVE::RedisManager::Profiles::check_profile_conformance(
                $st, $name),
            health   => PVE::RedisManager::Health::check($st, $name),
            firewall => PVE::RedisManager::FWStatus::security_state($vmids),
        };
    },
);

_register(
    name        => 'instance_latency',
    path        => 'instances/{name}/latency',
    method      => 'GET',
    description => 'Percentili di latenza (LATENCY HISTOGRAM).',
    properties  => { name => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        return PVE::RedisManager::Instances::latency_histogram(_store(), $name);
    },
);

_register(
    name        => 'persistence_alerts',
    path        => 'persistence/alerts',
    method      => 'GET',
    description => 'Ultimi allarmi di persistenza registrati.',
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        return { alerts => PVE::RedisManager::Metrics::list_alerts() };
    },
);

_register(
    name        => 'firewall_status',
    path        => 'firewall/status',
    method      => 'GET',
    description => 'Stato firewall del nodo; con vmids verifica le regole per-guest.',
    properties  => { vmids => $str_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my @ids;
        my $v = _str($param->{vmids});
        if (defined $v && $v ne '') {
            for my $x (split(/,/, $v)) {
                $x =~ s/^\s+//; $x =~ s/\s+$//;
                next if $x eq '';
                _raise('vmids deve essere una lista di interi', 400)
                    if $x !~ /^\d+$/;
                push @ids, int($x);
            }
        }
        return PVE::RedisManager::FWStatus::status(\@ids);
    },
);

# ===========================================================================
# POLICY BACKUP
# ===========================================================================

_register(
    name        => 'backup_policy_get',
    path        => 'instances/{name}/backup-policy',
    method      => 'GET',
    description => 'Policy di backup automatico della istanza.',
    properties  => { name => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        return PVE::RedisManager::Backup::get_backup_policy($name);
    },
);

_register(
    name        => 'backup_policy_set',
    path        => 'instances/{name}/backup-policy',
    method      => 'PUT',
    description => 'Imposta la policy e sincronizza il timer systemd.',
    additionalProperties => 1,
    properties  => {
        name => { type => 'string' }, frequency => $str_opt,
        mode => $str_opt, keep => $int_opt, enabled => $bool_opt,
        sync => $bool_opt,
    },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        my %spec = %$param;
        delete $spec{name};
        delete $spec{path};
        my $sync = exists $spec{sync} ? _bool(delete $spec{sync}, 1) : 1;
        return PVE::RedisManager::Backup::set_backup_policy($name, \%spec, $sync);
    },
);

_register(
    name        => 'backup_policy_run',
    path        => 'instances/{name}/backup-policy/run',
    method      => 'POST',
    description => 'Esegue subito il backup secondo la policy configurata.',
    properties  => { name => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        return PVE::RedisManager::Backup::run_backup_once(
            $name, undef, 'manual (policy)');
    },
);

# ===========================================================================
# WORKLOAD PVE
# ===========================================================================

_register(
    name        => 'workloads_list',
    path        => 'workloads',
    method      => 'GET',
    description => 'Workload PVE collegati alle istanze (credenziali oscurate).',
    returns     => { type => 'array', items => { type => 'object' } },
    code => sub {
        my ($param) = @_;
        return PVE::RedisManager::Secrets::redact(
            PVE::RedisManager::Workloads::list_workloads(_store()));
    },
);

_register(
    name        => 'workload_set',
    path        => 'workloads/{vmid}',
    method      => 'PUT',
    description => 'Crea o aggiorna il binding di un workload.',
    additionalProperties => 1,
    properties  => { vmid => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $vmid = _str($param->{vmid});
        _raise('vmid non valido', 400)
            if !defined $vmid || $vmid !~ /^\d{1,10}$/;
        my %spec = %$param;
        delete $spec{vmid};
        delete $spec{path};
        return PVE::RedisManager::Workloads::set_workload(
            _store(), $vmid, \%spec);
    },
);

_register(
    name        => 'workload_unset',
    path        => 'workloads/{vmid}',
    method      => 'DELETE',
    description => 'Rimuove il binding di un workload.',
    properties  => { vmid => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $vmid = _str($param->{vmid});
        return PVE::RedisManager::Workloads::unset_workload(_store(), $vmid);
    },
);

_register(
    name        => 'workload_regenerate',
    path        => 'workloads-regenerate',
    method      => 'POST',
    description => 'Rigenera gli utenti ACL di tutti i workload.',
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        return PVE::RedisManager::Workloads::regenerate_workload_acls(_store());
    },
);

_register(
    name        => 'workload_network',
    path        => 'workloads-network-policy',
    method      => 'GET',
    description => 'Piano firewall dei workload con stato di enforcement.',
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $plan = PVE::RedisManager::Workloads::plan_network_policy(_store());
        my @ids;
        for my $e (@{ (ref $plan eq 'ARRAY' ? $plan : []) }) {
            next if ref $e ne 'HASH';
            my $v = $e->{vmid};
            next if !defined $v || "$v" !~ /^\d+$/;
            push @ids, int($v);
        }
        my $security = PVE::RedisManager::FWStatus::security_state(\@ids);
        for my $e (@{ (ref $plan eq 'ARRAY' ? $plan : []) }) {
            next if ref $e ne 'HASH';
            for my $k (qw(firewall_status enforced secure reason checked_at)) {
                $e->{$k} = $security->{$k} if exists $security->{$k};
            }
        }
        return { plan => $plan, firewall => $security };
    },
);

_register(
    name        => 'workload_network_apply',
    path        => 'workloads-network-policy/apply',
    method      => 'POST',
    description => 'Applica le regole firewall PVE pianificate per i workload.',
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        return PVE::RedisManager::Workloads::apply_network_policy(_store());
    },
);

_register(
    name        => 'workloads_permissions',
    path        => 'workloads-permissions',
    method      => 'GET',
    description => 'Preset di permessi least-privilege disponibili.',
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        return {
            presets => PVE::RedisManager::Workloads::perms_presets(),
            default => PVE::RedisManager::Workloads::perms_default(),
        };
    },
);

_register(
    name        => 'workload_get',
    path        => 'workloads/{vmid}',
    method      => 'GET',
    description => 'Stato del workload.',
    properties  => { vmid => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $vmid = _str($param->{vmid});
        return PVE::RedisManager::Workloads::workload_status(_store(), $vmid);
    },
);

_register(
    name        => 'workload_revoke',
    path        => 'workloads/{vmid}/revoke',
    method      => 'POST',
    description => 'Revoca immediata: utente ACL spento a caldo.',
    properties  => { vmid => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        return PVE::RedisManager::Workloads::revoke_workload(
            _store(), _str($param->{vmid}));
    },
);

_register(
    name        => 'workload_restore',
    path        => 'workloads/{vmid}/restore',
    method      => 'POST',
    description => 'Ripristina l\'accesso di un workload revocato.',
    properties  => { vmid => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        return PVE::RedisManager::Workloads::restore_workload(
            _store(), _str($param->{vmid}));
    },
);

_register(
    name        => 'workload_rotate',
    path        => 'workloads/{vmid}/rotate',
    method      => 'POST',
    description => 'Ruota la password del workload.',
    properties  => { vmid => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        return PVE::RedisManager::Workloads::rotate_workload_password(
            _store(), _str($param->{vmid}));
    },
);

_register(
    name        => 'workload_check',
    path        => 'workloads/{vmid}/check',
    method      => 'POST',
    description => 'Test TCP reale dal workload verso l\'endpoint Redis.',
    readonly_post => 1,
    properties  => { vmid => { type => 'string' }, timeout => $int_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $timeout = defined $param->{timeout} ? int($param->{timeout}) : 4;
        return PVE::RedisManager::Workloads::check_connectivity(
            _store(), _str($param->{vmid}), $timeout);
    },
);

# ===========================================================================
# MODIFICHE (change management)
# ===========================================================================

_register(
    name        => 'changes_list',
    path        => 'changes',
    method      => 'GET',
    description => 'Elenco delle modifiche, con filtro opzionale per istanza.',
    properties  => { instance => $str_opt },
    returns     => { type => 'array', items => { type => 'object' } },
    code => sub {
        my ($param) = @_;
        return PVE::RedisManager::Change::list_changes(
            _store(), _str($param->{instance}));
    },
);

_register(
    name        => 'change_get',
    path        => 'changes/{cid}',
    method      => 'GET',
    description => 'Dettaglio di una modifica (testi e diff redatti).',
    properties  => { cid => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $cid = _str($param->{cid}) // '';
        my $ch = PVE::RedisManager::Change::get_change(_store(), $cid);
        return PVE::RedisManager::Secrets::redact_value($ch);
    },
);

_register(
    name        => 'change_apply',
    path        => 'changes/{cid}/apply',
    method      => 'POST',
    description => 'Applica una modifica in staging con verifica e rollback.',
    additionalProperties => 1,
    properties  => { cid => { type => 'string' }, allow_restart => $bool_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $cid = _str($param->{cid}) // '';
        my $p = _principal($param);
        my $restart = _bool($param->{allow_restart}, 0);
        return PVE::RedisManager::Change::apply_change(
            _store(), $cid, $restart, $p->{username});
    },
);

_register(
    name        => 'change_rollback',
    path        => 'changes/{cid}/rollback',
    method      => 'POST',
    description => 'Annulla una modifica applicata.',
    properties  => { cid => { type => 'string' }, allow_restart => $bool_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $cid = _str($param->{cid}) // '';
        my $p = _principal($param);
        my $restart = exists $param->{allow_restart}
            ? _bool($param->{allow_restart}, 1) : 1;
        return PVE::RedisManager::Change::rollback_change(
            _store(), $cid, $restart, $p->{username});
    },
);

_register(
    name        => 'change_drop',
    path        => 'changes/{cid}',
    method      => 'DELETE',
    description => 'Elimina una modifica ancora in staging.',
    properties  => { cid => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $cid = _str($param->{cid}) // '';
        PVE::RedisManager::Change::drop_change(_store(), $cid);
        return { ok => JSON::PP::true };
    },
);

# ===========================================================================
# HISTORY
# ===========================================================================

sub _history_conf_path {
    my ($instance, $entry) = @_;
    return PVE::RedisManager::Paths::history_dir()
        . "/$instance/$entry/redis.conf";
}

_register(
    name        => 'history',
    path        => 'history',
    method      => 'GET',
    description => 'Storico delle versioni di configurazione su disco.',
    properties  => { instance => $str_opt, limit => $int_opt },
    returns     => { type => 'array', items => { type => 'object' } },
    code => sub {
        my ($param) = @_;
        my $limit = defined $param->{limit} ? int($param->{limit}) : undef;
        return PVE::RedisManager::Change::history_list(
            _store(), _str($param->{instance}), $limit);
    },
);

_register(
    name        => 'history_config',
    path        => 'history/{instance}/{entry}/config',
    method      => 'GET',
    description => 'Configurazione di una voce di history (segreti redatti).',
    properties  => {
        instance => { type => 'string' }, entry => { type => 'string' },
    },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $inst  = _str($param->{instance});
        my $entry = _str($param->{entry});
        _check_instance($inst);
        _check_entry($entry);
        my $pth = _history_conf_path($inst, $entry);
        _raise('voce di history non trovata', 404) if !-f $pth;
        my $txt = '';
        if (open(my $fh, '<', $pth)) {
            local $/ = undef; $txt = <$fh>; close($fh);
        }
        return {
            instance => $inst,
            entry    => $entry,
            # F-001: il file resta integro; la redazione e' solo in risposta
            text     => PVE::RedisManager::Secrets::redact_text($txt // ''),
        };
    },
);

_register(
    name        => 'history_restore',
    path        => 'history/{instance}/{entry}/restore',
    method      => 'POST',
    description => 'Ripristina una versione precedente producendo una modifica.',
    additionalProperties => 1,
    properties  => {
        instance => { type => 'string' }, entry => { type => 'string' },
    },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $inst  = _str($param->{instance});
        my $entry = _str($param->{entry});
        _check_instance($inst);
        _check_entry($entry);
        my $pth = _history_conf_path($inst, $entry);
        _raise('voce di history non trovata', 404) if !-f $pth;
        my $txt = '';
        if (open(my $fh, '<', $pth)) {
            local $/ = undef; $txt = <$fh>; close($fh);
        }
        my $p = _principal($param);
        my $staged = PVE::RedisManager::Change::stage_config(
            $inst,
            { text => ($txt // '') },
            { actor => $p->{username},
              comment => "ripristino history $entry" });
        return PVE::RedisManager::Secrets::redact_value($staged);
    },
);

# ===========================================================================
# BACKUP
# ===========================================================================

_register(
    name        => 'backups_list',
    path        => 'instances/{name}/backups',
    method      => 'GET',
    description => 'Elenco dei backup dell\'istanza.',
    properties  => { name => { type => 'string' } },
    returns     => { type => 'array', items => { type => 'object' } },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        PVE::RedisManager::Instances::get_instance(_store(), $name);
        return PVE::RedisManager::Backup::list_backups($name);
    },
);

_register(
    name        => 'backup_create',
    path        => 'instances/{name}/backups',
    method      => 'POST',
    description => 'Crea un backup consistente (mode full|rdb|aof).',
    additionalProperties => 1,
    properties  => { name => { type => 'string' }, mode => $str_opt,
                     comment => $str_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        _check_instance($name);
        my $mode = _str($param->{mode}) // 'full';
        my $comment = _str($param->{comment}) // '';
        return PVE::RedisManager::Backup::create_backup($name, $mode, $comment);
    },
);

_register(
    name        => 'backup_get',
    path        => 'instances/{name}/backups/{bid}',
    method      => 'GET',
    description => 'Verifica dei checksum di un backup.',
    properties  => { name => { type => 'string' }, bid => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        my $bid  = _str($param->{bid});
        _check_instance($name);
        _check_entry($bid);
        return PVE::RedisManager::Backup::verify_backup($name, $bid);
    },
);

_register(
    name        => 'backup_preview',
    path        => 'instances/{name}/backups/{bid}/preview',
    method      => 'GET',
    description => 'Anteprima di un ripristino.',
    properties  => {
        name => { type => 'string' }, bid => { type => 'string' },
        target => $str_opt,
    },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        my $bid  = _str($param->{bid});
        _check_instance($name);
        _check_entry($bid);
        return PVE::RedisManager::Backup::preview_restore(
            $name, $bid, _str($param->{target}));
    },
);

_register(
    name        => 'backup_restore',
    path        => 'instances/{name}/backups/{bid}/restore',
    method      => 'POST',
    description => 'Ripristino controllato (richiede confirm=true).',
    additionalProperties => 1,
    properties  => {
        name => { type => 'string' }, bid => { type => 'string' },
        target => $str_opt, confirm => $bool_opt, allow_empty => $bool_opt,
    },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        my $bid  = _str($param->{bid});
        _check_instance($name);
        _check_entry($bid);
        return PVE::RedisManager::Backup::restore_backup(
            $name, $bid,
            _str($param->{target}),
            _bool($param->{confirm}, 0),
            _bool($param->{allow_empty}, 0));
    },
);

_register(
    name        => 'backup_repair',
    path        => 'instances/{name}/backups/{bid}/repair',
    method      => 'POST',
    description => 'Riparazione AOF esplicita su copia isolata.',
    additionalProperties => 1,
    properties  => {
        name => { type => 'string' }, bid => { type => 'string' },
        confirm => $bool_opt,
    },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        my $bid  = _str($param->{bid});
        _check_instance($name);
        _check_entry($bid);
        return PVE::RedisManager::Backup::repair_backup(
            $name, $bid, _bool($param->{confirm}, 0));
    },
);

_register(
    name        => 'backup_delete',
    path        => 'instances/{name}/backups/{bid}',
    method      => 'DELETE',
    description => 'Elimina un backup.',
    properties  => { name => { type => 'string' }, bid => { type => 'string' } },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name});
        my $bid  = _str($param->{bid});
        _check_instance($name);
        _check_entry($bid);
        return PVE::RedisManager::Backup::delete_backup($name, $bid);
    },
);

# ===========================================================================
# IMPOSTAZIONI ED EVENTI
# ===========================================================================

# Impostazioni non piu' operative nella GUI nativa (chiavi legacy).
our @LEGACY_SETTINGS = qw(port bind default_binary);

_register(
    name        => 'settings_get',
    path        => 'settings',
    method      => 'GET',
    description => 'Impostazioni correnti (chiavi legacy e segreto esclusi).',
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $d = _data();
        my $s = ref $d->{settings} eq 'HASH' ? { %{ $d->{settings} } } : {};
        delete $s->{secret};
        delete $s->{$_} for @LEGACY_SETTINGS;
        return $s;
    },
);

_register(
    name        => 'settings_set',
    path        => 'settings',
    method      => 'PUT',
    description => 'Aggiorna le impostazioni consentite con validazione.',
    additionalProperties => 1,
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $p = _principal($param);
        my %legacy = map { $_ => 1 } @LEGACY_SETTINGS;
        my $st = _store();
        my %body = %$param;
        delete $body{path};

        my $data = $st->data();
        my $settings = ref $data->{settings} eq 'HASH' ? $data->{settings} : {};

        for my $k (sort keys %body) {
            my $v = $body{$k};
            next if !exists $settings->{$k};
            next if $legacy{$k};
            if ($k eq 'pve_host') {
                # F-016: solo l'API locale del nodo, mai host esterni
                # (sarebbe un vettore di esfiltrazione delle credenziali).
                _raise('pve_host deve essere l\'API locale del nodo '
                    . '(127.0.0.1/localhost/::1)', 400)
                    if !defined $v
                    || (("$v") ne '127.0.0.1' && ("$v") ne 'localhost'
                        && ("$v") ne '::1');
            }
            if ($k eq 'pve_port') {
                _raise('pve_port deve essere un intero 1-65535', 400)
                    if !defined $v || "$v" !~ /^\d+$/
                    || int($v) < 1 || int($v) > 65535;
            }
            if ($k eq 'history_keep' || $k eq 'backup_keep') {
                _raise("$k deve essere un intero 1-5000", 400)
                    if !defined $v || "$v" !~ /^\d+$/
                    || int($v) < 1 || int($v) > 5000;
            }
            $settings->{$k} = $v;
        }
        $data->{settings} = $settings;
        $st->save();
        eval {
            $st->log_event('warning',
                "impostazioni aggiornate da $p->{username}");
        };
        return { %{ $st->data()->{settings} } };
    },
);

_register(
    name        => 'events',
    path        => 'events',
    method      => 'GET',
    description => 'Ultimi eventi registrati, dal piu\' recente.',
    properties  => { limit => $int_opt },
    returns     => { type => 'array', items => { type => 'object' } },
    code => sub {
        my ($param) = @_;
        my $limit = defined $param->{limit} ? int($param->{limit}) : 100;
        $limit = 0 if $limit < 0;
        my $d = _data();
        my $logs = ref $d->{logs} eq 'ARRAY' ? $d->{logs} : [];
        my @tail = $limit >= scalar(@$logs) ? @$logs : @$logs[-$limit .. -1];
        return [ reverse @tail ];
    },
);

# ===========================================================================
# METRICHE
# ===========================================================================

_register(
    name        => 'metrics_overview',
    path        => 'metrics-overview',
    method      => 'GET',
    description => 'Serie metriche per tutte le istanze con stato live.',
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $st = _store();
        my $series = PVE::RedisManager::Metrics::overview($st);
        my @out;
        for my $m (@{ (ref $series eq 'ARRAY' ? $series : []) }) {
            next if ref $m ne 'HASH';
            my $s = eval {
                PVE::RedisManager::Instances::status($st, $m->{name} // '');
            };
            if ($s) {
                $m->{status} = $s->{active};
                $m->{info}   = $s->{info};
            }
            else {
                $m->{status} = 'unknown';
            }
            push @out, $m;
        }
        return { series => \@out };
    },
);

_register(
    name        => 'metrics_series',
    path        => 'metrics/{name}',
    method      => 'GET',
    description => 'Serie temporale delle metriche di una istanza.',
    properties  => { name => { type => 'string' }, timeframe => $str_opt },
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        my $name = _str($param->{name}) // '';
        my $tf = _str($param->{timeframe}) // 'hour';
        return PVE::RedisManager::Metrics::query($name, $tf);
    },
);

# ===========================================================================
# AGGIORNAMENTI
# ===========================================================================

_register(
    name        => 'updates_redis',
    path        => 'updates/redis',
    method      => 'GET',
    description => 'Stato apt del pacchetto redis-server.',
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        return PVE::RedisManager::Updates::redis_status();
    },
);

# ===========================================================================
# RADICE
# ===========================================================================

_register(
    name        => 'index',
    path        => '',
    method      => 'GET',
    description => 'Radice dell\'API del Redis Manager.',
    returns     => { type => 'object' },
    code => sub {
        my ($param) = @_;
        return { service => 'pve-redis-manager', api => '/api2/json/redis' };
    },
);


1;
