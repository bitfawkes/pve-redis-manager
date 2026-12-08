package PVE::RedisManager::Change;
# Gestione controllata delle modifiche (change management).
#
# Ciclo: modifica -> validazione -> diff -> impatto -> conferma -> applicazione
# -> verifica -> rollback. Le modifiche che richiedono riavvio non vengono mai
# applicate automaticamente senza conferma esplicita (allow_restart).
#
# Parita' funzionale con prm/change.py.
#
# SICUREZZA / PRODUZIONE:
# - stage_config NON tocca Redis: legge, valida e calcola il diff;
# - apply_change e rollback_change MODIFICANO il servizio (scrittura del
#   file, CONFIG SET, ACL LOAD, riavvio): sono protette da _guard_mutation e
#   con PRM_READONLY=1 o PRM_TEST_MODE=1 non fanno nulla;
# - requirepass non puo' mai essere rimosso da una modifica (P0);
# - un valore mascherato ("***") non sovrascrive mai la credenziale reale.

use strict;
use warnings;
use JSON::PP ();
use File::Path ();
use File::Basename ();

use PVE::RedisManager::Acl;
use PVE::RedisManager::Caps;
use PVE::RedisManager::Diff;
use PVE::RedisManager::Instances;
use PVE::RedisManager::RedisConf;
use PVE::RedisManager::Directives;
use PVE::RedisManager::Secrets;
use PVE::RedisManager::Validate;

# Limite di modifiche conservate nello store.
sub max_changes { return 200 }

sub now {
    my @t = localtime();
    return sprintf('%04d-%02d-%02dT%02d:%02d:%02d',
                   $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]);
}

# Identificativo unico leggibile: data-ora + 6 esadecimali casuali.
sub seq {
    my @t = localtime();
    my $ts = sprintf('%04d%02d%02d-%02d%02d%02d',
                     $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]);
    my $rand = '';
    if (open(my $fh, '<:raw', '/dev/urandom')) {
        my $buf = '';
        read($fh, $buf, 3);
        close($fh);
        $rand = unpack('H*', $buf) if length($buf) == 3;
    }
    $rand = sprintf('%06x', int(rand(0xffffff))) if $rand eq '';
    return "$ts-$rand";
}

sub _err { die "$_[0]\n" }

sub _slurp {
    my ($path) = @_;
    open(my $fh, '<', $path) or return undef;
    local $/ = undef;
    my $t = <$fh>;
    close($fh);
    return defined $t ? $t : '';
}

sub _spew {
    my ($path, $text) = @_;
    open(my $fh, '>', $path) or die "impossibile scrivere $path: $!\n";
    print $fh $text;
    close($fh) or die "impossibile chiudere $path: $!\n";
    return 1;
}

# ---------------------------------------------------------------------------
# Staging
# ---------------------------------------------------------------------------

# Prepara una modifica: calcola diff, validazione e impatto. Non applica nulla.
sub stage_config {
    my ($store, $instance_name, $payload, $opts) = @_;
    $opts //= {};
    return _stage_config($store, $instance_name, $payload, $opts);
}

sub _stage_config {
    my ($store, $instance_name, $payload, $opts) = @_;
    my $actor   = $opts->{actor}   // 'admin';
    my $comment = $opts->{comment} // '';
    my $profile = $opts->{profile};

    my $inst = PVE::RedisManager::Instances::get_instance($store, $instance_name);
    my $old_text = _slurp($inst->{conf_path});
    _err("impossibile leggere $inst->{conf_path}") if !defined $old_text;

    my $new_text;
    if (exists $payload->{text}) {
        $new_text = $payload->{text} // '';
    } elsif (exists $payload->{directives}) {
        my $conf = PVE::RedisManager::RedisConf->new(text => $old_text);
        my $dirs = $payload->{directives};
        _err('directives non valide') if ref $dirs ne 'HASH';
        for my $name (sort keys %$dirs) {
            my $value = $dirs->{$name};
            # F-001: un valore mascherato non deve sovrascrivere la
            # credenziale reale: la direttiva resta com'e'.
            if (PVE::RedisManager::Secrets::is_secret_directive($name)
                && defined $value && "$value" eq PVE::RedisManager::Secrets::MASK) {
                next;
            }
            if (!defined $value || "$value" eq '') {
                $conf->delete($name);
            } else {
                $conf->set($name, "$value");
            }
        }
        $new_text = $conf->text();
    } else {
        _err("payload mancante: usare 'text' o 'directives'");
    }

    my $old_conf = PVE::RedisManager::RedisConf->new(text => $old_text);
    my $new_conf = PVE::RedisManager::RedisConf->new(text => $new_text);

    # F-001: se il testo contiene requirepass mascherato si conserva la
    # password reale: una modifica non-password non deve azzerare la
    # credenziale.
    my $redact = PVE::RedisManager::Secrets::MASK;
    my $npw = $new_conf->get('requirepass');
    if (defined $npw && !ref $npw && $npw eq $redact) {
        my $old_pw = $old_conf->get('requirepass');
        if (defined $old_pw && !ref $old_pw && $old_pw ne '' && $old_pw ne $redact) {
            $new_conf->set('requirepass', $old_pw);
            $new_text = $new_conf->text();
            $new_conf = PVE::RedisManager::RedisConf->new(text => $new_text);
        }
    }

    # P0: requirepass obbligatorio
    my $final_pw = $new_conf->get('requirepass');
    if (!defined $final_pw || (ref $final_pw ? 0 : $final_pw eq '')) {
        _err('requirepass obbligatorio: la modifica lo rimuoverebbe lasciando '
           . "l'istanza senza autenticazione amministrativa");
    }

    my $caps = PVE::RedisManager::Caps::capabilities_for($inst->{version});
    my $result = PVE::RedisManager::Validate::validate_conf($new_text,
        version => $inst->{version}, boot_test => 0, binary => $inst->{binary});

    my $sdiff = PVE::RedisManager::Diff::structured_diff($old_conf, $new_conf);
    my $udiff = [ PVE::RedisManager::Diff::unified_diff(
        $old_text, $new_text, 'attuale (disco)', 'nuova (staged)') ];

    # mappa "nome => [old, new]" delle direttive cambiate
    my %changed;
    for my $c (@{ $sdiff->{changed} }) {
        $changed{ $c->{name} } = [ $c->{old}, $c->{new} ];
    }
    for my $c (@{ $sdiff->{added} })   { $changed{ $c->{name} } = [ undef, $c->{new} ] }
    for my $c (@{ $sdiff->{removed} }) { $changed{ $c->{name} } = [ $c->{old}, undef ] }

    # F-004: una modifica di maxmemory viene confrontata con MemoryMax
    # dell'unit systemd: oltre il limite e' ERRORE, sotto il margine 1.5x
    # e' WARNING.
    if (exists $changed{maxmemory}) {
        my $new_v = $changed{maxmemory}[1];
        if (defined $new_v && $new_v ne '' && $new_v ne '0') {
            my $mem = PVE::RedisManager::RedisConf::normalize_redis_value(
                'maxmemory', "$new_v");
            $mem = (defined $mem && $mem =~ /^-?\d+$/) ? int($mem) : 0;
            if ($mem > 0) {
                my $unit_limit =
                    PVE::RedisManager::Instances::unit_memory_limit($instance_name);
                if ($unit_limit && $mem > $unit_limit) {
                    push @{ $result->{errors} //= [] }, {
                        type => 'memory', directive => 'maxmemory',
                        message => "maxmemory $new_v supera il MemoryMax "
                                 . "dell'unit (" . int($unit_limit / 1024 ** 2)
                                 . 'M): il processo verrebbe OOM-killed',
                    };
                } elsif ($unit_limit && $mem * 1.5 > $unit_limit) {
                    push @{ $result->{warnings} //= [] }, {
                        type => 'memory', directive => 'maxmemory',
                        message => 'margine ridotto: MemoryMax ('
                                 . int($unit_limit / 1024 ** 2)
                                 . 'M) dovrebbe essere ~1.5x maxmemory',
                    };
                }
            }
        }
    }
    $result->{ok} = ($result->{errors} && @{ $result->{errors} }) ? 0 : 1;

    my $classify_input = { map { $_ => $changed{$_} } keys %changed };
    my $impact = PVE::RedisManager::Validate::classify_impact(
        $classify_input, $caps);

    my $change = {
        id       => 'c' . seq(),
        instance => $instance_name,
        kind     => 'config',
        actor    => $actor,
        comment  => $comment,
        profile  => $profile,
        old_text => $old_text,
        new_text => $new_text,
        diff_structured => $sdiff,
        diff_unified    => $udiff,
        impact   => $impact,
        validation => {
            ok       => $result->{ok} ? JSON::PP::true : JSON::PP::false,
            errors   => $result->{errors}   // [],
            warnings => $result->{warnings} // [],
            notes    => $result->{notes}    // [],
        },
        status  => 'staged',
        created => now(),
    };

    $store->{data}{changes} //= {};
    $store->{data}{changes}{ $change->{id} } = $change;
    _trim_changes($store);
    $store->save if $store->can('save');
    my $n = scalar(keys %changed);
    $store->log_event('info',
        "istanza '$instance_name': modifica $change->{id} in staging "
      . "($n direttive) da $actor") if $store->can('log_event');
    return $change;
}

sub get_change {
    my ($store, $cid) = @_;
    my $c = ($store->{data}{changes} // {})->{$cid};
    _err("modifica '$cid' non trovata") if !$c;
    return $c;
}

sub list_changes {
    my ($store, $instance_name) = @_;
    my @out;
    for my $c (values %{ $store->{data}{changes} // {} }) {
        next if $instance_name && ($c->{instance} // '') ne $instance_name;
        push @out, { map { $_ => $c->{$_} }
                     qw(id instance actor comment status created applied_at
                        impact validation) };
    }
    return [ sort { ($b->{created} // '') cmp ($a->{created} // '') } @out ];
}

# Elimina una modifica in staging. Solo le modifiche NON ancora applicate
# possono essere rimosse: una modifica applicata va prima annullata.
sub drop_change {
    my ($store, $cid) = @_;
    my $ch = $store->{data}{changes}{$cid};
    _err('modifica non trovata') if !$ch;
    _err('solo le modifiche in staging possono essere eliminate')
        if ($ch->{status} // '') ne 'staged';
    delete $store->{data}{changes}{$cid};
    $store->save();
    return 1;
}

sub _trim_changes {
    my ($store) = @_;
    my $ch = $store->{data}{changes} // {};
    return if scalar(keys %$ch) <= max_changes();
    my @sorted = sort { ($ch->{$b}{created} // '') cmp ($ch->{$a}{created} // '') }
                 keys %$ch;
    my %keep = map { $_ => $ch->{$_} } @sorted[ 0 .. max_changes() - 1 ];
    $store->{data}{changes} = \%keep;
    return 1;
}

# ---------------------------------------------------------------------------
# Retention della history su disco
# ---------------------------------------------------------------------------

sub _trim_history {
    my ($store, $instance_name) = @_;
    my $keep = $store->{data}{settings}{history_keep} // 50;
    $keep = ($keep =~ /^\d+$/) ? int($keep) : 50;
    $keep = 1 if $keep < 1;

    my $base = PVE::RedisManager::Paths::history_dir() . "/$instance_name";
    return 0 if !-d $base;

    opendir(my $dh, $base) or return 0;
    my @entries = grep { $_ ne '.' && $_ ne '..' } readdir($dh);
    closedir($dh);

    my @sorted = sort {
        (stat("$base/$b"))[9] <=> (stat("$base/$a"))[9]
    } @entries;

    my $removed = 0;
    for my $old (@sorted[ $keep .. $#sorted ]) {
        next if !defined $old;
        my $path = "$base/$old";
        File::Path::remove_tree($path, { error => \my $err });
        next if $err && @$err;
        $removed++;
        push @{ $store->{data}{logs} //= [] }, {
            ts => now(), level => 'info',
            message => "retention history: rimosso $path (history_keep=$keep)",
        };
    }
    if (@{ $store->{data}{logs} // [] } > 500) {
        my @l = @{ $store->{data}{logs} };
        $store->{data}{logs} = [ @l[ (scalar(@l) - 500) .. $#l ] ];
    }
    $store->save if $store->can('save');
    return $removed;
}

# ---------------------------------------------------------------------------
# Applicazione (MUTATIVA: protetta)
# ---------------------------------------------------------------------------

sub apply_change {
    my ($store, $cid, $allow_restart, $actor) = @_;
    PVE::RedisManager::Instances::_guard_mutation('apply_change');
    return _apply_change($store, $cid, $allow_restart, $actor);
}

sub _apply_change {
    my ($store, $cid, $allow_restart, $actor) = @_;
    $allow_restart = 0 if !defined $allow_restart;
    $actor //= 'admin';

    my $change = get_change($store, $cid);
    _err("modifica '$cid' non applicabile (stato: $change->{status})")
        if $change->{status} ne 'staged';
    if (!$change->{validation}{ok}) {
        _err('modifica non valida: correggere gli errori prima di applicare');
    }

    my $inst_name = $change->{instance};
    my $inst = PVE::RedisManager::Instances::get_instance($store, $inst_name);
    my $st = eval { PVE::RedisManager::Instances::status($store, $inst_name) };
    my $running = ($st && ($st->{active} // '') eq 'active') ? 1 : 0;

    my $impact = $change->{impact} // {};
    my $needs_restart = ($impact->{requires_restart} && $running) ? 1 : 0;
    if ($needs_restart && !$allow_restart) {
        my $n = scalar(@{ $impact->{restart} // [] });
        _err("la modifica richiede il riavvio di '$inst_name' ($n direttive "
           . "non applicabili a caldo). Confermare esplicitamente con "
           . "allow_restart=true.");
    }

    # A04: password ATTIVA catturata PRIMA di toccare il disco
    my $old_active_pw;
    if ($running) {
        my $cfg = eval { PVE::RedisManager::Instances::live_config($store, $inst_name) };
        $old_active_pw = $cfg ? $cfg->{requirepass} : undef;
    }

    # backup della configurazione corrente
    my $backup_dir = PVE::RedisManager::Paths::history_dir()
                   . "/$inst_name/backup-$cid";
    File::Path::make_path($backup_dir, { mode => 0750 });
    my $backup_conf = "$backup_dir/redis.conf";
    my $cur = _slurp($inst->{conf_path});
    _spew($backup_conf, defined $cur ? $cur : '');
    _spew("$backup_dir/meta.json", JSON::PP->new->canonical->pretty->encode({
        change => $cid, actor => $actor, created => $change->{created},
        applied_at => now(), comment => $change->{comment},
    }));

    my (@hot_applied, @hot_failed);
    my $restart_done = 0;

    my $ok = eval {
        # 1. scrittura della nuova configurazione
        _spew($inst->{conf_path}, $change->{new_text});
        _sync_default_acl($store, $inst, $change->{new_text});

        # 2. applicazione a caldo
        if ($running) {
            my ($a, $f) = _hot_apply($store, $inst, $change->{old_text},
                                     $change->{new_text}, $old_active_pw);
            @hot_applied = @$a;
            @hot_failed  = @$f;
            if (@hot_failed) {
                _err('applicazione a caldo parziale: ' . join('; ', @hot_failed));
            }
        }

        # 3. riavvio se necessario
        if ($running && $needs_restart) {
            my ($rc, undef, $err) = PVE::RedisManager::Instances::_capture(
                'systemctl', 'restart',
                PVE::RedisManager::Instances::unit_name($inst_name));
            _err('riavvio fallito: ' . ($err // '')) if $rc != 0;
            $restart_done = 1;
            PVE::RedisManager::Instances::wait_ready($store, $inst);
        }

        # 4. verifica del servizio
        my $verification;
        if ($running) {
            my $info = PVE::RedisManager::Instances::live_info($store, $inst_name);
            _err('verifica post-applicazione fallita: istanza non risponde')
                if !$info;
            $verification = {
                ping           => 'PONG',
                redis_version  => $info->{redis_version},
                uptime_seconds => $info->{uptime_seconds},
            };
        } else {
            $verification = {
                note => 'istanza non attiva: configurazione scritta su disco' };
        }

        $change->{status}        = 'applied';
        $change->{applied_at}    = now();
        $change->{applied_by}    = $actor;
        $change->{hot_applied}   = \@hot_applied;
        $change->{restart_done}  = $restart_done ? JSON::PP::true : JSON::PP::false;
        $change->{backup_dir}    = $backup_dir;
        $change->{verification}  = $verification;

        # il profilo dichiarato diventa quello richiesto SOLO dopo il successo
        if (defined $change->{profile} && $change->{profile} ne ''
            && $store->{data}{instances}{$inst_name}) {
            $store->{data}{instances}{$inst_name}{profile} = $change->{profile};
        }
        $store->save if $store->can('save');
        $store->log_event('info',
            "istanza '$inst_name': modifica $cid applicata "
          . "(restart=$restart_done)") if $store->can('log_event');
        1;
    };

    if (!$ok) {
        my $e = $@;
        # rollback automatico della configurazione su disco
        my $back = _slurp($backup_conf);
        _spew($inst->{conf_path}, defined $back ? $back : '');
        eval { _sync_default_acl($store, $inst, $change->{old_text}) };
        if ($running) {
            eval {
                PVE::RedisManager::Instances::_capture(
                    'systemctl', 'restart',
                    PVE::RedisManager::Instances::unit_name($inst_name));
                PVE::RedisManager::Instances::wait_ready($store, $inst);
            };
        }
        $change->{status} = 'failed';
        $change->{error}  = $e;
        $store->save if $store->can('save');
        $store->log_event('error',
            "istanza '$inst_name': applicazione $cid fallita e ripristinata: $e")
            if $store->can('log_event');
        $e =~ s/\s+$//;
        _err("applicazione fallita, configurazione ripristinata: $e");
    }

    _trim_history($store, $inst_name);
    return $change;
}

sub rollback_change {
    my ($store, $cid, $allow_restart, $actor) = @_;
    PVE::RedisManager::Instances::_guard_mutation('rollback_change');
    return _rollback_change($store, $cid, $allow_restart, $actor);
}

sub _rollback_change {
    my ($store, $cid, $allow_restart, $actor) = @_;
    $allow_restart = 1 if !defined $allow_restart;
    $actor //= 'admin';

    my $change = get_change($store, $cid);
    if ($change->{status} ne 'applied' && $change->{status} ne 'failed') {
        _err("modifica '$cid' non applicata: rollback non disponibile");
    }
    my $inst_name = $change->{instance};
    my $inst = PVE::RedisManager::Instances::get_instance($store, $inst_name);
    my $st = eval { PVE::RedisManager::Instances::status($store, $inst_name) };
    my $running = ($st && ($st->{active} // '') eq 'active') ? 1 : 0;

    my $active_pw;
    if ($running) {
        my $cfg = eval { PVE::RedisManager::Instances::live_config($store, $inst_name) };
        $active_pw = $cfg ? $cfg->{requirepass} : undef;
    }

    _spew($inst->{conf_path}, $change->{old_text});
    _sync_default_acl($store, $inst, $change->{old_text});

    if ($running) {
        my ($applied, $failed) = _hot_apply($store, $inst, $change->{new_text},
                                            $change->{old_text}, $active_pw);
        if (($failed && @$failed) || _needs_restart($store, $inst, $change->{old_text})) {
            PVE::RedisManager::Instances::_capture(
                'systemctl', 'restart',
                PVE::RedisManager::Instances::unit_name($inst_name));
            PVE::RedisManager::Instances::wait_ready($store, $inst);
        }
        my $info = PVE::RedisManager::Instances::live_info($store, $inst_name);
        _err('rollback eseguito ma istanza non risponde') if !$info;
    }

    $change->{status}          = 'rolled_back';
    $change->{rolled_back_at}  = now();
    $change->{rolled_back_by}  = $actor;
    $store->save if $store->can('save');
    $store->log_event('warning',
        "istanza '$inst_name': modifica $cid annullata (rollback)")
        if $store->can('log_event');
    return $change;
}

# Mantiene l'utente default ACL coerente con requirepass (disco + store).
sub _sync_default_acl {
    my ($store, $inst, $conf_text) = @_;
    my $conf = PVE::RedisManager::RedisConf->new(text => $conf_text);
    my $pw = $conf->get('requirepass');
    if (!defined $pw || (ref $pw ? 0 : $pw eq '')) {
        _err('requirepass obbligatorio: la modifica lo rimuoverebbe lasciando '
           . "l'istanza senza autenticazione amministrativa");
    }
    my $hash = PVE::RedisManager::Acl::acl_hash(ref $pw ? "$pw" : $pw);
    $store->{data}{instances}{ $inst->{name} }{default_password_hash} = $hash;
    $store->save if $store->can('save');
    PVE::RedisManager::Acl::write_acl_file($store, $inst->{name});
    return 1;
}

# Applica a caldo le direttive cambiate (CONFIG SET). requirepass per ultima.
sub _hot_apply {
    my ($store, $inst, $old_text, $new_text, $old_password) = @_;
    my $old_conf = PVE::RedisManager::RedisConf->new(text => $old_text);
    my $new_conf = PVE::RedisManager::RedisConf->new(text => $new_text);

    my $caps = PVE::RedisManager::Caps::capabilities_for($inst->{version});
    my %known = $caps ? %{ $caps->{directives} } : ();

    my $pw = $old_password;
    $pw = PVE::RedisManager::Instances::instance_password($inst)
        if !defined $pw;

    my (@applied, @failed);

    my $cli_set = sub {
        my ($name, $value, $password) = @_;
        my %env = (REDISCLI_AUTH => (defined $password ? $password : undef));
        my ($rc, $out, $err) = PVE::RedisManager::Instances::_capture(
            'redis-cli', '-p', int($inst->{port}),
            'CONFIG', 'SET', $name, $value,
            { env => \%env, timeout => 10 });
        my $o = defined $out ? $out : '';
        $o =~ s/^\s+//; $o =~ s/\s+$//;
        my $ok = ($rc == 0 && $o eq 'OK') ? 1 : 0;
        my $msg = (defined $err ? $err : '') . $o;
        $msg =~ s/^\s+//; $msg =~ s/\s+$//;
        return ($ok, $msg);
    };

    # direttive da applicare a caldo (requirepass esclusa: gestita dopo)
    my %names = map { $_ => 1 }
        (@{ $old_conf->names() }, @{ $new_conf->names() });
    my @pairs;
    for my $name (sort keys %names) {
        next if !$known{$name};
        next if $name eq 'aclfile';
        my $old_v = $old_conf->get($name);
        my $new_v = $new_conf->get($name);
        # confronto come stringhe: arrayref e scalari non devono coincidere
        my $same = (ref $old_v || ref $new_v)
            ? (JSON::PP->new->canonical->encode($old_v // '')
               eq JSON::PP->new->canonical->encode($new_v // ''))
            : (defined $old_v && defined $new_v && "$old_v" eq "$new_v")
              || (!defined $old_v && !defined $new_v);
        next if $same;

        if (!defined $new_v) {   # direttiva rimossa: ripristina il default
            my $d = $known{$name}{default};
            $new_v = defined $d ? $d : '';
        }
        my $meta = $known{$name};
        next if !$meta->{hot};
        next if PVE::RedisManager::Directives::restart_recommended($name);
        next if $name eq 'requirepass';
        push @pairs, [ $name, (ref $new_v ? "$new_v" : $new_v) ];
    }

    for my $p (@pairs) {
        my ($ok, $err) = $cli_set->($p->[0], $p->[1], $pw);
        if ($ok) {
            push @applied, { name => $p->[0], value => $p->[1] };
        } else {
            push @failed, "$p->[0]=$p->[1]: $err";
        }
    }

    # requirepass: si applica con la password ATTIVA, poi si riallinea l'ACL
    my $old_pw = $old_conf->get('requirepass');
    my $new_pw = $new_conf->get('requirepass');
    my $changed_pw = (ref $old_pw || ref $new_pw)
        ? 1 : (defined $new_pw && (!defined $old_pw || "$old_pw" ne "$new_pw"));
    if ($changed_pw && defined $new_pw && "$new_pw" ne '') {
        my ($ok, $err) = $cli_set->('requirepass', "$new_pw", $pw);
        if ($ok) {
            push @applied, { name => 'requirepass', value => '***' };
            PVE::RedisManager::Acl::write_acl_file($store, $inst->{name});
            my %env = (REDISCLI_AUTH => "$new_pw");
            my ($rc, $out, $e2) = PVE::RedisManager::Instances::_capture(
                'redis-cli', '-p', int($inst->{port}), 'ACL', 'LOAD',
                { env => \%env, timeout => 10 });
            if ($rc != 0) {
                my $m = defined $e2 ? $e2 : '';
                $m = $out if $m eq '';
                $m =~ s/^\s+//; $m =~ s/\s+$//;
                push @failed, "requirepass (ACL LOAD): $m";
            }
        } else {
            push @failed, "requirepass=$err";
        }
    }

    return (\@applied, \@failed);
}

# La modifica richiede un riavvio? Confronta con la configurazione ATTIVA.
sub _needs_restart {
    my ($store, $inst, $target_text) = @_;
    my $old_eff = eval {
        PVE::RedisManager::Instances::live_config($store, $inst->{name})
    } // {};
    my $new_conf = PVE::RedisManager::RedisConf->new(text => $target_text);
    my $caps = PVE::RedisManager::Caps::capabilities_for($inst->{version});
    my %known = $caps ? %{ $caps->{directives} } : ();

    for my $name (@{ $new_conf->names() }) {
        return 1 if !$known{$name};
        my $meta = $known{$name};
        if (!$meta->{hot}
            || PVE::RedisManager::Directives::restart_recommended($name)) {
            my $new_v = $new_conf->get($name);
            my $cur = $old_eff->{$name};
            my $same = (ref $new_v || ref $cur)
                ? 0 : ((defined $new_v && defined $cur && "$new_v" eq "$cur")
                       || (!defined $new_v && !defined $cur));
            return 1 if !$same;
        }
    }
    return 0;
}

# Storico versioni config su disco + modifiche applicate.
sub history_list {
    my ($store, $instance_name, $limit) = @_;
    $limit = 50 if !defined $limit;
    my @out;
    my $base = PVE::RedisManager::Paths::history_dir();
    return \@out if !-d $base;

    opendir(my $dh, $base) or return \@out;
    my @insts = sort grep { $_ ne '.' && $_ ne '..' } readdir($dh);
    closedir($dh);

    for my $in (@insts) {
        next if $instance_name && $in ne $instance_name;
        my $d = "$base/$in";
        next if !-d $d;
        opendir(my $ih, $d) or next;
        my @entries = sort { $b cmp $a } grep { $_ ne '.' && $_ ne '..' } readdir($ih);
        closedir($ih);

        my $n = 0;
        for my $entry (@entries) {
            last if $n >= $limit;
            $n++;
            my $meta = {};
            my $mp = "$d/$entry/meta.json";
            if (-f $mp) {
                my $t = _slurp($mp);
                if (defined $t) {
                    my $d2 = eval { JSON::PP->new->decode($t) };
                    $meta = $d2 if $d2 && ref $d2 eq 'HASH';
                }
            }
            push @out, { instance => $in, entry => $entry, meta => $meta };
        }
    }
    return \@out;
}

1;
