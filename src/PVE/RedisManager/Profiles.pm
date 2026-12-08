package PVE::RedisManager::Profiles;
# Profili Redis personalizzabili: modelli iniziali, non configurazioni
# obbligatorie.
#
# Ogni profilo e' un insieme di direttive con metadati. L'applicazione usa un
# merge: non si cancellano mai direttive non in conflitto e non si toccano le
# personalizzazioni dell'amministratore.
#
# Parita' funzionale con prm/profiles.py. I dati dei profili built-in stanno
# in Profiles/Data.pm, generato dal riferimento Python per non introdurre
# differenze di trascrizione.

use strict;
use warnings;
use utf8;
use JSON::PP ();

use PVE::RedisManager::Profiles::Data;
use PVE::RedisManager::RedisConf;
use PVE::RedisManager::Diff;

# ---------------------------------------------------------------------------
# Dati
# ---------------------------------------------------------------------------

sub profile_categories { return [ @PVE::RedisManager::Profiles::Data::PROFILE_CATEGORIES ] }

sub builtin_profiles {
    my %copy;
    for my $pid (@PVE::RedisManager::Profiles::Data::BUILTIN_ORDER) {
        my $p = $PVE::RedisManager::Profiles::Data::BUILTIN_PROFILES{$pid};
        my ($dirs, $order) = pairs_to_directives($p->{directives});
        $copy{$pid} = {
            name        => $p->{name},
            category    => $p->{category},
            description => $p->{description},
            directives  => $dirs,
            _order      => $order,
        };
    }
    return \%copy;
}

# Invarianti di persistenza verificati sul runtime: (direttiva, valore,
# valore atteso di aof_enabled).
sub persistence_invariants {
    return ( [ 'appendonly', 'yes', 1 ], [ 'appendonly', 'no', 0 ] );
}

sub now {
    my @t = localtime();
    return sprintf('%04d-%02d-%02dT%02d:%02d:%02d',
                   $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]);
}

sub _err { die "$_[0]\n" }

# ---------------------------------------------------------------
# Direttive: rappresentazione ordinata
# ---------------------------------------------------------------
# In Python le direttive sono un dict e l'ORDINE di inserimento e' osservabile
# (determina l'ordine dei conflitti e delle righe aggiunte al file). In Perl
# un hash non conserva l'ordine, quindi ogni profilo porta con se' la lista
# ordinata delle chiavi in _order, esclusa dalla serializzazione JSON.

sub directives_to_pairs {
    my ($dirs) = @_;
    my @pairs;
    if (ref $dirs eq 'ARRAY') {
        for my $p (@$dirs) {
            push @pairs, [ $p->[0], $p->[1] ] if ref $p eq 'ARRAY';
        }
    } elsif (ref $dirs eq 'HASH') {
        push @pairs, [ $_, $dirs->{$_} ] for sort keys %$dirs;
    }
    return \@pairs;
}

sub pairs_to_directives {
    my ($pairs) = @_;
    my (%h, @order);
    for my $p (@$pairs) {
        $h{ $p->[0] } = $p->[1];
        push @order, $p->[0];
    }
    return (\%h, \@order);
}

# ---------------------------------------------------------------
# Radice del profilo / slug
# ---------------------------------------------------------------

# Come _slug in Python: ogni carattere non alfanumerico diventa '-', gli
# estremi vengono ripuliti. Se resta vuoto si usa 'profilo'.
sub slug {
    my ($s) = @_;
    $s = '' if !defined $s;

    # str.isalnum() considera alfanumeriche anche le lettere accentate: si
    # lavora quindi su caratteri Unicode. Una stringa di byte verrebbe
    # spezzata a meta' (ogni byte accentato e' un carattere non alfanumerico)
    # e produrrebbe trattini spuri.
    my $utf8;
    if (utf8::is_utf8($s)) {
        $utf8 = lc $s;
    } else {
        $utf8 = $s;
        my $copy = $s;
        if (utf8::decode($copy)) { $utf8 = lc $copy }
    }

    my $out = '';
    for my $ch (split(//, $utf8)) {
        if ($ch =~ /^[a-z0-9]$/ || $ch =~ /^\p{L}$/ || $ch =~ /^\p{N}$/) {
            $out .= $ch;
        } else {
            $out .= '-';
        }
    }
    $out =~ s/^-+//;
    $out =~ s/-+$//;
    return $out eq '' ? 'profilo' : $out;
}

# ---------------------------------------------------------------
# Seed e lettura
# ---------------------------------------------------------------

# Inserisce i profili built-in mancanti. Non sovrascrive quelli esistenti:
# l'amministratore puo' averli modificati.
sub seed_builtins {
    my ($store) = @_;
    $store->{data}{profiles} //= {};
    my $seeded = 0;
    my $builtin = builtin_profiles();
    for my $pid (sort keys %$builtin) {
        next if exists $store->{data}{profiles}{$pid};
        my $p = $builtin->{$pid};
        $store->{data}{profiles}{$pid} = {
            id          => $pid,
            name        => $p->{name},
            category    => $p->{category},
            description => $p->{description},
            directives  => { %{ $p->{directives} } },
            _order      => [ @{ $p->{_order} } ],
            builtin     => 1,
            created     => now(),
        };
        $seeded = 1;
    }
    $store->save if $seeded && $store->can('save');
    return $seeded;
}

# Elenco ordinato per id.
sub list_profiles {
    my ($store) = @_;
    seed_builtins($store);
    my $p = $store->{data}{profiles} // {};
    return { map { $_ => $p->{$_} } sort keys %$p };
}

sub get_profile {
    my ($store, $pid) = @_;
    my $profs = list_profiles($store);
    _err("profilo '$pid' non trovato") if !exists $profs->{$pid};
    return $profs->{$pid};
}

# ---------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------

sub create_profile {
    my ($store, $spec) = @_;
    my $profs = list_profiles($store);
    my $pid = $spec->{id};
    $pid = slug($spec->{name}) if !defined $pid || $pid eq '';
    _err("profilo '$pid' gia' esistente") if exists $profs->{$pid};

    # directives puo' arrivare come hash oppure come lista di coppie
    # (necessario per conservare l'ordine, come il dict Python).
    my ($dirs, $order) = pairs_to_directives(
        directives_to_pairs($spec->{directives}));

    my $prof = {
        id          => $pid,
        name        => $spec->{name},
        category    => (defined $spec->{category} ? $spec->{category} : 'custom'),
        description => (defined $spec->{description} ? $spec->{description} : ''),
        directives  => $dirs,
        _order      => $order,
        builtin     => 0,
        created     => now(),
    };
    $store->{data}{profiles}{$pid} = $prof;
    $store->save if $store->can('save');
    $store->log_event('info', "profilo '$pid' creato")
        if $store->can('log_event');
    return $prof;
}

sub update_profile {
    my ($store, $pid, $spec) = @_;
    my $profs = list_profiles($store);
    _err("profilo '$pid' non trovato") if !exists $profs->{$pid};
    my $prof = $profs->{$pid};

    for my $k (qw(name category description)) {
        $prof->{$k} = $spec->{$k}
            if exists $spec->{$k} && defined $spec->{$k};
    }
    if (exists $spec->{directives} && defined $spec->{directives}) {
        _err('directives non valide') if ref $spec->{directives} ne 'HASH';
        # merge: le direttive non incluse nel patch restano
        $prof->{directives}{$_} = $spec->{directives}{$_}
            for keys %{ $spec->{directives} };
    }
    if (exists $spec->{remove_directives} && ref $spec->{remove_directives} eq 'ARRAY') {
        delete $prof->{directives}{$_} for @{ $spec->{remove_directives} };
    }
    $store->save if $store->can('save');
    $store->log_event('info', "profilo '$pid' aggiornato")
        if $store->can('log_event');
    return $prof;
}

sub delete_profile {
    my ($store, $pid) = @_;
    _err("profilo '$pid' non trovato")
        if !exists $store->{data}{profiles}{$pid};
    delete $store->{data}{profiles}{$pid};
    $store->save if $store->can('save');
    $store->log_event('warning', "profilo '$pid' rimosso")
        if $store->can('log_event');
    return 1;
}

# Copia profonda via JSON: evita di condividere strutture con l'originale.
sub _deep_copy {
    my ($v) = @_;
    return JSON::PP->new->decode(JSON::PP->new->canonical->encode($v));
}

sub duplicate_profile {
    my ($store, $pid, $new_name) = @_;
    _err("profilo '$pid' non trovato")
        if !exists $store->{data}{profiles}{$pid};
    my $prof = $store->{data}{profiles}{$pid};

    my $base = (defined $new_name && $new_name ne '')
               ? $new_name : "$prof->{name} (copia)";
    my $npid = slug($base);
    my $i = 2;
    while (exists $store->{data}{profiles}{$npid}) {
        $npid = slug($base) . "-$i";
        $i++;
    }
    my $new = _deep_copy($prof);
    $new->{id}      = $npid;
    $new->{name}    = (defined $new_name && $new_name ne '') ? $new_name : $base;
    $new->{builtin} = 0;
    $new->{created} = now();
    $store->{data}{profiles}{$npid} = $new;
    $store->save if $store->can('save');
    return $new;
}

sub export_profile {
    my ($store, $pid) = @_;
    my $prof = get_profile($store, $pid);
    return JSON::PP->new->canonical->pretty->encode($prof);
}

sub import_profile {
    my ($store, $text) = @_;
    my $prof = eval { JSON::PP->new->decode($text) };
    _err("formato profilo non valido (JSON non leggibile)") if !$prof;
    _err('formato profilo non valido (attesi id e directives)')
        if ref $prof ne 'HASH' || !exists $prof->{id} || !exists $prof->{directives};

    my $pid = $prof->{id};
    $prof->{builtin} = 0;
    $prof->{created} = now();
    if (exists $store->{data}{profiles}{$pid}) {
        _err("profilo '$pid' gia' esistente: duplicare o rinominare prima dell'import");
    }
    $store->{data}{profiles}{$pid} = $prof;
    $store->save if $store->can('save');
    return $prof;
}

sub compare_profiles {
    my ($store, $a, $b) = @_;
    my $pa = get_profile($store, $a);
    my $pb = get_profile($store, $b);

    my %names = map { $_ => 1 }
                (keys %{ $pa->{directives} }, keys %{ $pb->{directives} });

    my (@added, @removed, @changed, @unchanged);
    for my $n (sort keys %names) {
        my $in_a = exists $pa->{directives}{$n};
        my $in_b = exists $pb->{directives}{$n};
        my $va = $pa->{directives}{$n};
        my $vb = $pb->{directives}{$n};

        if (!$in_b) {
            push @removed, { name => $n, a => $va };
        } elsif (!$in_a) {
            push @added, { name => $n, b => $vb };
        } elsif ("$va" ne "$vb") {
            push @changed, { name => $n, a => $va, b => $vb };
        } else {
            push @unchanged, { name => $n, value => $va };
        }
    }
    return {
        added     => \@added,
        removed   => \@removed,
        changed   => \@changed,
        unchanged => \@unchanged,
    };
}

# ---------------------------------------------------------------
# Applicazione
# ---------------------------------------------------------------

# Applica un profilo a un testo di configurazione.
# mode: 'conflict'  non sovrascrive valori diversi gia' presenti (default)
#       'overwrite' il profilo vince
#       'skip'      vince la configurazione attuale
# Restituisce (nuovo_testo, conflitti).
sub apply_profile_to_text {
    my ($conf_text, $pid_or_profile, $mode) = @_;
    $mode = 'conflict' if !defined $mode;

    my $prof;
    if (ref $pid_or_profile eq 'HASH') {
        $prof = $pid_or_profile;
    } else {
        # Il profilo va risolto dallo store: e' il chiamante a fornirlo
        # quando non ha accesso al datastore.
        _err('apply_profile_to_text richiede un profilo risolto o uno store');
    }

    my $conf = PVE::RedisManager::RedisConf->new(text => $conf_text);
    my @conflicts;

    # L'ordine di iterazione determina l'ordine dei conflitti e delle righe
    # aggiunte: va usato quello del profilo, non un sort.
    my @names = @{ $prof->{_order} // [ sort keys %{ $prof->{directives} } ] };
    for my $name (@names) {
        next if !exists $prof->{directives}{$name};
        my $value = $prof->{directives}{$name};
        my $current = $conf->get($name);
        my $value_str = defined $value ? "$value" : '';
        # A05: valore vuoto esplicito (es. 'save' senza snapshot) va scritto
        # come "" quotato, valido sia nel file sia per CONFIG SET.
        $value_str = '""' if $value_str eq '';

        if (!defined $current) {
            $conf->set($name, $value_str);
        } elsif ("$current" ne $value_str && "$current" ne '') {
            push @conflicts, { name => $name, current => $current,
                               profile => $value };
            $conf->set($name, $value_str) if $mode eq 'overwrite';
        } elsif ("$current" eq '' && $value_str ne '""' && $mode eq 'overwrite') {
            $conf->set($name, $value_str);
        }
    }
    return ($conf->text(), \@conflicts);
}

# Applica un profilo all'istanza (solo su disco). L'applicazione al runtime
# passa dal change management: qui non si tocca nessun servizio.
sub apply_profile {
    my ($store, $instance_name, $pid, $mode) = @_;
    $mode = 'conflict' if !defined $mode;
    _err("modalita' '$mode' non valida (conflict|overwrite|skip)")
        if $mode ne 'conflict' && $mode ne 'overwrite' && $mode ne 'skip';

    require PVE::RedisManager::Instances;
    my $inst = PVE::RedisManager::Instances::get_instance($store, $instance_name);

    my $text = '';
    if (open(my $fh, '<', $inst->{conf_path})) {
        local $/ = undef;
        $text = <$fh> // '';
        close($fh);
    } else {
        _err("impossibile leggere $inst->{conf_path}: $!");
    }

    my $prof = get_profile($store, $pid);
    my ($new_text, $conflicts) = apply_profile_to_text($text, $prof, $mode);
    my @diff = PVE::RedisManager::Diff::unified_diff(
        $text, $new_text, 'attuale', "profilo $pid");

    return {
        new_text   => $new_text,
        conflicts  => $conflicts,
        diff       => \@diff,
        profile    => { id => $pid, name => $prof->{name} },
        overwritten => ($mode eq 'overwrite' && scalar(@$conflicts) > 0) ? 1 : 0,
    };
}

# ---------------------------------------------------------------
# Conformita'
# ---------------------------------------------------------------

# Confronta profilo dichiarato, configurazione su disco e runtime.
sub check_profile_conformance {
    my ($store, $instance_name) = @_;
    require PVE::RedisManager::Instances;
    my $inst = PVE::RedisManager::Instances::get_instance($store, $instance_name);

    my $pid = $inst->{profile};
    if (!defined $pid || $pid eq '') {
        return { instance => $instance_name, profile => undef,
                 status => 'none', checks => [], mismatches => [] };
    }
    my $prof = get_profile($store, $pid);

    my $st = eval { PVE::RedisManager::Instances::status($store, $instance_name) };
    my $running = ($st && ($st->{active} // '') eq 'active') ? 1 : 0;
    my $active;
    if ($running) {
        $active = eval { PVE::RedisManager::Instances::live_config($store, $instance_name) };
    }

    my $disk_text = '';
    if (open(my $fh, '<', $inst->{conf_path})) {
        local $/ = undef;
        $disk_text = <$fh> // '';
        close($fh);
    }
    my $disk = PVE::RedisManager::RedisConf->new(text => $disk_text);

    my (@checks, @mismatches);
    for my $name (sort keys %{ $prof->{directives} }) {
        my $raw = $prof->{directives}{$name};
        my $expected = PVE::RedisManager::RedisConf::normalize_redis_value(
            $name, defined $raw ? "$raw" : '');
        my $disk_v = $disk->get($name);
        my $disk_n = defined $disk_v
                     ? PVE::RedisManager::RedisConf::normalize_redis_value($name, $disk_v)
                     : undef;
        my $act_n;
        if ($active && defined $active->{$name}) {
            $act_n = PVE::RedisManager::RedisConf::normalize_redis_value(
                $name, $active->{$name});
        }

        my $ok = (defined $disk_n && defined $expected)
                 ? ("$disk_n" eq "$expected") : 0;
        if ($running && defined $act_n) {
            $ok = $ok && ("$act_n" eq "$expected");
        }
        push @checks, { name => $name, expected => $expected,
                        disk => $disk_n, active => $act_n,
                        ok => $ok ? JSON::PP::true : JSON::PP::false };
        if (!$ok) {
            my $msg = "profilo '$pid' richiede $name="
                    . (defined $raw ? $raw : '') . ': disco='
                    . (defined $disk_n ? $disk_n : 'undef');
            $msg .= ', attivo=' . $act_n if defined $act_n;
            push @mismatches, { name => $name, expected => $expected,
                                disk => $disk_n, active => $act_n,
                                message => $msg };
        }
    }

    # Invarianti di persistenza sul runtime (AOF reale).
    if ($running && $active) {
        my $info = eval { PVE::RedisManager::Instances::live_info($store, $instance_name) } || {};
        for my $inv (persistence_invariants()) {
            my ($dname, $dval, $want) = @$inv;
            my $pv = $prof->{directives}{$dname};
            next if !defined $pv;
            next if lc("$pv") ne $dval;
            my $aof = (defined $info->{aof_enabled} && $info->{aof_enabled} =~ /^-?\d+$/)
                      ? int($info->{aof_enabled}) : 0;
            if ($aof != $want) {
                push @mismatches, {
                    name => 'aof_enabled', expected => $want, active => $aof,
                    message => "profilo '$pid' richiede $dname=$dval "
                             . "ma aof_enabled=$aof",
                };
            }
        }
    }

    return {
        instance     => $instance_name,
        profile      => $pid,
        profile_name => (defined $prof->{name} ? $prof->{name} : $pid),
        status       => @mismatches ? 'drift' : 'conforme',
        checks       => \@checks,
        mismatches   => \@mismatches,
    };
}

1;
