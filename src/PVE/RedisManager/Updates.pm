package PVE::RedisManager::Updates;
# Stato aggiornamenti dei pacchetti Redis (apt).
#
# Confronta la versione installata di redis-server con quella candidata da apt
# per sapere se c'e' un aggiornamento disponibile. Il risultato viene
# memorizzato per qualche minuto: apt-cache policy e' lento e la UI chiama
# questa funzione ad ogni refresh del riepilogo.
#
# Parita' funzionale con prm/updates.py. Tutte le letture sono di sola lettura
# (dpkg-query, apt-cache policy, dpkg --compare-versions): nessun pacchetto
# viene installato o modificato.

use strict;
use warnings;
use Time::HiRes ();
use JSON ();

use PVE::RedisManager::Instances;

sub cache_seconds { return 300 }

my $CACHE = { ts => 0, data => undef };

sub reset_cache { $CACHE = { ts => 0, data => undef } }

# Riconosce una versione Debian plausibile: [epoch:]upstream[-revision].
# dpkg accetta quasi tutto emettendo solo un warning, quindi il filtro deve
# essere esplicito: una versione deve iniziare con una cifra (eventualmente
# dopo "epoch:") e contenere solo caratteri ammessi da Debian policy.
sub valid_version {
    my ($v) = @_;
    return 0 if !defined $v || $v eq '';
    return 0 if length($v) > 200;
    # epoch opzionale
    return 0 if $v !~ m{\A(?:\d+:)?[0-9][A-Za-z0-9.+~:-]*\z};
    return 0 if $v =~ /[^A-Za-z0-9.+~:-]/;
    return 1;
}

# Esegue un comando e restituisce stdout se l'exit code e' 0, altrimenti undef.
sub _run {
    my ($args, $timeout) = @_;
    $timeout = 15 if !defined $timeout;
    return undef if ref $args ne 'ARRAY' || !@$args;
    my $bin = PVE::RedisManager::Instances::_which($args->[0]);
    return undef if !defined $bin;
    my ($rc, $out) = PVE::RedisManager::Instances::_capture(
        $bin, @$args[ 1 .. $#$args ], { timeout => $timeout });
    return undef if $rc != 0;
    return $out;
}

sub installed_version {
    my ($pkg) = @_;
    my $out = _run([ 'dpkg-query', '-W', '-f=${Version}', $pkg ], 10);
    return undef if !defined $out;
    $out =~ s/^\s+//;
    $out =~ s/\s+$//;
    return $out eq '' ? undef : $out;
}

sub candidate_version {
    my ($pkg) = @_;
    my $out = _run([ 'apt-cache', 'policy', $pkg ], 20);
    return undef if !defined $out;
    for my $line (split(/\n/, $out)) {
        my $l = $line;
        $l =~ s/^\s+//;
        next if index($l, 'Candidate:') != 0;
        my $v = substr($l, index($l, ':') + 1);
        $v =~ s/^\s+//;
        $v =~ s/\s+$//;
        return $v;
    }
    return undef;
}

# Ritorna versione installata/candidata e update_available.
#   update_available: 1 = candidata piu' nuova, 0 = aggiornata,
#                     undef = non determinabile.
sub redis_status {
    my ($force) = @_;

    if (!$force && defined $CACHE->{data}
        && Time::HiRes::time() - $CACHE->{ts} < cache_seconds()) {
        return $CACHE->{data};
    }

    my $pkg = 'redis-server';
    my $installed = installed_version($pkg);
    my $candidate = candidate_version($pkg);

    # update_available e' un BOOLEANO JSON (JSON::true / JSON::false), non 0/1:
    # il frontend confronta con === false / === true, e il numero 0 non supera
    # nessuno dei due test, facendo cadere la UI sul ramo "sconosciuto".
    # state riassume l'esito in una stringa stabile pensata per la UI.
    my $update_available;
    my $state;
    my $reason;
    if (!defined $installed || $installed eq '') {
        # redis-server non installato (o dpkg-query non risponde)
        $state  = 'not_installed';
        $reason = 'redis-server non installato';
    } elsif (!defined $candidate || $candidate eq '' ||
             $candidate eq '(none)') {
        # apt non espone una versione candidata: repository non raggiungibili
        # o pacchetto non presente in alcun repo. NON e' "aggiornato".
        $state  = 'unknown';
        $reason = 'nessuna versione candidata da apt (repository non raggiungibili?)';
    } else {
        my $dpkg = PVE::RedisManager::Instances::_which('dpkg');
        if (!defined $dpkg) {
            $state  = 'unknown';
            $reason = 'dpkg non disponibile';
        } elsif (!valid_version($installed) || !valid_version($candidate)) {
            # dpkg --compare-versions NON segnala le versioni malformate con
            # un exit code diverso: emette un warning su stderr e prosegue,
            # restituendo 0 o 1 come se il confronto fosse valido. Senza un
            # controllo esplicito una versione spazzatura farebbe apparire il
            # sistema "aggiornato" (o "da aggiornare") in modo arbitrario.
            $state  = 'unknown';
            $reason = 'versioni non confrontabili';
        } else {
            my ($rc, undef, $err) = PVE::RedisManager::Instances::_capture(
                $dpkg, '--compare-versions', $candidate, 'gt', $installed,
                { timeout => 10 });
            if ($rc == 0) {
                $update_available = JSON::true;
                $state            = 'update_available';
            } elsif ($rc == 1) {
                # exit 1 = confronto valido, candidata NON piu' nuova
                $update_available = JSON::false;
                $state            = 'up_to_date';
            } else {
                # exit >1 = errore dpkg (argomenti non validi, fork fallito)
                $state  = 'unknown';
                $reason = 'versioni non confrontabili';
                my $e = defined $err ? $err : '';
                $e =~ s/\s+/ /g;
                $e =~ s/^\s+//;
                $e =~ s/\s+$//;
                $reason .= " ($e)" if $e ne '';
            }
        }
    }

    my $data = {
        package          => $pkg,
        installed        => $installed,
        candidate        => $candidate,
        update_available => $update_available,
        state            => $state,
        reason           => $reason,
    };
    $CACHE->{ts}   = Time::HiRes::time();
    $CACHE->{data} = $data;
    return $data;
}

1;
