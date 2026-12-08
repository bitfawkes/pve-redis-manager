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

use PVE::RedisManager::Instances;

sub cache_seconds { return 300 }

my $CACHE = { ts => 0, data => undef };

sub reset_cache { $CACHE = { ts => 0, data => undef } }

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

    my $update_available;
    if (defined $installed && defined $candidate
        && $installed ne '' && $candidate ne '') {
        my $dpkg = PVE::RedisManager::Instances::_which('dpkg');
        if (defined $dpkg) {
            my ($rc) = PVE::RedisManager::Instances::_capture(
                $dpkg, '--compare-versions', $candidate, 'gt', $installed,
                { timeout => 10 });
            $update_available = $rc == 0 ? 1 : 0;
        }
    }

    my $data = {
        package          => $pkg,
        installed        => $installed,
        candidate        => $candidate,
        update_available => $update_available,
    };
    $CACHE->{ts}   = Time::HiRes::time();
    $CACHE->{data} = $data;
    return $data;
}

1;
