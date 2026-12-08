# Helper condiviso: carica PVE::API2::Redis dal repository e raccoglie le
# route registrate (path, metodo, nome, permesso richiesto).
#
# Il modulo NON viene caricato dal sistema (/usr/share/perl5/PVE/API2/Redis.pm
# e' il vecchio proxy): si carica il file del repository per testare il
# codice che verra' installato.
package ApiHelper;

use strict;
use warnings;
use File::Temp ();

our @ROUTES;

sub load_api {
    my ($home) = @_;
    my $tmp = $home || File::Temp::tempdir(CLEANUP => 1);
    $ENV{PRM_HOME} = $tmp;

    require PVE::RedisManager::Paths;
    PVE::RedisManager::Paths::ensure_dirs();
    require PVE::RESTHandler;

    # Il percorso e' relativo alla radice del repository (i test girano da li').
    my $file = './payload/perl/PVE/Redis.pm';
    die "modulo API non trovato: $file (eseguire i test dalla radice)\n"
        if !-f $file;

    @ROUTES = ();
    {
        no warnings 'redefine';
        my $orig = \&PVE::RESTHandler::register_method;
        local *PVE::RESTHandler::register_method = sub {
            my ($self, $info) = @_;
            push @ROUTES, {
                path   => ($info->{path} // ''),
                method => ($info->{method} // 'GET'),
                name   => $info->{name},
                priv   => ($info->{permissions}
                           && $info->{permissions}{check}
                           && ref $info->{permissions}{check}[2] eq 'ARRAY')
                          ? $info->{permissions}{check}[2][0] : undef,
                info   => $info,
            };
            return $orig->($self, $info);
        };
        require $file;
    }
    return $tmp;
}

sub routes { return @ROUTES }

sub routes_by_path {
    my %by;
    push @{ $by{ $_->{path} } }, $_ for @ROUTES;
    return %by;
}

1;
