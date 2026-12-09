#!/usr/bin/perl
# render_user_line non deve permettere l'INIEZIONE di righe ACL.
#
# Difetto reale: ogni campo veniva concatenato a una riga di users.acl
# separata da spazi, senza validazione. Con un a capo si creava una riga
# ACL NUOVA, cioe' un utente o un permesso mai richiesto:
#
#   name => "u2\nuser evil on nopass ~* +@all"
#     =>  user u2
#         user evil on nopass ~* +@all reset on #<hash> +@all
#
#   channels => ['* +@all']       =>  &* +@all   (+@all iniettato!)
#
#   keys => ["* \n+@all"]         =>  riga spezzata
#   commands => "+@read\n+@all"   =>  riga spezzata
#
# upsert_user controllava solo ' ' e '\t' nel nome: gli a capo passavano.
# Il percorso e' input utente (PUT /instances/{name}/acl/users/{username}).
use strict;
use warnings;
use Test::More;
use File::Spec;
use File::Basename qw(dirname);

my $root = dirname(dirname(File::Spec->rel2abs(__FILE__)));
my $lib  = File::Spec->catdir($root, 'src');
plan skip_all => "sorgenti non trovati in $lib" if !-d $lib;
unshift @INC, $lib;

require PVE::RedisManager::Acl;
my $AT = '@';

sub render { return PVE::RedisManager::Acl::render_user_line($_[0]) }
sub render_err {
    my ($u) = @_;
    my $out = eval { render($u); 1 };
    return ($out, $@);
}

# ===========================================================================
# 1. Il nome non puo' contenere spazi (separatori) ne' a capo (righe nuove)
# ===========================================================================
{
    for my $name ("u1 on nopass ~*", "u2\nuser evil on nopass ~* +${AT}all",
                  "u3\r", "u4\ttab", '', "u5 spazi") {
        my ($ok, $err) = render_err({ name => $name, password => 'x' });
        ok(!$ok, 'nome non valido rifiutato');
        like($err, qr/nome utente non valido/, 'il messaggio lo dichiara');
    }
    # Nessuna riga "user" aggiuntiva deve essere prodotta.
    my ($ok) = render_err({ name => "a\nuser evil on nopass", password => 'x' });
    ok(!$ok, 'nessuna riga ACL iniettata dal nome');
}

# ===========================================================================
# 2. keys e channels: niente spazi ne' a capo
# ===========================================================================
{
    for my $f (qw(keys channels)) {
        for my $v ("* +${AT}all", "*\n+${AT}all", "a b", "x\r") {
            my ($ok, $err) = render_err({ name => 'u', password => 'x',
                                          $f => [$v] });
            ok(!$ok, "$f: valore pericoloso rifiutato") or diag("valore: $v");
        }
    }
}

# ===========================================================================
# 3. commands e selectors.commands: niente a capo
# ===========================================================================
{
    for my $v ("+${AT}read\n+${AT}all", "+${AT}read\r", "x\x00y") {
        my ($ok) = render_err({ name => 'u', password => 'x', commands => $v });
        ok(!$ok, 'commands: a capo/carattere di controllo rifiutato');
    }
    my ($ok2) = render_err({
        name => 'u', password => 'x',
        selectors => [ { commands => "+${AT}read\n+${AT}all", keys => ['k'] } ],
    });
    ok(!$ok2, 'selectors.commands: a capo rifiutato');

    my ($ok3) = render_err({
        name => 'u', password => 'x',
        selectors => [ { keys => ['k +@all'] } ],
    });
    ok(!$ok3, 'selectors.keys: spazio rifiutato');
}

# ===========================================================================
# 4. Gli utenti legittimi continuano a essere resi correttamente
# ===========================================================================
{
    my $line = render({
        name     => 'app_user.1',
        password => 'x',
        keys     => [ 'app:*', 'cache:*' ],
        channels => ['news.*'],
        commands => "+${AT}read +${AT}write -del",
    });
    like($line, qr/^user app_user\.1 /, 'nome legittimo reso');
    like($line, qr/~app:\*/, 'chiave legittima resa');
    like($line, qr/&news\.\*/, 'canale legittimo reso');
    like($line, qr/\+${AT}read \+${AT}write -del/, 'comandi legittimi resi');
    unlike($line, qr/\n/, 'una sola riga');
}

# ===========================================================================
# 5. upsert_user valida il nome prima di toccare lo Store
# ===========================================================================
{
    my $src = do {
        local $/;
        open(my $fh, '<', File::Spec->catfile($lib, 'PVE', 'RedisManager',
                                              'Acl.pm')) or die $!;
        <$fh>;
    };
    my ($upsert) = $src =~ /(sub upsert_user\s*\{.*?\n\}\n)/s;
    ok(defined $upsert, 'upsert_user estratta');
    like($upsert, qr/\[A-Za-z0-9_\]\[A-Za-z0-9_\.-\]\{0,63\}/,
        'upsert_user usa una whitelist di caratteri (esclude gli a capo)');
    unlike($upsert, qr/\$username =~ \/\[ \\t\]\//,
        'la vecchia validazione solo-spazi non c\'e\' piu\'');
}

done_testing();
