#!/usr/bin/perl
# RedisConf::set() non deve permettere l'INIEZIONE di direttive.
#
# Difetto reale: il valore veniva convertito in stringa e concatenato alla
# riga ("$indent$name $value") senza alcun controllo. Un valore contenente
# un a capo produceva una direttiva aggiuntiva:
#
#   set('requirepass', "abc\ndir /etc")  =>  requirepass abc
#                                             dir /etc
#
# Stessa cosa con un a capo NEL NOME ("dir\nport" => due righe). Il percorso
# e' raggiungibile dall'API: PUT /instances/{name}/config accetta un oggetto
# `directives` i cui valori sono input utente, che Change::_stage_config
# passa direttamente a $conf->set($name, "$value").
#
# La correzione RIFIUTA il valore (die): sanificarlo cambierebbe in silenzio
# la configurazione scritta, che l'utente vedrebbe diversa da quella chiesta.
use strict;
use warnings;
use Test::More;
use File::Spec;
use File::Basename qw(dirname);

my $root = dirname(dirname(File::Spec->rel2abs(__FILE__)));
my $lib  = File::Spec->catdir($root, 'src');
plan skip_all => "sorgenti non trovati in $lib" if !-d $lib;
unshift @INC, $lib;

require PVE::RedisManager::RedisConf;

sub mkconf { return PVE::RedisManager::RedisConf->new(text => "port 6400\n") }

# ===========================================================================
# 1. Il valore con a capo viene rifiutato e non altera il file
# ===========================================================================
{
    my $c = mkconf();
    my $before = $c->text();
    for my $bad ("abc\ndir /etc", "abc\r\ndir /etc", "abc\r") {
        my $ok = eval { $c->set('requirepass', $bad); 1 };
        ok(!$ok, 'valore con a capo rifiutato');
        like($@, qr/a capo|caratteri di controllo/,
            'il messaggio spiega il motivo');
    }
    is($c->text(), $before, 'il file non e\' stato modificato');
    unlike($c->text(), qr/^dir /m, 'nessuna direttiva iniettata');
}

# ===========================================================================
# 2. Il nome con a capo viene rifiutato
# ===========================================================================
{
    my $c = mkconf();
    my $before = $c->text();
    for my $bad ("dir\nport", "dir\r", "dir port", "dir;rm", '') {
        my $ok = eval { $c->set($bad, '1'); 1 };
        ok(!$ok, "nome non valido rifiutato: '" . ($bad =~ s/[\r\n]/ /gr) . "'");
    }
    is($c->text(), $before, 'nessuna riga aggiunta dal nome non valido');
}

# ===========================================================================
# 3. Caratteri di controllo nel valore: rifiutati
# ===========================================================================
{
    my $c = mkconf();
    for my $code (0x00, 0x01, 0x1b, 0x7f) {
        my $v = "abc" . chr($code);
        my $ok = eval { $c->set('requirepass', $v); 1 };
        ok(!$ok, sprintf('valore con carattere di controllo 0x%02x rifiutato', $code));
    }
}

# ===========================================================================
# 4. I nomi e i valori legittimi continuano a funzionare
# ===========================================================================
{
    my $c = mkconf();
    for my $n (qw(port maxmemory maxmemory-policy save aclfile appendonly
                  logfile unixsocket dir pidfile user)) {
        my $ok = eval { $c->set($n, 'valore'); 1 };
        ok($ok, "nome legittimo accettato: $n") or diag($@);
    }
    # Valori legittimi con spazi, virgole, unita' e caratteri speciali comuni.
    for my $v ('127.0.0.1 10.0.1.1', '256mb', '900 1', 'yes', '/var/lib/x',
               'allkeys-lru', 'volatile-ttl', '~* &* +@all') {
        my $ok = eval { $c->set('save', $v); 1 };
        ok($ok, "valore legittimo accettato: '$v'") or diag($@);
    }
}

# ===========================================================================
# 5. Il valore vuoto resta serializzato quotato (comportamento esistente)
# ===========================================================================
{
    my $c = mkconf();
    $c->set('requirepass', '');
    like($c->text(), qr/^requirepass ""$/m, 'valore vuoto resta quotato');
}

done_testing();
