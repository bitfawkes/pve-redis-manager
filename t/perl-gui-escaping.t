#!/usr/bin/perl
# Renderer JS: i valori provenienti dall'API devono essere encodati.
#
# Difetto reale: PVE.redis.Utils.firewallRenderer costruiva
#   '<span class="' + m.cls + '"><b>' + m.text + '</b></span>'
# senza encodare m.text. firewallMeta() ripiega su { text: v } quando lo
# stato non e' fra quelli noti, quindi m.text e' il valore GREZZO dell'API:
# un contenuto come "<img src=x onerror=alert(1)>" veniva interpretato come
# HTML nella cella della griglia (XSS memorizzato, perche' il valore resta
# nello Store). Gli altri renderer (statusRenderer, ecc.) usavano gia'
# Ext.htmlEncode.
#
# Difetto minore, stesso file: nell'avviso di eliminazione incompleta
# Ext.htmlEncode(left.join('<br>')) encodava anche il separatore, quindi
# l'utente vedeva "<br>" letterale invece di un elenco su piu' righe.
use strict;
use warnings;
use Test::More;
use File::Spec;
use File::Basename qw(dirname);

my $root = dirname(dirname(File::Spec->rel2abs(__FILE__)));
my $js   = File::Spec->catfile($root, 'payload', 'gui', 'pve-redis.js');
plan skip_all => "sorgente non trovato: $js" if !-e $js;

my $src = do { local $/; open(my $fh, '<', $js) or die $!; <$fh> };

# ===========================================================================
# 1. firewallRenderer encoda il testo
# ===========================================================================
{
    my ($fn) = $src =~ /(firewallRenderer:\s*function\s*\(v\)\s*\{.*?\n    \},)/s;
    ok(defined $fn, 'firewallRenderer estratta');
    like($fn, qr/Ext\.htmlEncode/, 'il testo passa da Ext.htmlEncode');
    unlike($fn, qr/'<b>'\s*\+\s*m\.text\s*\+/,
        'm.text non e\' piu\' concatenato grezzo dentro <b>');
}

# ===========================================================================
# 2. Gli altri renderer che producono HTML encodano gia' il testo
# ===========================================================================
{
    my ($st) = $src =~ /(statusRenderer:\s*function\s*\(v\)\s*\{.*?\n    \},)/s;
    ok(defined $st, 'statusRenderer estratta');
    like($st, qr/Ext\.htmlEncode\(\s*m\.text\s*\)/,
        'statusRenderer encoda m.text');
}

# ===========================================================================
# 3. L'elenco dei percorsi non encodati nell'avviso di eliminazione
# ===========================================================================
{
    my ($del) = $src =~ /(del:\s*function\s*\(name, keepData\)\s*\{.*?\n    \},)/s;
    ok(defined $del, 'del estratta');
    unlike($del, qr/htmlEncode\([^)]*join\('<br>'\)\)/,
        'il separatore <br> non viene encodato insieme ai percorsi');
    like($del, qr/\.map\(function[\s\S]*?htmlEncode[\s\S]*?\.join\('<br>'\)/,
        'ogni percorso e\' encodato singolarmente e poi unito con <br>');
}

# ===========================================================================
# 4. Nessun renderer concatena valori non encodati dentro tag
# ===========================================================================
# Il riconoscimento e' necessariamente euristico: una concatenazione puo'
# proseguire su piu' righe. Si segnala un caso solo se, nell'intero blocco
# della funzione renderer, l'unica variabile interpolata non e' protetta da
# htmlEncode. Questa e' una rete di sicurezza contro regressioni evidenti,
# non una prova formale: i casi concreti sono verificati ai punti 1-3.
{
    my @blocks;
    while ($src =~ /(renderer:\s*function\s*\([^)]*\)\s*\{.*?\n\s{18}\},)/gs) {
        push @blocks, $1;
    }
    my @suspect;
    for my $b (@blocks) {
        next if $b =~ /htmlEncode/;
        # Un renderer che restituisce solo testo semplice o '-' e' lecito.
        next if $b !~ /return\s+'</;
        # Un renderer che produce HTML con sole costanti/gettext e' lecito.
        next if $b !~ /return[\s\S]{0,200}?\+\s*[A-Za-z_][\w.]*\s*\+/;
        push @suspect, substr($b, 0, 120);
    }
    is_deeply(\@suspect, [], 'nessun renderer concatena valori non encodati')
        or diag(join("\n---\n", @suspect));
}

# ===========================================================================
# 5. Il renderer della colonna Sicurezza (workload) encoda l'etichetta
# ===========================================================================
{
    my ($sec) = $src =~ /(Sicurezza'[\s\S]{0,900}?Ext\.htmlEncode\(lab\)[\s\S]{0,80}?<\/span>')/;
    ok(defined $sec, 'il renderer Sicurezza usa Ext.htmlEncode(lab)');
}

done_testing();
