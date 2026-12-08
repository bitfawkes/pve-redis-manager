#!/usr/bin/perl
# Test di parita' fra PVE::RedisManager::FWStatus e prm/fwstatus.py.
#
# REGOLE DI SICUREZZA:
# - tutti i comandi eseguiti dal modulo sono di SOLA LETTURA;
# - i test sui parser usano testi inventati, non il sistema reale;
# - la verifica reale (status) viene eseguita ma non modifica nulla: il
#   modulo non contiene alcun comando mutativo;
# - PRM_HOME su directory temporanea.
use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../src";

use File::Temp ();
use File::Path ();
use JSON::PP ();

my $tmp = File::Temp::tempdir(CLEANUP => 1);
File::Path::make_path("$tmp/var", "$tmp/etc");
$ENV{PRM_HOME} = $tmp;

require PVE::RedisManager::FWStatus;

# ---------------------------------------------------------------------------
# Costanti
# ---------------------------------------------------------------------------
{
    is(PVE::RedisManager::FWStatus::iaas_state(), 'info', 'iaas_state');
    is(PVE::RedisManager::FWStatus::configured_state(), 'configured',
       'configured_state');
    is(PVE::RedisManager::FWStatus::enforced_state(), 'enforced',
       'enforced_state');
    is(PVE::RedisManager::FWStatus::blocked_state(), 'blocked', 'blocked_state');
    is(PVE::RedisManager::FWStatus::nft_disable_flag(),
       '/run/proxmox-nftables-firewall-force-disable', 'nft_disable_flag');
    is(PVE::RedisManager::FWStatus::nft_binary(),
       '/usr/libexec/proxmox/proxmox-firewall', 'nft_binary');

    is_deeply(PVE::RedisManager::FWStatus::required_extensions(),
              [ qw(connmark conntrack mark physdev set) ],
              'required_extensions');
    is_deeply(PVE::RedisManager::FWStatus::managed_ruleset_markers(),
              [ qw(PVEFW-FORWARD PVEFW-INPUT PVEFW-OUTPUT) ],
              'managed_ruleset_markers');
}

# ---------------------------------------------------------------------------
# ruleset_managed_iptables
# ---------------------------------------------------------------------------
{
    my $f = \&PVE::RedisManager::FWStatus::ruleset_managed_iptables;
    is($f->(undef), 0, 'ruleset_managed: undef -> falso');
    is($f->(''), 0, 'ruleset_managed: vuoto -> falso');
    is($f->("-A INPUT -j PVEFW-INPUT\n"), 1, 'ruleset_managed: PVEFW-INPUT');
    is($f->("-P FORWARD DROP\n-N PVEFW-FORWARD\n"), 1,
       'ruleset_managed: PVEFW-FORWARD');
    is($f->("-A OUTPUT -j PVEFW-OUTPUT\n"), 1, 'ruleset_managed: PVEFW-OUTPUT');
    is($f->("-P INPUT ACCEPT\n-A INPUT -j ACCEPT\n"), 0,
       'ruleset_managed: ruleset senza catene PVE');
}

# ---------------------------------------------------------------------------
# nft_proxmox_present
# ---------------------------------------------------------------------------
{
    my $f = \&PVE::RedisManager::FWStatus::nft_proxmox_present;
    is($f->(undef), 0, 'nft_proxmox: undef -> falso');
    is($f->(''), 0, 'nft_proxmox: vuoto -> falso');
    is($f->("table inet proxmox-firewall {\n}\n"), 1,
       'nft_proxmox: tabella proxmox-firewall');
    is($f->("table netdev proxmox {\n}\n"), 1, 'nft_proxmox: table ... proxmox');
    is($f->("table inet filter {\n chain input { }\n}\n"), 0,
       'nft_proxmox: ruleset estraneo');
}

# ---------------------------------------------------------------------------
# vm_rules_present_iptables
# ---------------------------------------------------------------------------
{
    my $f = \&PVE::RedisManager::FWStatus::vm_rules_present_iptables;

    my ($ok, $msg) = $f->(100, undef);
    is($ok, 0, 'vm_iptables: ruleset assente -> falso');
    like($msg, qr/non leggibile/, 'vm_iptables: messaggio ruleset');

    ($ok, $msg) = $f->(100, "-N PVEFW-FORWARD\n-A PVEFW-FORWARD -j ACCEPT\n");
    is($ok, 0, 'vm_iptables: catena del vmid assente -> falso');
    like($msg, qr/PVEFW-100-\* assente/, 'vm_iptables: messaggio catena assente');

    my $senza_mark = "-N PVEFW-100-IN\n-N PVEFW-100-OUT\n";
    ($ok, $msg) = $f->(100, $senza_mark);
    is($ok, 0, 'vm_iptables: catena senza marking -> falso');
    like($msg, qr/senza marking CONNMARK/, 'vm_iptables: messaggio marking');

    my $ok_text = "-N PVEFW-100-IN\n-N PVEFW-100-OUT\n"
                . "-A PVEFW-100-IN -j CONNMARK --set-mark 100\n";
    ($ok, $msg) = $f->(100, $ok_text);
    is($ok, 1, 'vm_iptables: catene e marking presenti -> vero');
    like($msg, qr/2 catene PVEFW-100-\*/, 'vm_iptables: conteggio catene');

    # un vmid diverso non deve contare
    ($ok) = $f->(200, $ok_text);
    is($ok, 0, 'vm_iptables: vmid diverso non trovato');

    # attenzione al prefisso: PVEFW-100 non deve corrispondere a PVEFW-1000
    my $t1000 = "-N PVEFW-1000-IN\n-A PVEFW-1000-IN --set-mark 1000\n";
    ($ok) = $f->(100, $t1000);
    is($ok, 0, 'vm_iptables: PVEFW-1000 non soddisfa vmid 100');
}

# ---------------------------------------------------------------------------
# vm_rules_present_nft
# ---------------------------------------------------------------------------
{
    my $f = \&PVE::RedisManager::FWStatus::vm_rules_present_nft;
    my ($ok, $msg) = $f->(100, undef);
    is($ok, 0, 'vm_nft: ruleset assente -> falso');

    ($ok, $msg) = $f->(100, "table inet filter {\n}\n");
    is($ok, 0, 'vm_nft: senza tabella Proxmox -> falso');
    like($msg, qr/nessuna tabella Proxmox/, 'vm_nft: messaggio tabella');

    ($ok, $msg) = $f->(100, "table inet proxmox-firewall {\n}\n");
    is($ok, 0, 'vm_nft: tabella senza vmid -> falso');
    like($msg, qr/senza riferimenti al vmid 100/, 'vm_nft: messaggio vmid');

    ($ok, $msg) = $f->(100, "table inet proxmox-firewall {\n meta 100\n}\n");
    is($ok, 1, 'vm_nft: vmid presente -> vero');
}

# ---------------------------------------------------------------------------
# _trim
# ---------------------------------------------------------------------------
{
    is(PVE::RedisManager::FWStatus::_trim("  abc \n"), 'abc', '_trim: spazi');
    is(PVE::RedisManager::FWStatus::_trim(''), '', '_trim: vuoto');
    is(PVE::RedisManager::FWStatus::_trim(undef), '', '_trim: undef');
}

# ---------------------------------------------------------------------------
# status() su macchina reale: sola lettura, fail-closed
# ---------------------------------------------------------------------------
{
    my $s = PVE::RedisManager::FWStatus::status();
    is(ref $s, 'HASH', 'status: restituisce un hash');
    like($s->{firewall_status}, qr/^(enforced|configured|blocked)$/,
         'status: firewall_status fra i tre valori ammessi');
    ok(defined $s->{checked_at}, 'status: checked_at presente');
    like($s->{checked_at}, qr/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/,
         'status: formato checked_at');

    # FAIL-CLOSED: secure implica enforced
    ok(!($s->{secure} && !$s->{enforced}),
       'status: secure implica enforced (fail-closed)');
    ok(!($s->{secure} && $s->{firewall_status} ne 'enforced'),
       'status: secure implica stato enforced');

    is(ref $s->{details}, 'HASH', 'status: details e\' un hash');
    ok(exists $s->{details}{backend}{backend}, 'status: backend riportato');
    is(ref $s->{details}{modules}, 'HASH', 'status: moduli riportati');
    ok(defined $s->{details}{kernel}, 'status: kernel riportato');

    # con vmids: la sezione per_vmid deve essere popolata
    my $v = PVE::RedisManager::FWStatus::status([9999]);
    is(ref $v->{details}{per_vmid}, 'HASH', 'status(vmids): per_vmid');
    ok(exists $v->{details}{per_vmid}{9999}, 'status(vmids): voce del vmid');
    is($v->{enforced}, JSON::PP::false,
       'status(vmids): un vmid senza regole non puo\' essere enforced');

    # security_state: solo i sei campi
    my $ss = PVE::RedisManager::FWStatus::security_state();
    is_deeply([ sort keys %$ss ],
              [ qw(checked_at configured enforced firewall_status reason secure) ],
              'security_state: esattamente sei campi');
}

# ---------------------------------------------------------------------------
# vmids_for_instance
# ---------------------------------------------------------------------------
{
    my $store = bless { data => { workloads => {
        100 => { instance => 'koinium' },
        101 => { instance => 'koinium' },
        102 => { instance => 'altra' },
        103 => { instance => 'koinium', revoked => 1 },
    } } }, 'MemStore';

    my $v = PVE::RedisManager::FWStatus::vmids_for_instance($store, 'koinium');
    is_deeply($v, [ 100, 101 ],
              'vmids_for_instance: esclude altri tenant e revocati');

    my $none = PVE::RedisManager::FWStatus::vmids_for_instance($store, 'inesistente');
    is_deeply($none, [], 'vmids_for_instance: istanza senza workload');
}

done_testing();
