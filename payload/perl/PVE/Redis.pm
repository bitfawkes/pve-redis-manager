package PVE::API2::Redis;

use strict;
use warnings;

use HTTP::Request;
use JSON;
use LWP::UserAgent;
use URI::Escape qw(uri_escape);
use Digest::SHA qw(sha256);

use PVE::RESTEnvironment;
use PVE::RPCEnvironment;
use PVE::RESTHandler;
use PVE::SafeSyslog;

use base qw(PVE::RESTHandler);

# Proxy dell'API del Redis Manager (pve-redis-manager) attraverso pveproxy:
# l'API del manager resta su 127.0.0.1:8443 e qui viene esposta come
# /api2/json/redis/... con l'autenticazione e i permessi nativi di PVE.
# Il manager autentica il proxy tramite HMAC-SHA256 del segreto condiviso in
# /etc/pve-redis/proxy.secret (F-007): la firma lega metodo|path|utente|ruolo,
# così l'identità e i privilegi non possono essere alterati in transito.

my $secret_path = "/etc/pve-redis/proxy.secret";

# Percorsi POST in sola lettura (validazione, diff, anteprime): richiedono
# solo Sys.Audit, perché non modificano alcuno stato.
my $readonly_post_re = qr{^(?:instances/[^/]+/(?:config/validate|config/diff)|profiles/[^/]+/apply-preview)$};

my sub read_secret {
    open(my $fh, '<', $secret_path)
        or die "proxy secret non disponibile ($secret_path)\n";
    chomp(my $s = <$fh>);
    close($fh);
    die "proxy secret vuoto\n" if !defined($s) || $s eq '';
    return $s;
}

# HMAC-SHA256 in Perl puro (Digest::SHA è core su PVE)
my sub hmac_sha256_hex {
    my ($key, $msg) = @_;
    my $bs = 64;
    if (length($key) > $bs) {
        $key = sha256($key);
    }
    $key .= "\0" x ($bs - length($key)) if length($key) < $bs;
    my $ipad = $key ^ ("\x36" x $bs);
    my $opad = $key ^ ("\x5c" x $bs);
    return unpack('H*', sha256($opad . sha256($ipad . $msg)));
}

my sub proxy_request {
    my ($param, $method) = @_;

    my $path = $param->{path} // '';
    die "percorso mancante\n" if $path eq '';

    my $user = PVE::RESTEnvironment->get()->get_user();
    die "utente non disponibile\n" if !defined($user);

    # privilegi reali dell'utente PVE: Sys.Modify => amministratore manager
    my $is_admin = 0;
    if (defined($user) && $user eq 'root@pam') {
        $is_admin = 1;
    } else {
        eval {
            $is_admin = PVE::RPCEnvironment->get()->check(
                $user, '/', ['Sys.Modify'], 1) ? 1 : 0;
        };
        $is_admin = 0 if $@;
    }

    my %forward = %$param;
    delete $forward{path};

    my $url = "https://127.0.0.1:8443/api/v1/$path";

    my $ua = LWP::UserAgent->new(
        timeout => 300,
        ssl_opts => { verify_hostname => 0, SSL_verify_mode => 0 },
    );

    my $req;
    if ($method eq 'GET' || $method eq 'DELETE') {
        my @pairs = map { uri_escape($_) . '=' . uri_escape("$forward{$_}") }
            sort grep { !ref($forward{$_}) } keys %forward;
        $url .= '?' . join('&', @pairs) if @pairs;
        $req = HTTP::Request->new($method, $url);
    } else {
        $req = HTTP::Request->new($method, $url);
        $req->header('Content-Type' => 'application/json');
        $req->content(encode_json(\%forward));
    }
    $req->header('X-PRM-User' => $user);
    $req->header('X-PRM-Admin' => $is_admin ? '1' : '0');
    $req->header('X-PRM-Token' => read_secret());
    # F-007: firma HMAC che lega metodo, percorso, utente e ruolo
    # (il percorso firmato è lo stesso visto dal manager: /api/v1/$path)
    my $sign = hmac_sha256_hex(read_secret(),
        $method . '|' . '/api/v1/' . $path . '|' . $user . '|' . ($is_admin ? '1' : '0'));
    $req->header('X-PRM-Sign' => $sign);

    my $res = $ua->request($req);
    my $body = $res->decoded_content;

    if (!$res->is_success) {
        my $msg;
        eval { $msg = decode_json($body)->{error}; } if defined($body);
        if (!defined($msg) || $msg eq '') {
            # 422 di FastAPI: dettagli in 'detail' (elenco errori pydantic)
            eval {
                my $d = decode_json($body)->{detail};
                if (ref($d) eq 'ARRAY' && @$d) {
                    $msg = join('; ',
                        map { ref($_) ? ($_->{msg} // '') : $_ } @$d);
                } elsif (ref($d) eq 'HASH') {
                    $msg = $d->{msg} // '';
                }
            } if defined($body);
        }
        $msg = "Redis Manager: errore HTTP ${\$res->code}"
            if !defined($msg) || $msg eq '';
        die "$msg\n";
    }

    my $data = eval { decode_json($body) };
    die "risposta non-JSON dal Redis Manager\n" if !defined($data);

    return $data;
}

# Parametri pass-through dichiarati (pvesh/scrittori JSON dello schema PVE):
# senza questa lista il CLI PVE scarta i campi non dichiarati e il body
# arriva vuoto al manager. additionalProperties resta 1 per la GUI (fetch).
# I tipi sono permissivi: la validazione REALE è nel backend FastAPI.
my $str_opt = { type => 'string', optional => 1 };
my $bool_opt = { type => 'boolean', optional => 1 };
my $obj_opt = { type => 'object', optional => 1 };
my $arr_opt = { type => 'array', optional => 1 };
my $passthrough_properties = {
    path => { type => 'string', description => "Percorso API del Redis Manager." },
    # auth
    username => $str_opt, password => $str_opt, pve_token => $str_opt,
    role => $str_opt,
    # istanze
    name => $str_opt, new_name => $str_opt, binary => $str_opt,
    port => { type => 'integer', optional => 1 },
    bind => $str_opt, resources => $obj_opt, description => $str_opt,
    apply_profile => $str_opt, start => $bool_opt, enable => $bool_opt,
    copy_data => $bool_opt, keep_data => $bool_opt,
    # configurazione
    text => $str_opt, directives => $obj_opt, comment => $str_opt,
    boot_test => $bool_opt, allow_restart => $bool_opt,
    # ACL / workload / profili
    on => $bool_opt, nopass => $bool_opt, keys => $arr_opt,
    channels => $arr_opt, commands => $str_opt, selectors => $arr_opt,
    instance => $str_opt, vmid => $str_opt, net_policy => $str_opt,
    id => $str_opt, category => $str_opt, profile => $str_opt,
    mode => $str_opt, remove_directives => $arr_opt,
    # backup / restore
    target => $str_opt, confirm => $bool_opt,
};

__PACKAGE__->register_method({
    name => 'index',
    path => '',
    method => 'GET',
    permissions => {
        check => ['perm', '/', ['Sys.Audit']],
    },
    description => "Redis Manager index.",
    parameters => {
        additionalProperties => 0,
        properties => {},
    },
    returns => { type => 'object' },
    code => sub {
        return { service => 'pve-redis-manager', proxy => 1 };
    },
});

for my $m (qw(GET POST PUT DELETE)) {
    # Letture: Sys.Audit. Mutazioni: Sys.Modify (POST di sola lettura
    # come validate/diff/apply-preview restano Sys.Audit).
    my $priv = $m eq 'GET'
        ? 'Sys.Audit'
        : ($m eq 'POST' && $readonly_post_re) ? 'Sys.Audit' : 'Sys.Modify';
    __PACKAGE__->register_method({
        name => "proxy_$m",
        path => '{path}',
        method => $m,
        permissions => {
            check => ['perm', '/', [$priv]],
        },
        description => "Proxy Redis Manager ($m).",
        parameters => {
            additionalProperties => 1,
            properties => $passthrough_properties,
        },
        returns => { type => 'object' },
        code => sub {
            my ($param) = @_;
            return proxy_request($param, $m);
        },
    });
}

1;
