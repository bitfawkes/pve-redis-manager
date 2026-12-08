package PVE::RedisManager::Directives;

# Catalogo statico delle direttive Redis: sezioni, enum, descrizioni,
# migrazioni. Porting 1:1 di prm/directives.py.
#
# Il catalogo statico e' integrato dai report di capacita' generati
# dinamicamente (vedi Caps.pm) per la versione installata.

use strict;
use utf8;
use warnings;

# ---------------------------------------------------------------------------
# Sezioni: mappatura nome/pattern -> sezione logica della GUI
# ---------------------------------------------------------------------------
our %SECTION_MAP = (
    'General'              => ['daemonize', 'supervised', 'databases', 'always-show-logo', 'set-proc-title', 'proc-title-template', 'locale-collate'],
    'Network'              => ['bind', 'port', 'tcp-backlog', 'tcp-keepalive', 'timeout', 'unixsocket', 'unixsocketperm', 'socket-mark-id', 'socket-mark-accept-id', 'shutdown-timeout'],
    'TLS'                  => ['tls-'],
    'Security'             => ['requirepass', 'aclfile', 'acl-pubsub-default', 'rename-command', 'protected-mode', 'enable-protected-configs', 'enable-debug-command', 'enable-module-command', 'user'],
    'Clients'              => ['maxclients', 'maxmemory-clients', 'client-output-buffer-limit', 'client-query-buffer-limit', 'client-eviction'],
    'Memory'               => ['maxmemory', 'maxmemory-policy', 'maxmemory-samples', 'maxmemory-eviction-tenacity', 'replica-ignore-maxmemory', 'active-expire-effort', 'ignore-maxmemory', 'maxmemory-clients'],
    'Lazy Freeing'         => ['lazyfree-lazy-eviction', 'lazyfree-lazy-expire', 'lazyfree-lazy-server-del', 'replica-lazy-flush', 'lazyfree-lazy-user-del', 'lazyfree-lazy-user-flush'],
    'Threads'              => ['io-threads', 'io-threads-do-reads'],
    'Persistence'          => ['save', 'stop-writes-on-bgsave-error', 'rdbcompression', 'rdbchecksum', 'sanitize-dump-payload', 'dbfilename', 'rdb-del-sync-files', 'dir', 'appendonly', 'appendfilename', 'appenddirname', 'appendfsync', 'no-appendfsync-on-rewrite', 'auto-aof-rewrite-percentage', 'auto-aof-rewrite-min-size', 'aof-load-truncated', 'aof-use-rdb-preamble', 'aof-timestamp-enabled', 'aof-rewrite-incremental-fsync', 'dual-channel-replication-enabled', 'repl-data-to-disk'],
    'Replication'          => ['replicaof', 'slaveof', 'masterauth', 'masteruser', 'replica-serve-stale-data', 'slave-serve-stale-data', 'replica-read-only', 'slave-read-only', 'repl-diskless-sync', 'repl-diskless-sync-delay', 'repl-diskless-sync-max-replicas', 'repl-diskless-load', 'repl-ping-replica-period', 'repl-timeout', 'repl-disable-tcp-nodelay', 'repl-backlog-size', 'repl-backlog-ttl', 'repl-full-sync-cycle', 'repl-diskless-load-swapdb', 'replica-priority', 'slave-priority', 'replica-announce-ip', 'slave-announce-ip', 'replica-announce-port', 'slave-announce-port', 'replica-lazy-flush', 'propagate-error-behavior', 'replica-read-only'],
    'Cluster'              => ['cluster-', 'cluster-enabled', 'cluster-config-file', 'cluster-node-timeout', 'cluster-port'],
    'Modules'              => ['enable-module-command', 'module-'],
    'Scripting'            => ['lua-time-limit', 'busy-reply-threshold', 'lua-replicate-commands'],
    'Functions'            => ['functions-', 'enable-debug-command'],
    'Keyspace'             => ['hash-max-listpack-entries', 'hash-max-listpack-value', 'hash-max-ziplist-entries', 'hash-max-ziplist-value', 'list-max-listpack-size', 'list-max-ziplist-size', 'list-compress-depth', 'set-max-intset-entries', 'set-max-listpack-entries', 'set-max-listpack-value', 'zset-max-listpack-entries', 'zset-max-listpack-value', 'zset-max-ziplist-entries', 'zset-max-ziplist-value', 'hll-sparse-max-bytes', 'stream-node-max-bytes', 'stream-node-max-entries'],
    'Pub/Sub'              => ['pubsub-', 'acl-pubsub-default', 'notify-keyspace-events'],
    'Streams'              => ['stream-node-max-bytes', 'stream-node-max-entries'],
    'Slow Log'             => ['slowlog-log-slower-than', 'slowlog-max-len'],
    'Latency'              => ['latency-monitor-threshold', 'latency-tracking', 'latency-tracking-info-percentiles'],
    'Event Notification'   => ['notify-keyspace-events'],
    'Debugging'            => ['enable-debug-command', 'crash-log-enabled', 'crash-memcheck-enabled'],
    'Logging'              => ['loglevel', 'logfile', 'syslog-enabled', 'syslog-ident', 'syslog-facility'],
    'Performance'          => ['maxmemory-samples', 'active-expire-effort', 'tcp-backlog', 'io-threads', 'io-threads-do-reads', 'hash-max-listpack-entries', 'hash-max-listpack-value', 'list-max-listpack-size', 'set-max-intset-entries', 'zset-max-listpack-entries', 'lazyfree-lazy-eviction', 'appendfsync'],
    'Advanced'             => [],
);

# ---------------------------------------------------------------------------
# Enum per direttive con valori discreti
# ---------------------------------------------------------------------------
our %ENUMS = (
    'maxmemory-policy'         => ['noeviction', 'allkeys-lru', 'allkeys-lfu', 'allkeys-random', 'volatile-lru', 'volatile-lfu', 'volatile-random', 'volatile-ttl'],
    'appendfsync'              => ['always', 'everysec', 'no'],
    'loglevel'                 => ['debug', 'verbose', 'notice', 'warning'],
    'supervised'               => ['no', 'upstart', 'systemd', 'auto'],
    'syslog-facility'          => ['user', 'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7'],
    'protected-mode'           => ['yes', 'no'],
    'cluster-enabled'          => ['yes', 'no'],
    'acl-pubsub-default'       => ['resetchannels', 'allchannels'],
    'propagate-error-behavior' => ['ignore', 'panic', 'panic-on-replicas'],
    'repl-diskless-load'       => ['disabled', 'on-empty-db', 'swapdb'],
    'cluster-preferred-endpoint-type' => ['ip', 'hostname', 'unknown-endpoint'],
    'cluster-allow-replica-migration' => ['yes', 'no'],
    'replica-read-only'        => ['yes', 'no'],
    'aof-use-rdb-preamble'     => ['yes', 'no'],
    'aof-timestamp-enabled'    => ['yes', 'no'],
    'io-threads-do-reads'      => ['yes', 'no'],
    'lazyfree-lazy-eviction'   => ['yes', 'no'],
    'lazyfree-lazy-expire'     => ['yes', 'no'],
    'lazyfree-lazy-server-del' => ['yes', 'no'],
    'lazyfree-lazy-user-del'   => ['yes', 'no'],
    'lazyfree-lazy-user-flush' => ['yes', 'no'],
    'replica-lazy-flush'       => ['yes', 'no'],
    'stop-writes-on-bgsave-error' => ['yes', 'no'],
    'rdbcompression'           => ['yes', 'no'],
    'rdbchecksum'              => ['yes', 'no'],
    'sanitize-dump-payload'    => ['no', 'yes', 'clients'],
    'aof-load-truncated'       => ['yes', 'no'],
    'no-appendfsync-on-rewrite' => ['yes', 'no'],
    'repl-diskless-sync'       => ['yes', 'no'],
    'repl-disable-tcp-nodelay' => ['yes', 'no'],
    'replica-serve-stale-data' => ['yes', 'no'],
    'replica-ignore-maxmemory' => ['yes', 'no'],
    'replica-announce-port'    => [],
    'cluster-require-full-coverage' => ['yes', 'no'],
    'cluster-replica-no-failover' => ['yes', 'no'],
    'cluster-allow-pubsubshard-when-down' => ['yes', 'no'],
    'cluster-allow-reads-when-down' => ['yes', 'no'],
    'enable-protected-configs' => ['no', 'yes', 'local'],
    'enable-debug-command'     => ['no', 'yes', 'local'],
    'enable-module-command'    => ['no', 'yes', 'local'],
    'latency-tracking'         => ['yes', 'no'],
    'latency-tracking-info-percentiles' => [],
    'aof-rewrite-incremental-fsync' => ['yes', 'no'],
    'rdb-del-sync-files'       => ['yes', 'no'],
    'dual-channel-replication-enabled' => ['yes', 'no'],
    'repl-data-to-disk'        => ['yes', 'no'],
    'ignore-maxmemory'         => ['yes', 'no'],
    'daemonize'                => ['yes', 'no'],
    'always-show-logo'         => ['yes', 'no'],
    'set-proc-title'           => ['yes', 'no'],
    'syslog-enabled'           => ['yes', 'no'],
    'crash-log-enabled'        => ['yes', 'no'],
    'crash-memcheck-enabled'   => ['yes', 'no'],
    'appendonly'               => ['yes', 'no'],
    'notify-keyspace-events'   => [],
    'client-eviction'          => ['yes', 'no'],
    'unixsocketperm'           => [],
);

# Direttive per cui e' raccomandato un riavvio anche se modificabili a caldo
our %RESTART_RECOMMENDED = (
    'aclfile' => 1,
    'appenddirname' => 1,
    'appendfilename' => 1,
    'daemonize' => 1,
    'dbfilename' => 1,
    'logfile' => 1,
    'pidfile' => 1,
    'supervised' => 1,
    'syslog-enabled' => 1,
    'syslog-facility' => 1,
    'syslog-ident' => 1,
);

# ---------------------------------------------------------------------------
# Descrizioni
# ---------------------------------------------------------------------------
our %DESCRIPTIONS = (
    'acl-pubsub-default'             => 'Canali pub/sub di default per nuovi utenti ACL.',
    'aclfile'                        => 'Percorso del file ACL esterno (gestito dal manager).',
    'active-expire-effort'           => 'Impegno CPU per la scadenza attiva delle chiavi (1-10).',
    'aof-load-truncated'             => 'Tolleranza di file AOF troncati all\'avvio.',
    'aof-rewrite-incremental-fsync'  => 'fsync incrementale durante la riscrittura AOF.',
    'aof-timestamp-enabled'          => 'Aggiunge timestamp ai comandi AOF.',
    'aof-use-rdb-preamble'           => 'Prefisso RDB nel file AOF per riscritture più rapide.',
    'appenddirname'                  => 'Directory dei file AOF.',
    'appendfilename'                 => 'Nome base del file AOF.',
    'appendfsync'                    => 'Frequenza di fsync del file AOF (always/everysec/no).',
    'appendonly'                     => 'Abilita la persistenza AOF (Append Only File).',
    'auto-aof-rewrite-min-size'      => 'Dimensione minima AOF per riscrittura automatica.',
    'auto-aof-rewrite-percentage'    => 'Soglia di crescita AOF per riscrittura automatica.',
    'bind'                           => 'Interfacce/indirizzi di ascolto.',
    'busy-reply-threshold'           => 'Soglia in ms per rispondere BUSY ai client.',
    'client-eviction'                => 'Evizione client oltre i limiti (Redis 8).',
    'client-output-buffer-limit'     => 'Limiti buffer di output per classe client.',
    'client-query-buffer-limit'      => 'Limite del query buffer per client.',
    'cluster-allow-pubsubshard-when-down' => 'Permette pub/sub shard con cluster parzialmente down.',
    'cluster-allow-reads-when-down'  => 'Permette letture quando il cluster è parzialmente down.',
    'cluster-allow-replica-migration' => 'Permette la migrazione automatica delle repliche.',
    'cluster-announce-bus-port'      => 'Porta bus annunciata dal nodo cluster.',
    'cluster-announce-hostname'      => 'Hostname annunciato dal nodo cluster.',
    'cluster-announce-ip'            => 'IP annunciato dal nodo cluster.',
    'cluster-announce-port'          => 'Porta annunciata dal nodo cluster.',
    'cluster-config-file'            => 'File di stato del cluster.',
    'cluster-enabled'                => 'Abilita la modalità cluster Redis.',
    'cluster-link-sendbuf-limit'     => 'Limite send buffer dei link cluster.',
    'cluster-migration-barrier'      => 'Barriera di migrazione slot.',
    'cluster-node-timeout'           => 'Timeout nodo cluster (ms).',
    'cluster-port'                   => 'Porta bus del cluster.',
    'cluster-preferred-endpoint-type' => 'Tipo di endpoint preferito per i nodi cluster.',
    'cluster-replica-no-failover'    => 'Replica cluster non eleggibile a master.',
    'cluster-replica-validity-factor' => 'Fattore di validità per il failover delle repliche.',
    'cluster-require-full-coverage'  => 'Richiede copertura completa delle slot.',
    'crash-log-enabled'              => 'Abilita il crash log.',
    'crash-memcheck-enabled'         => 'Abilita il controllo memoria sui crash log.',
    'daemonize'                      => 'Esegue Redis in background (gestito da systemd).',
    'databases'                      => 'Numero di database logici (0-16).',
    'dbfilename'                     => 'Nome file dump RDB.',
    'dir'                            => 'Directory di lavoro (dump RDB, file AOF).',
    'dual-channel-replication-enabled' => 'Replica dual-channel (Redis 8).',
    'enable-debug-command'           => 'Abilita i comandi DEBUG.',
    'enable-module-command'          => 'Abilita il comando MODULE.',
    'enable-protected-configs'       => 'Consente CONFIG SET/RESETSTAT su config protette.',
    'hash-max-listpack-entries'      => 'Soglia entry hash per passare da listpack a hashtable.',
    'hash-max-listpack-value'        => 'Soglia dimensione valore hash per listpack.',
    'hll-sparse-max-bytes'           => 'Dimensione massima rappresentazione sparsa HLL.',
    'ignore-maxmemory'               => 'Ignora maxmemory per questo nodo.',
    'io-threads'                     => 'Numero di thread I/O (0 = disabilitati).',
    'io-threads-do-reads'            => 'Usa i thread I/O anche per le letture.',
    'latency-monitor-threshold'      => 'Soglia in ms per il latency monitor (0 = disabilitato).',
    'latency-tracking'               => 'Abilita il tracciamento della latenza per percentile.',
    'latency-tracking-info-percentiles' => 'Percentili tracciati per la latenza.',
    'lazyfree-lazy-eviction'         => 'Evizione lazy (senza bloccare il server).',
    'lazyfree-lazy-expire'           => 'Scadenza chiavi lazy.',
    'lazyfree-lazy-server-del'       => 'Cancellazioni server-side lazy.',
    'lazyfree-lazy-user-del'         => 'DEL/UNLINK dei client in modalità lazy.',
    'lazyfree-lazy-user-flush'       => 'FLUSHALL/FLUSHDB lazy.',
    'list-compress-depth'            => 'Profondità di compressione per le liste.',
    'list-max-listpack-size'         => 'Dimensione massima listpack per liste.',
    'listpack-ignore-append-limit'   => 'Limite di append listpack.',
    'locale-collate'                 => 'Collation usata per il confronto stringhe.',
    'logfile'                        => 'Percorso file di log (vuoto = stdout).',
    'loglevel'                       => 'Livello di dettaglio dei log.',
    'lua-time-limit'                 => 'Tempo massimo di esecuzione script Lua in ms.',
    'masterauth'                     => 'Password per l\'autenticazione verso il master.',
    'masteruser'                     => 'Utente per l\'autenticazione verso il master.',
    'maxclients'                     => 'Numero massimo di client connessi contemporaneamente.',
    'maxmemory'                      => 'Limite massimo di memoria per i dati (0 = nessun limite).',
    'maxmemory-clients'              => 'Memoria massima riservata ai buffer client (0 = illimitata).',
    'maxmemory-eviction-tenacity'    => 'Latenza accettata durante l\'evizione (0-100).',
    'maxmemory-policy'               => 'Politica di evizione quando si raggiunge maxmemory.',
    'maxmemory-samples'              => 'Campioni analizzati per LRU/LFU/TTL (precisione vs CPU).',
    'min-replicas-max-lag'           => 'Lag massimo in secondi delle repliche per le scritture.',
    'min-replicas-to-write'          => 'Scritture solo con N repliche collegate.',
    'notify-keyspace-events'         => 'Eventi keyspace notificati (es. KEA).',
    'pidfile'                        => 'Percorso del file PID.',
    'port'                           => 'Porta TCP di ascolto (0 = disabilita TCP).',
    'proc-title-template'            => 'Template del titolo del processo.',
    'propagate-error-behavior'       => 'Comportamento su errore di propagazione (ignore/panic).',
    'protected-mode'                 => 'Protezione accessi non autenticati da reti esterne.',
    'pubsub-command-whitelist'       => 'Comandi consentiti nei canali pub/sub.',
    'rdb-del-sync-files'             => 'Rimuove i file RDB temporanei dopo il sync.',
    'rdbchecksum'                    => 'Checksum CRC64 nei file RDB.',
    'rdbcompression'                 => 'Compressione LZF dei file RDB.',
    'rename-command'                 => 'Rinomina/disabilita un comando.',
    'repl-backlog-size'              => 'Dimensione del backlog di replica.',
    'repl-backlog-ttl'               => 'TTL del backlog di replica in secondi.',
    'repl-data-to-disk'              => 'Le repliche scrivono i dati su disco (Redis 8).',
    'repl-disable-tcp-nodelay'       => 'Disabilita TCP_NODELAY sul link di replica.',
    'repl-diskless-load'             => 'Modalità di caricamento diskless per le repliche.',
    'repl-diskless-load-swapdb'      => 'Caricamento diskless con swapdb (Redis 8).',
    'repl-diskless-sync'             => 'Sync di replica diskless (senza dump su disco).',
    'repl-diskless-sync-delay'       => 'Ritardo per aggregare repliche nel sync diskless.',
    'repl-full-sync-cycle'           => 'Ciclo di full sync automatico (Redis 8).',
    'repl-ping-replica-period'       => 'Periodo PING verso il master (secondi).',
    'repl-timeout'                   => 'Timeout di replica in secondi.',
    'replica-announce-ip'            => 'IP annunciato dalla replica.',
    'replica-announce-port'          => 'Porta annunciata dalla replica.',
    'replica-lazy-flush'             => 'Flush lazy del dataset della replica al primo sync.',
    'replica-priority'               => 'Priorità della replica per il failover.',
    'replica-read-only'              => 'Le repliche accettano solo letture.',
    'replica-serve-stale-data'       => 'Le repliche servono dati anche se scollegate dal master.',
    'replicaof'                      => 'Replica da un master (host port).',
    'requirepass'                    => 'Password di autenticazione (utente default).',
    'sanitize-dump-payload'          => 'Sanificazione payload RDB per sicurezza.',
    'save'                           => 'Politica di snapshot RDB (es. \'900 1 300 10\').',
    'set-max-intset-entries'         => 'Soglia entry set per passare da intset a hashtable.',
    'set-max-listpack-entries'       => 'Soglia entry set per listpack.',
    'shutdown-timeout'               => 'Timeout per lo shutdown con persistenza finale.',
    'slowlog-log-slower-than'        => 'Soglia in microsecondi per lo slow log (0 = registra tutto).',
    'slowlog-max-len'                => 'Lunghezza massima dello slow log.',
    'socket-mark-accept-id'          => 'SO_MARK per i socket accettati.',
    'socket-mark-id'                 => 'SO_MARK per i socket in uscita.',
    'stop-writes-on-bgsave-error'    => 'Blocca le scritture se il salvataggio RDB fallisce.',
    'stream-node-max-bytes'          => 'Dimensione massima di un nodo di stream.',
    'stream-node-max-entries'        => 'Numero massimo di entry in un nodo di stream.',
    'supervised'                     => 'Modalità di supervisione (systemd/upstart/auto/no).',
    'syslog-enabled'                 => 'Inoltra i log a syslog.',
    'tcp-backlog'                    => 'Dimensione backlog socket in ascolto.',
    'tcp-keepalive'                  => 'Intervallo keepalive TCP in secondi (0 = disabilitato).',
    'timeout'                        => 'Timeout di chiusura connessioni client inattive (0 = mai).',
    'tls-auth-clients'               => 'Richiede certificati client TLS (yes/no/optional).',
    'tls-ca-cert-file'               => 'File CA TLS per autenticazione client.',
    'tls-cert-file'                  => 'File certificato TLS.',
    'tls-cluster'                    => 'Usa TLS per i link cluster.',
    'tls-key-file'                   => 'File chiave privata TLS.',
    'tls-port'                       => 'Porta TLS di ascolto (0 = disabilitata).',
    'tls-replication'                => 'Usa TLS per i link di replica.',
    'unixsocket'                     => 'Percorso socket UNIX (vuoto = disabilitato).',
    'unixsocketperm'                 => 'Permessi del socket UNIX.',
    'zset-max-listpack-entries'      => 'Soglia entry zset per listpack.',
    'zset-max-listpack-value'        => 'Soglia dimensione valore zset per listpack.',
);

# ---------------------------------------------------------------------------
# Migrazioni: elenco ordinato di hash {name, kind, to?, since, note?}
# ---------------------------------------------------------------------------
our @MIGRATIONS = (
    { name => 'slaveof', kind => 'renamed', to => 'replicaof', since => '5.0.0' },
    { name => 'slave-serve-stale-data', kind => 'renamed', to => 'replica-serve-stale-data', since => '5.0.0' },
    { name => 'slave-read-only', kind => 'renamed', to => 'replica-read-only', since => '5.0.0' },
    { name => 'slave-priority', kind => 'renamed', to => 'replica-priority', since => '5.0.0' },
    { name => 'slave-announce-ip', kind => 'renamed', to => 'replica-announce-ip', since => '5.0.0' },
    { name => 'slave-announce-port', kind => 'renamed', to => 'replica-announce-port', since => '5.0.0' },
    { name => 'slave-lazy-flush', kind => 'renamed', to => 'replica-lazy-flush', since => '5.0.0' },
    { name => 'repl-slave-ignore-maxmemory', kind => 'renamed', to => 'replica-ignore-maxmemory', since => '5.0.0' },
    { name => 'maxmemory-samples', kind => 'note', since => '7.0.0', note => 'valore massimo aumentato a 64 in 7.0' },
    { name => 'hash-max-ziplist-entries', kind => 'renamed', to => 'hash-max-listpack-entries', since => '7.0.0' },
    { name => 'hash-max-ziplist-value', kind => 'renamed', to => 'hash-max-listpack-value', since => '7.0.0' },
    { name => 'zset-max-ziplist-entries', kind => 'renamed', to => 'zset-max-listpack-entries', since => '7.0.0' },
    { name => 'zset-max-ziplist-value', kind => 'renamed', to => 'zset-max-listpack-value', since => '7.0.0' },
    { name => 'list-max-ziplist-size', kind => 'renamed', to => 'list-max-listpack-size', since => '7.0.0' },
    { name => 'set-max-intset-entries', kind => 'renamed', to => 'set-max-listpack-entries', since => '7.0.0' },
    { name => 'maxmemory-clients', kind => 'removed', since => '7.0.0', note => 'rimosso in 7.0' },
    { name => 'rdb-del-sync-files', kind => 'deprecated', since => '7.0.0', note => 'non più necessario, dump RDB su file temporanei' },
    { name => 'lua-replicate-commands', kind => 'deprecated', since => '7.0.0', note => 'comportamento sempre abilitato' },
    { name => 'appendfilename', kind => 'note', since => '7.0.0', note => 'in 7.0+ i file AOF sono in appenddirname' },
    { name => 'cluster-slave-validity-factor', kind => 'renamed', to => 'cluster-replica-validity-factor', since => '5.0.0' },
    { name => 'io-threads-do-reads', kind => 'deprecated', since => '8.0.0', note => 'in 8.0 le letture usano sempre gli io-threads quando abilitati' },
    { name => 'repl-diskless-sync-delay', kind => 'note', since => '7.0.0', note => 'ridefinito come durata massima in 7.0' },
);

our %MIGRATIONS_BY_NAME = map { $_->{name} => $_ } @MIGRATIONS;

# ---------------------------------------------------------------------------
# Interrogazione del catalogo
# ---------------------------------------------------------------------------

sub section_for {
    my ($name) = @_;
    my $n = lc(defined $name ? $name : '');
    # L'ordine di %SECTION_MAP in Perl non e' deterministico: si usa l'ordine
    # di dichiarazione, identico a quello del dizionario Python.
    for my $sec (section_order()) {
        for my $p (@{ $SECTION_MAP{$sec} }) {
            if ($p =~ /-$/) {
                return $sec if index($n, $p) == 0;
            } elsif ($n eq $p) {
                return $sec;
            }
        }
    }
    return 'Advanced';
}

# Ordine di dichiarazione delle sezioni (equivalente all'ordine del dizionario
# Python, che e' garantito dalla 3.7).
my @SECTION_ORDER = ('General', 'Network', 'TLS', 'Security', 'Clients', 'Memory', 'Lazy Freeing', 'Threads', 'Persistence', 'Replication', 'Cluster', 'Modules', 'Scripting', 'Functions', 'Keyspace', 'Pub/Sub', 'Streams', 'Slow Log', 'Latency', 'Event Notification', 'Debugging', 'Logging', 'Performance', 'Advanced');

sub section_order {
    return grep { exists $SECTION_MAP{$_} } @SECTION_ORDER;
}

sub description_for {
    my ($name) = @_;
    return $DESCRIPTIONS{ lc(defined $name ? $name : '') };
}

sub enum_for {
    my ($name) = @_;
    my $e = $ENUMS{ lc(defined $name ? $name : '') };
    # In Python un enum vuoto e' None (falsy): stessa semantica qui.
    return undef if !defined $e || !@$e;
    return $e;
}

sub migrations {
    return \@MIGRATIONS;
}

sub migrate_hint {
    my ($name) = @_;
    my $n = lc(defined $name ? $name : '');
    my $m = $MIGRATIONS_BY_NAME{$n};
    if (!$m) {
        # rinomina inversa: cerchiamo chi ha 'to' == name per segnalare l'alias
        for my $cand (@MIGRATIONS) {
            if (defined $cand->{to} && $cand->{to} eq $n) {
                return { kind => 'alias-of', from => $cand->{name},
                         since => $cand->{since} };
            }
        }
        return undef;
    }
    return { %$m };
}

sub restart_recommended {
    my ($name) = @_;
    return $RESTART_RECOMMENDED{ lc(defined $name ? $name : '') } ? 1 : 0;
}

# Inferenza del tipo dai valori osservati (usata dalla calibrazione)
my $BYTES_RE = qr/^\d+\s*(b|k|kb|m|mb|g|gb|t|tb)$/i;
my $INT_RE   = qr/^-?\d+$/;
my $DUR_RE   = qr/^-?\d+\s*(ms|s)$/i;

sub infer_type {
    my ($name, $value) = @_;
    my $n = lc(defined $name ? $name : '');
    my $v = defined $value ? "$value" : '';

    return 'enum' if exists $ENUMS{$n};
    return 'bool' if $v eq 'yes' || $v eq 'no';

    my %SPECIAL = map { $_ => 1 } qw(
        save client-output-buffer-limit rename-command user
        bind notify-keyspace-events save-params
    );
    return 'special' if $SPECIAL{$n};

    my %BYTES = map { $_ => 1 } qw(
        maxmemory client-query-buffer-limit repl-backlog-size
        stream-node-max-bytes hll-sparse-max-bytes
        repl-diskless-sync-max-replicas
    );
    return 'bytes' if $BYTES{$n};
    return 'bytes' if $v =~ $BYTES_RE;

    my %DURATION = map { $_ => 1 } qw(
        lua-time-limit busy-reply-threshold slowlog-log-slower-than
        repl-timeout latency-monitor-threshold tcp-keepalive
        shutdown-timeout cluster-node-timeout repl-ping-replica-period
        repl-diskless-sync-delay repl-backlog-ttl replica-timeout
    );
    return 'duration' if $DURATION{$n};
    return 'duration' if $v =~ $DUR_RE;

    return 'int' if $v =~ $INT_RE;
    return 'string';
}

# Esporta il catalogo statico (per la GUI / diagnostica).
sub save_overlay {
    my %enums;
    for my $k (keys %ENUMS) {
        $enums{$k} = $ENUMS{$k} if $ENUMS{$k} && @{ $ENUMS{$k} };
    }
    return {
        sections            => { %SECTION_MAP },
        enums               => \%enums,
        restart_recommended => [ sort keys %RESTART_RECOMMENDED ],
        descriptions        => { %DESCRIPTIONS },
        migrations          => [ @MIGRATIONS ],
    };
}

1;
