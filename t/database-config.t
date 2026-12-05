use strict;
use warnings;
use Test::More;
use Rex::Repositorio::Database;

local $ENV{REPOSITORIO_DB_DSN};
my $db = 'Rex::Repositorio::Database';

is $db->connection_dsn({DatabasePort => 55432}), undef, 'a preferred port does not enable the database';
is $db->connection_dsn({DatabaseName => 'repositorio'}),
  'dbi:Pg:dbname=repositorio;host=127.0.0.1;port=5432', 'defaults to loopback TCP';

my $config = {
  DatabaseName => 'repo-staging',
  DatabaseHost => 'db.example.net',
  DatabasePort => 55432,
  DatabaseSSLMode => 'verify-full',
};
is $db->connection_dsn($config), 'dbi:Pg:dbname=repo-staging;host=db.example.net;port=55432;sslmode=verify-full',
  'uses the configured host, port and TLS mode';
is $db->connection_dsn({DatabaseName => 'repositorio', DatabaseHost => '::1'}),
  'dbi:Pg:dbname=repositorio;host=::1;port=5432', 'accepts an IPv6 address';

for my $port (0, 65536, '5432;host=example.net') {
  eval { $db->connection_dsn({%$config, DatabasePort => $port}) };
  like $@, qr/DatabasePort must be an integer/, "rejects invalid database port $port";
}

{
  local $ENV{REPOSITORIO_DB_DSN} = 'dbi:Pg:dbname=existing;host=/tmp/socket';
  is $db->connection_dsn({DatabaseName => 'repo-staging', DatabasePort => 0}),
    $ENV{REPOSITORIO_DB_DSN}, 'an explicit DSN takes precedence and preserves Unix socket support';
}

done_testing;
