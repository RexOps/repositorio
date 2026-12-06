use strict;
use warnings;
use utf8;

use File::Spec;
use File::Temp 'tempdir';
use FindBin;
use JSON::XS qw(encode_json);
use Test::Mojo;
use Test::More;
use Rex::Repositorio::Database;
use Rex::Repositorio::JWT;

plan skip_all => 'Set REPOSITORIO_TEST_DB_DSN to run PostgreSQL integration tests'
  unless length($ENV{REPOSITORIO_TEST_DB_DSN} // '');

local $ENV{REPOSITORIO_DB_DSN}      = $ENV{REPOSITORIO_TEST_DB_DSN};
local $ENV{REPOSITORIO_DB_USER}     = $ENV{REPOSITORIO_TEST_DB_USER};
local $ENV{REPOSITORIO_DB_PASSWORD} = $ENV{REPOSITORIO_TEST_DB_PASSWORD};
delete local $ENV{REPOSITORIO_JWT_SECRET};

require DBI;
my $setup = DBI->connect($ENV{REPOSITORIO_DB_DSN}, $ENV{REPOSITORIO_DB_USER}, $ENV{REPOSITORIO_DB_PASSWORD}, {
  RaiseError => 1, PrintError => 0,
});
my $schema = $setup->quote_identifier('repositorio_jwt_test_' . $$ . '_' . time);
$setup->do("CREATE SCHEMA $schema");
END { $setup->do("DROP SCHEMA $schema CASCADE") if $setup && $schema }

local $ENV{PGOPTIONS} = join ' ', grep { length } ($ENV{PGOPTIONS} // '', "-c search_path=$schema");
my $db = Rex::Repositorio::Database->connect_from_env;
ok($db->initialize, 'initialized schema with API token tables');
is($db->create_admin('Maintainer', 'Beispielpasswort-Für-Tests'), 'maintainer', 'created admin');

my $root = tempdir(CLEANUP => 1);
local $ENV{REPO_CONFIG} = encode_json({RepositoryRoot => $root, Repository => {}});
my $app = Test::Mojo->new('Rex::Repositorio::Server::Yum');

$app->post_ok('/_repositorio/admin/session' => json => {
  username => 'maintainer',
  password => 'Beispielpasswort-Für-Tests',
})->status_is(201);
my $session_token = $app->tx->res->json->{token};
my $session_auth  = {Authorization => "Bearer $session_token"};

$app->get_ok('/_repositorio/admin/tokens')->status_is(401);

$app->post_ok('/_repositorio/admin/tokens' => $session_auth => json => {
  name => 'bad-scope', scope => 'superuser', expiresInDays => 30,
})->status_is(400);

$app->post_ok('/_repositorio/admin/tokens' => $session_auth => json => {
  name => 'k8s-cluster-agent', scope => 'infrastructure', expiresInDays => 30,
})->status_is(201)
  ->json_is('/name', 'k8s-cluster-agent')
  ->json_is('/username', 'maintainer')
  ->json_is('/scope', 'infrastructure')
  ->json_is('/status', 'active');
my $infra_id  = $app->tx->res->json->{id};
my $infra_jwt = $app->tx->res->json->{token};
like($infra_jwt, qr/\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/, 'issued infrastructure JWT');

$app->post_ok('/_repositorio/admin/tokens' => $session_auth => json => {
  name => 'automation-admin', scope => 'admin', expiresInDays => 7,
})->status_is(201)
  ->json_is('/scope', 'admin');
my $admin_id  = $app->tx->res->json->{id};
my $admin_jwt = $app->tx->res->json->{token};

$app->get_ok('/_repositorio/admin/tokens' => $session_auth)
  ->status_is(200)
  ->json_is('/tokens/0/id', $admin_id)
  ->json_is('/tokens/1/id', $infra_id)
  ->json_hasnt('/tokens/0/token')
  ->json_hasnt('/tokens/1/token')
  ->json_is('/tokens/1/lastUsedAt', undef);

my $infra_auth = {Authorization => "Bearer $infra_jwt"};
my $admin_auth = {Authorization => "Bearer $admin_jwt"};

# Infrastructure-scoped JWT can read and mutate Service Tree resources.
$app->get_ok('/_repositorio/admin/infrastructure' => $infra_auth)
  ->status_is(200)
  ->json_is('/username', 'maintainer');
$app->post_ok('/_repositorio/admin/infrastructure/nodes' => $infra_auth => json => {
  kind => 'group', name => 'k8s-jwt-test', externalId => 'k8s:jwt:group',
})->status_is(201);
my $group_id = $app->tx->res->json->{id};
$app->put_ok("/_repositorio/admin/infrastructure/nodes/$group_id" => $infra_auth => json => {
  name => 'k8s-jwt-renamed',
})->status_is(200);
$app->delete_ok("/_repositorio/admin/infrastructure/nodes/$group_id" => $infra_auth)
  ->status_is(204);

# Infrastructure-scoped JWT cannot access admin-only endpoints.
$app->get_ok('/_repositorio/admin/repositories' => $infra_auth)->status_is(403);
$app->get_ok('/_repositorio/admin/tokens' => $infra_auth)->status_is(403);
$app->post_ok('/_repositorio/admin/tokens' => $infra_auth => json => {name => 'nested', scope => 'admin'})->status_is(403);
$app->delete_ok("/_repositorio/admin/tokens/$admin_id" => $infra_auth)->status_is(403);

# DELETE /session only revokes opaque sessions, not JWTs.
$app->delete_ok('/_repositorio/admin/session' => $infra_auth)->status_is(204);
$app->get_ok('/_repositorio/admin/infrastructure' => $infra_auth)->status_is(200);

# Admin-scoped JWT accesses everything including token management and sees updated lastUsedAt.
$app->get_ok('/_repositorio/admin/repositories' => $admin_auth)->status_is(200);
$app->get_ok('/_repositorio/admin/tokens' => $admin_auth)->status_is(200);
my ($listed_infra) = grep { $_->{id} eq $infra_id } @{ $app->tx->res->json->{tokens} };
ok(defined $listed_infra->{lastUsedAt}, 'lastUsedAt recorded after JWT use');

# Revoking the infrastructure JWT immediately blocks further API calls.
$app->delete_ok("/_repositorio/admin/tokens/$infra_id" => $admin_auth)->status_is(204);
$app->get_ok('/_repositorio/admin/infrastructure' => $infra_auth)->status_is(401);
$app->get_ok('/_repositorio/admin/tokens' => $admin_auth)
  ->status_is(200)
  ->json_is('/tokens/1/status', 'revoked');

# Revoking non-existent token returns 404.
$app->delete_ok('/_repositorio/admin/tokens/999999' => $admin_auth)->status_is(404);

# Expired JWT stored in DB returns 401.
my $expired_jti = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
$setup->do(qq{
  INSERT INTO $schema.repositorio_api_tokens (jti, name, username, scope, expires_at)
  VALUES (?, 'expired-db', 'maintainer', 'infrastructure', CURRENT_TIMESTAMP - INTERVAL '1 hour')
}, undef, $expired_jti);
my $expired_jwt = Rex::Repositorio::JWT->encode({
  sub   => 'maintainer',
  jti   => $expired_jti,
  scope => 'infrastructure',
  iat   => time - 7200,
  exp   => time - 3600,
}, $db->jwt_secret);
$app->get_ok('/_repositorio/admin/infrastructure' => {Authorization => "Bearer $expired_jwt"})->status_is(401);

# Verify CLI --token-create, --token-list, and --token-revoke end-to-end.
my $bin = File::Spec->catfile($FindBin::Bin, '..', 'bin', 'repositorio');
my $cli_jwt = `$^X $bin --token-create=cli-agent --token-user=maintainer --token-scope=infrastructure --token-days=14`;
chomp $cli_jwt;
is($?, 0, 'CLI --token-create exited cleanly');
like($cli_jwt, qr/\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/, 'CLI output is raw JWT');

$app->get_ok('/_repositorio/admin/infrastructure' => {Authorization => "Bearer $cli_jwt"})->status_is(200);

my $list_out = `$^X $bin --token-list`;
is($?, 0, 'CLI --token-list exited cleanly');
like($list_out, qr/cli-agent/, 'CLI --token-list includes newly created token');

my ($cli_id) = $list_out =~ /^([1-9][0-9]*)\s+active\s+infrastructure\s+maintainer\s+.*cli-agent/m;
ok(defined $cli_id, 'parsed CLI token ID from --token-list');

my $revoke_out = `$^X $bin --token-revoke=$cli_id`;
is($?, 0, 'CLI --token-revoke exited cleanly');
like($revoke_out, qr/revoked/, 'CLI --token-revoke confirmed revocation');
$app->get_ok('/_repositorio/admin/infrastructure' => {Authorization => "Bearer $cli_jwt"})->status_is(401);

done_testing();
