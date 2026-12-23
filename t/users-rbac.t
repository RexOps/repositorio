use strict;
use warnings;
use utf8;

use File::Temp 'tempdir';
use JSON::XS qw(encode_json);
use Mojo::JSON qw(true false);
use Test::Mojo;
use Test::More;
use Rex::Repositorio::Database;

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
my $schema = $setup->quote_identifier('repositorio_rbac_test_' . $$ . '_' . time);
$setup->do("CREATE SCHEMA $schema");
END { $setup->do("DROP SCHEMA $schema CASCADE") if $setup && $schema }

local $ENV{PGOPTIONS} = join ' ', grep { length } ($ENV{PGOPTIONS} // '', "-c search_path=$schema");
my $db = Rex::Repositorio::Database->connect_from_env;
ok($db->initialize, 'initialized schema with RBAC columns and anonymous defaults');

# 1. Defaults & reserved anonymous username
is($db->create_admin('RootAdmin', 'AdminPasswort-12345'), 'rootadmin', 'created initial admin');
my $admin_record = $db->get_user('rootadmin');
is_deeply($admin_record->{roles}, ['admin'], 'create_admin grants admin role');
is($admin_record->{status}, 'active', 'created admin is active');

my $anon_default = $db->get_anonymous_config;
is($anon_default->{enabled}, 0, 'anonymous is disabled by default');
is_deeply($anon_default->{roles}, ['read_only'], 'anonymous defaults to read_only');

eval { $db->create_admin('anonymous', 'AdminPasswort-12345') };
like($@, qr/reserved/i, 'create_admin rejects reserved username anonymous');
eval { $db->create_user('anonymous', 'AdminPasswort-12345', roles => ['repository_manager']) };
like($@, qr/reserved/i, 'create_user rejects reserved username anonymous');
ok(!$db->login('anonymous', 'AdminPasswort-12345'), 'login rejects anonymous');

my $root = tempdir(CLEANUP => 1);
local $ENV{REPO_CONFIG} = encode_json({RepositoryRoot => $root, Repository => {}});
my $app = Test::Mojo->new('Rex::Repositorio::Server::Yum');
my $base = '/_repositorio/admin';

# 2. Unauthenticated access rejected while anonymous is disabled
$app->get_ok("$base/session")->status_is(401)->json_is('/anonymousEnabled', false);
$app->get_ok("$base/repositories")->status_is(401);
$app->get_ok("$base/users")->status_is(401);

# Helper to login
my $login = sub {
  my ($u, $p) = @_;
  $app->post_ok("$base/session" => json => {username => $u, password => $p})->status_is(201);
  return $app->tx->res->json->{token};
};

my $admin_token = $login->('rootadmin', 'AdminPasswort-12345');
my $admin_auth = {Authorization => "Bearer $admin_token"};

$app->get_ok("$base/session" => $admin_auth)
  ->status_is(200)
  ->json_is('/authenticated', true)
  ->json_is('/isAnonymous', false)
  ->json_is('/username', 'rootadmin')
  ->json_is('/roles', ['admin'])
  ->json_is('/permissions/usersManage', true)
  ->json_is('/permissions/tokensManageAll', true)
  ->json_is('/anonymousEnabled', false);

# 3. Admin CRUD with dotted usernames and multi-role assignment
$app->post_ok("$base/users" => $admin_auth => json => {
  username => 'anonymous', password => 'SecretPassword-123', roles => ['repository_manager'],
})->status_is(400);

$app->post_ok("$base/users" => $admin_auth => json => {
  username => 'm.weber', password => 'RepoPassword-12345', roles => ['repository_manager'],
})->status_is(201)
  ->json_is('/username', 'm.weber')
  ->json_is('/roles', ['repository_manager'])
  ->json_is('/status', 'active');

$app->post_ok("$base/users" => $admin_auth => json => {
  username => 's.klein', password => 'InfraPassword-12345', roles => ['service_tree_manager'],
})->status_is(201)
  ->json_is('/username', 's.klein');

$app->post_ok("$base/users" => $admin_auth => json => {
  username => 'k.hoffmann', password => 'ComboPassword-12345', roles => ['repository_manager', 'service_tree_manager'],
})->status_is(201)
  ->json_is('/username', 'k.hoffmann')
  ->json_is('/roles', ['repository_manager', 'service_tree_manager']);

# Duplicate user rejected with 409
$app->post_ok("$base/users" => $admin_auth => json => {
  username => 'm.weber', password => 'RepoPassword-12345', roles => ['repository_manager'],
})->status_is(409);

$app->get_ok("$base/users" => $admin_auth)
  ->status_is(200)
  ->json_is('/anonymous/enabled', false)
  ->json_is('/anonymous/roles', ['read_only']);
is(scalar @{ $app->tx->res->json->{users} }, 4, 'listed all 4 users');

# Self-protection & last-admin protection
$app->put_ok("$base/users/rootadmin" => $admin_auth => json => {disabled => true})->status_is(400);
$app->put_ok("$base/users/rootadmin" => $admin_auth => json => {roles => ['repository_manager']})->status_is(400);
$app->delete_ok("$base/users/rootadmin" => $admin_auth)->status_is(400);

# 4. Role-based enforcement across endpoints
my $repo_auth = {Authorization => 'Bearer ' . $login->('m.weber', 'RepoPassword-12345')};
my $infra_auth = {Authorization => 'Bearer ' . $login->('s.klein', 'InfraPassword-12345')};
my $combo_auth = {Authorization => 'Bearer ' . $login->('k.hoffmann', 'ComboPassword-12345')};

# repository_manager
$app->get_ok("$base/repositories" => $repo_auth)->status_is(200);
$app->get_ok("$base/infrastructure" => $repo_auth)->status_is(200);
$app->get_ok("$base/registry" => $repo_auth)->status_is(200);
$app->get_ok("$base/security" => $repo_auth)->status_is(200);
$app->post_ok("$base/mirrors" => $repo_auth => json => {
  name => 'repo-mgr-mirror', type => 'Yum', url => 'https://packages.example.invalid/',
})->status_is(201);
$app->post_ok("$base/operations" => $repo_auth => json => {
  repository => 'repo-mgr-mirror', kind => 'storage',
})->status_is(403);
$app->post_ok("$base/infrastructure/nodes" => $repo_auth => json => {
  kind => 'group', name => 'denied-by-role',
})->status_is(403);
$app->get_ok("$base/users" => $repo_auth)->status_is(403);

# service_tree_manager
$app->get_ok("$base/repositories" => $infra_auth)->status_is(200);
$app->get_ok("$base/registry" => $infra_auth)->status_is(200);
$app->get_ok("$base/security" => $infra_auth)->status_is(200);
$app->post_ok("$base/infrastructure/nodes" => $infra_auth => json => {
  kind => 'group', name => 'infra-mgr-group',
})->status_is(201);
my $infra_group_id = $app->tx->res->json->{id};
$app->post_ok("$base/mirrors" => $infra_auth => json => {
  name => 'denied-mirror', type => 'Yum', url => 'https://packages.example.invalid/',
})->status_is(403);
$app->put_ok("$base/security/source" => $infra_auth => json => {
  repository => 'repo-mgr-mirror', mode => 'none',
})->status_is(403);
$app->get_ok("$base/users" => $infra_auth)->status_is(403);

# combined repository_manager + service_tree_manager
$app->post_ok("$base/mirrors" => $combo_auth => json => {
  name => 'combo-mirror', type => 'Yum', url => 'https://packages.example.invalid/',
})->status_is(201);
$app->post_ok("$base/infrastructure/nodes" => $combo_auth => json => {
  kind => 'group', name => 'combo-group',
})->status_is(201);
$app->post_ok("$base/operations" => $combo_auth => json => {
  repository => 'combo-mirror', kind => 'storage',
})->status_is(403);
$app->get_ok("$base/users" => $combo_auth)->status_is(403);

# 5. Role-scoped API tokens
$app->post_ok("$base/tokens" => $admin_auth => json => {
  name => 'admin-owned', scope => 'admin', expiresInDays => 30,
})->status_is(201);
my $admin_tok_id = $app->tx->res->json->{id};

$app->post_ok("$base/tokens" => $repo_auth => json => {
  name => 'repo-denied-admin', scope => 'admin', expiresInDays => 30,
})->status_is(403);
$app->post_ok("$base/tokens" => $repo_auth => json => {
  name => 'repo-denied-infra', scope => 'infrastructure', expiresInDays => 30,
})->status_is(403);
$app->post_ok("$base/tokens" => $repo_auth => json => {
  name => 'repo-agent', scope => 'repository', expiresInDays => 30,
})->status_is(201)->json_is('/scope', 'repository');
my $repo_tok_id = $app->tx->res->json->{id};
my $repo_jwt = $app->tx->res->json->{token};
my $repo_jwt_auth = {Authorization => "Bearer $repo_jwt"};

# repository JWT is strictly isolated to repository endpoints
$app->get_ok("$base/repositories" => $repo_jwt_auth)->status_is(200);
$app->get_ok("$base/registry" => $repo_jwt_auth)->status_is(200);
$app->get_ok("$base/security" => $repo_jwt_auth)->status_is(200);
$app->get_ok("$base/infrastructure" => $repo_jwt_auth)->status_is(403);
$app->get_ok("$base/tokens" => $repo_jwt_auth)->status_is(403);
$app->get_ok("$base/users" => $repo_jwt_auth)->status_is(403);

# repository_manager only lists & revokes own tokens
$app->get_ok("$base/tokens" => $repo_auth)
  ->status_is(200)
  ->json_is('/allowedScopes', ['repository']);
is(scalar @{ $app->tx->res->json->{tokens} }, 1, 'repository_manager sees only own token');
is($app->tx->res->json->{tokens}->[0]->{id}, $repo_tok_id, 'sees own token id');
$app->delete_ok("$base/tokens/$admin_tok_id" => $repo_auth)->status_is(404);

# Removing a role immediately invalidates JWTs of that scope
$app->put_ok("$base/users/m.weber" => $admin_auth => json => {
  roles => ['service_tree_manager'],
})->status_is(200)->json_is('/roles', ['service_tree_manager']);
$app->get_ok("$base/repositories" => $repo_jwt_auth)->status_is(401);

# Restore m.weber role, then test disable + password reset + session revocation
$app->put_ok("$base/users/m.weber" => $admin_auth => json => {
  roles => ['repository_manager'],
  disabled => true,
})->status_is(200)->json_is('/status', 'disabled');
$app->get_ok("$base/repositories" => $repo_auth)->status_is(401);
$app->get_ok("$base/repositories" => $repo_jwt_auth)->status_is(401);
$app->post_ok("$base/session" => json => {
  username => 'm.weber', password => 'RepoPassword-12345',
})->status_is(401);

# Re-enable with password reset & revokeSessions
$app->put_ok("$base/users/s.klein" => $admin_auth => json => {
  password => 'NewInfraPassword-98765',
  revokeSessions => true,
})->status_is(200);
$app->get_ok("$base/infrastructure" => $infra_auth)->status_is(401);
my $new_infra_auth = {Authorization => 'Bearer ' . $login->('s.klein', 'NewInfraPassword-98765')};
$app->delete_ok("$base/infrastructure/nodes/$infra_group_id" => $new_infra_auth)->status_is(204);

# Delete dotted user k.hoffmann
$app->delete_ok("$base/users/k.hoffmann" => $admin_auth)->status_is(204);
$app->get_ok("$base/repositories" => $combo_auth)->status_is(401);

# 6. anonymous system user configuration & enforcement
$app->put_ok("$base/users/anonymous" => $admin_auth => json => {
  enabled => true, roles => [],
})->status_is(400);

$app->put_ok("$base/users/anonymous" => $admin_auth => json => {
  enabled => true, roles => ['read_only'],
})->status_is(200)
  ->json_is('/enabled', true)
  ->json_is('/roles', ['read_only']);

# Unauthenticated read access now works as anonymous
$app->get_ok("$base/session")
  ->status_is(200)
  ->json_is('/authenticated', false)
  ->json_is('/isAnonymous', true)
  ->json_is('/username', 'anonymous')
  ->json_is('/roles', ['read_only'])
  ->json_is('/permissions/repositoriesRead', true)
  ->json_is('/permissions/repositoriesManage', false)
  ->json_is('/permissions/tokensAccess', false)
  ->json_is('/permissions/usersManage', false);
$app->get_ok("$base/repositories")->status_is(200)->json_is('/username', 'anonymous');
$app->get_ok("$base/operations")->status_is(200);
$app->get_ok("$base/registry")->status_is(200);
$app->get_ok("$base/security")->status_is(200);
$app->get_ok("$base/infrastructure")->status_is(200)->json_is('/username', 'anonymous');

# Mutations, tokens, and users are forbidden for read_only anonymous
$app->post_ok("$base/mirrors" => json => {
  name => 'anon-denied', type => 'Yum', url => 'https://packages.example.invalid/',
})->status_is(403);
$app->post_ok("$base/infrastructure/nodes" => json => {
  kind => 'group', name => 'anon-denied-group',
})->status_is(403);
$app->get_ok("$base/tokens")->status_is(403);
$app->post_ok("$base/tokens" => json => {name => 'anon-tok', scope => 'infrastructure'})->status_is(403);
$app->get_ok("$base/users")->status_is(403);

# Grant repository_manager role to anonymous
$app->put_ok("$base/users/anonymous" => $admin_auth => json => {
  enabled => true, roles => ['repository_manager'],
})->status_is(200)
  ->json_is('/roles', ['repository_manager']);
$app->post_ok("$base/mirrors" => json => {
  name => 'anon-allowed-mirror', type => 'Yum', url => 'https://packages.example.invalid/',
})->status_is(201);
$app->post_ok("$base/infrastructure/nodes" => json => {
  kind => 'group', name => 'anon-still-denied',
})->status_is(403);
$app->get_ok("$base/tokens")->status_is(403);
$app->get_ok("$base/users")->status_is(403);

# Disable anonymous again -> unauthenticated requests return 401
$app->put_ok("$base/users/anonymous" => $admin_auth => json => {
  enabled => false, roles => ['read_only'],
})->status_is(200)
  ->json_is('/enabled', false);
$app->get_ok("$base/session")->status_is(401)->json_is('/anonymousEnabled', false);
$app->get_ok("$base/repositories")->status_is(401);

done_testing();
