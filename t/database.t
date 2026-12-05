use strict;
use warnings;
use utf8;

use Digest::SHA 'sha256_hex';
use File::Path 'make_path';
use File::Temp 'tempdir';
use JSON::XS 'encode_json';
use Test::Mojo;
use Test::More;
use Rex::Repositorio::Database;

plan skip_all => 'Set REPOSITORIO_TEST_DB_DSN to run PostgreSQL integration tests'
  unless length($ENV{REPOSITORIO_TEST_DB_DSN} // '');

local $ENV{REPOSITORIO_DB_DSN} = $ENV{REPOSITORIO_TEST_DB_DSN};
local $ENV{REPOSITORIO_DB_USER} = $ENV{REPOSITORIO_TEST_DB_USER};
local $ENV{REPOSITORIO_DB_PASSWORD} = $ENV{REPOSITORIO_TEST_DB_PASSWORD};

require DBI;
my $setup = DBI->connect($ENV{REPOSITORIO_DB_DSN}, $ENV{REPOSITORIO_DB_USER}, $ENV{REPOSITORIO_DB_PASSWORD}, {
  RaiseError => 1, PrintError => 0,
});
my $schema = $setup->quote_identifier('repositorio_test_' . $$ . '_' . time);
$setup->do("CREATE SCHEMA $schema");
END {
  $setup->do("DROP SCHEMA $schema CASCADE") if $setup && $schema;
}

local $ENV{PGOPTIONS} = join ' ', grep { length } ($ENV{PGOPTIONS} // '', "-c search_path=$schema");
my $db = Rex::Repositorio::Database->connect_from_env;
ok($db->initialize, 'initialized the schema');
ok($db->initialize, 'schema initialization can be repeated');

my $settings = {type => 'Apt', local => 'apt', arch => 'amd64', component => 'main', descriptions => ['München']};
is($db->import_repositories({apt => $settings}), 1, 'imported repository settings');
is_deeply($db->repositories, {apt => $settings}, 'JSONB preserves all repository settings');
my $updated = {%$settings, arch => 'arm64'};
is($db->import_repositories({apt => $updated}), 1, 'import updates an existing repository');
my $import_error = eval {
  $db->import_repositories({new => $settings, z_invalid => {}});
  '';
} // $@;
like($import_error, qr/Invalid repository definition/, 'invalid import fails');
is_deeply($db->repositories, {apt => $updated}, 'a failed import rolls back the full batch');

my $password = 'Beispielpasswort-Für-Tests';
is($db->create_admin('Maintainer', $password), 'maintainer', 'created a normalized administrator name');
my $stored_hash = $setup->selectrow_array("SELECT password_hash FROM $schema.repositorio_admins");
like($stored_hash, qr/^\$argon2id\$/, 'stored an Argon2id hash');

my $root = tempdir(CLEANUP => 1);
make_path("$root/head/apt", "$root/release/apt");
local $ENV{REPO_CONFIG} = encode_json({RepositoryRoot => $root, Repository => $db->repositories});
local $ENV{REPO_NAME} = 'apt';
local $ENV{REPOSITORIO_ADMIN_TOKEN} = 'legacy-test-token';
my $app = Test::Mojo->new('Rex::Repositorio::Server::Yum');
my $session_path = '/_repositorio/admin/session';
my $inventory_path = '/_repositorio/admin/repositories';

$app->get_ok($inventory_path)->status_is(401);
$app->get_ok($inventory_path => {Authorization => 'Bearer legacy-test-token'})->status_is(401);
$app->post_ok($session_path => json => {username => 'maintainer', password => 'wrong-password'})
  ->status_is(401)->header_is('Cache-Control', 'no-store');
$app->post_ok($session_path => json => {username => 'Maintainer', password => $password})
  ->status_is(201)->header_is('Cache-Control', 'no-store')->json_is('/expiresIn', 28800);
my $token = $app->tx->res->json->{token};
like($token, qr/\A[0-9a-f]{64}\z/, 'received an opaque session token');
is($setup->selectrow_array("SELECT token_hash FROM $schema.repositorio_sessions"), sha256_hex($token),
  'only the session token hash is stored');
my $headers = {Authorization => "Bearer $token"};
$app->get_ok($inventory_path => $headers)
  ->status_is(200)->json_is('/username', 'maintainer')->json_is('/repositories/0/architecture', 'arm64')
  ->json_is('/repositories/0/snapshots', ['release']);
$app->delete_ok($session_path => $headers)->status_is(204);
$app->get_ok($inventory_path => $headers)->status_is(401);

my $expired = $db->login('maintainer', $password)->{token};
$setup->do("UPDATE $schema.repositorio_sessions SET expires_at = CURRENT_TIMESTAMP - INTERVAL '1 minute'");
$app->get_ok($inventory_path => {Authorization => "Bearer $expired"})->status_is(401);
ok(!defined $db->login('maintainer', 'wrong-password'), 'invalid password is rejected')
  for 1 .. 5;
ok(!defined $db->login('maintainer', $password), 'repeated failures temporarily lock sign-in');

done_testing;
