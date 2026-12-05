use strict;
use warnings;
use utf8;

use Digest::SHA 'sha256_hex';
use File::Path 'make_path';
use File::Temp 'tempdir';
use IO::Compress::Zip 'zip';
use JSON::XS 'encode_json';
use Test::Mojo;
use Test::More;
use Time::HiRes 'sleep';
use Rex::Repositorio::Database;
use Rex::Repositorio::Server::Docker::Store;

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

my $admin_path = '/_repositorio/admin';
my $operations = "$admin_path/operations";
$app->post_ok("$admin_path/mirrors" => json => {name => 'extra', type => 'Yum', url => 'https://packages.example.invalid'})
  ->status_is(401);
$app->post_ok("$admin_path/mirrors" => $headers => json => {name => 'extra', type => 'Yum', url => 'file:///tmp'})
  ->status_is(400);
$app->post_ok("$admin_path/mirrors" => $headers => json => {name => 'extra', type => 'Yum', url => 'https://packages.example.invalid/'})
  ->status_is(201)->json_is('/repository', 'extra');
is($db->repositories->{extra}->{local}, 'extra', 'mirror is stored in PostgreSQL');
$app->get_ok($inventory_path => $headers)->status_is(200)->json_is('/repositories/1/name', 'extra');

open my $package, '>', "$root/head/apt/package.deb" or die $!;
print {$package} 'fixture package';
close $package or die $!;

my $wait_for_operation = sub {
  my ($payload) = @_;
  $app->post_ok($operations => $headers => json => $payload)->status_is(202);
  my $id = $app->tx->res->json->{id};
  return unless defined $id;
  for (1 .. 100) {
    my $report = $app->ua->get($operations => $headers)->result->json;
    my ($job) = grep { $_->{id} eq $id } @{ $report->{recent} // [] };
    return $job if $job && $job->{state} !~ /\A(?:queued|running)\z/;
    sleep(0.05);
  }
  return;
};

$app->post_ok($operations => $headers => json => {repository => 'apt', kind => 'delete_snapshot', tag => 'head'})->status_is(400);
my $snapshot = $wait_for_operation->({repository => 'apt', kind => 'snapshot', source => 'head', tag => 'new-release'});
is($snapshot->{state}, 'succeeded', 'snapshot job completed') or diag explain $snapshot;
my @head_stat = stat "$root/head/apt/package.deb";
my @snapshot_stat = stat "$root/new-release/apt/package.deb";
ok(@snapshot_stat && $head_stat[1] == $snapshot_stat[1], 'snapshot reuses the same inode');
my $storage = $wait_for_operation->({repository => 'apt', kind => 'storage'});
is($storage->{state}, 'succeeded', 'storage measurement completed') or diag explain $storage;
is(0 + $db->operations->{storage}->[0]->{bytes}, $head_stat[12] * 512, 'storage measurement counts hardlinks once');
my $deleted = $wait_for_operation->({repository => 'apt', kind => 'delete_snapshot', tag => 'new-release'});
is($deleted->{state}, 'succeeded', 'snapshot was removed') or diag explain $deleted;
ok(!-e "$root/new-release/apt" && -e "$root/head/apt/package.deb", 'removing a snapshot preserves head');

my $upstream = Test::Mojo->new('Mojolicious');
my $payload = 'local mirror fixture';
my $index = "Package: example\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/example.deb\n"
  . 'Size: ' . length($payload) . "\nSHA256: " . sha256_hex($payload) . "\n";
my $release = "Suite: stable\nSHA256:\n " . sha256_hex($index) . ' ' . length($index) . " main/binary-amd64/Packages\n";
$upstream->app->routes->get('/dists/stable/Release')->to(cb => sub { shift->render(data => $release) });
$upstream->app->routes->get('/dists/stable/main/binary-amd64/Packages')->to(cb => sub { shift->render(data => $index) });
$upstream->app->routes->get('/pool/example.deb')->to(cb => sub { shift->render(data => $payload) });
my $mirror_url = $upstream->ua->server->url->to_string;
$app->post_ok("$admin_path/mirrors" => $headers => json => {
  name => 'synced', type => 'Apt', url => $mirror_url, arch => 'amd64', dist => 'stable', component => 'main',
})->status_is(201);
my $mirror = $wait_for_operation->({repository => 'synced', kind => 'mirror'});
is($mirror->{state}, 'succeeded', 'mirror job fetched a verified package from the fixture') or diag explain $mirror;
ok(-f "$root/head/synced/pool/example.deb", 'mirror published the local package');
is($db->operations->{daily}->[0]->{succeeded}, 1, 'successful mirror job appears in statistics');

$db->import_repositories({registry => {type => 'Docker', local => 'oci-data'}});
my $store = Rex::Repositorio::Server::Docker::Store->new(root => "$root/head/oci-data/oci");
my $image_dir = $store->repository('demo/web');
my $manifest = '{"schemaVersion":2}';
my $digest = $store->digest($manifest);
$store->save_manifest($image_dir, 'latest', $digest, 'application/vnd.oci.image.manifest.v1+json', $manifest);
$store->save_manifest($image_dir, 'stable', $digest, 'application/vnd.oci.image.manifest.v1+json', $manifest);
$app->get_ok("$admin_path/registry?registry=registry&image=demo%2Fweb&tag=latest" => $headers)
  ->status_is(200)->json_is('/tags/0/digest', $digest)->json_is('/manifest/content/schemaVersion', 2);
$app->delete_ok("$admin_path/registry/tag" => $headers => json => {
  registry => 'registry', image => 'demo/web', tag => 'latest', digest => 'sha256:' . ('a' x 64),
})->status_is(409);
$app->delete_ok("$admin_path/registry/tag" => $headers => json => {
  registry => 'registry', image => 'demo/web', tag => 'latest', digest => $digest,
})->status_is(204);
ok(!defined $store->manifest_digest($image_dir, 'latest'), 'selected tag was removed');
is($store->manifest_digest($image_dir, 'stable'), $digest, 'other tag still points to its manifest');
ok($store->manifest_exists($image_dir, $digest), 'tag removal does not delete the manifest');

$app->put_ok("$admin_path/security/source" => $headers => json => {
  repository => 'apt', mode => 'osv', ecosystem => 'Debian:13',
})->status_is(204);
my $osv_doc = encode_json({
  id => 'DEMO-TEST-1', summary => 'Synthetic advisory',
  affected => [{package => {ecosystem => 'Debian:13', name => 'example'}, versions => ['1.0']}],
});
my $archive = "$root/osv.zip";
zip \$osv_doc => $archive, Name => 'advisory.json' or die 'Cannot write OSV test data';
$db->import_repositories({apt => {%{ $db->repositories->{apt} }, dist => 'stable', errata_archive => $archive}});
my $imported = $wait_for_operation->({repository => 'apt', kind => 'osv'});
is($imported->{state}, 'succeeded', 'configured OSV archive was imported') or diag explain $imported;
$app->get_ok("$admin_path/security?repository=apt&tag=head&package=example&arch=arm64&version=1.0" => $headers)
  ->status_is(200)->json_is('/sources/0/ecosystem', 'Debian:13')
  ->json_is('/report/status', 'affected')->json_is('/report/advisories/0/id', 'DEMO-TEST-1');
$app->put_ok("$admin_path/security/source" => $headers => json => {
  repository => 'apt', mode => 'osv', ecosystem => 'Debian:12',
})->status_is(204);
ok(!exists $db->repositories->{apt}->{errata_archive}, 'changing an ecosystem clears the stale archive setting');

$app->delete_ok($session_path => $headers)->status_is(204);
$app->get_ok($inventory_path => $headers)->status_is(401);

my $expired = $db->login('maintainer', $password)->{token};
$setup->do("UPDATE $schema.repositorio_sessions SET expires_at = CURRENT_TIMESTAMP - INTERVAL '1 minute'");
$app->get_ok($inventory_path => {Authorization => "Bearer $expired"})->status_is(401);
ok(!defined $db->login('maintainer', 'wrong-password'), 'invalid password is rejected')
  for 1 .. 5;
ok(!defined $db->login('maintainer', $password), 'repeated failures temporarily lock sign-in');

done_testing;
