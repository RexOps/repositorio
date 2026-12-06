use strict;
use warnings;
use utf8;

use Digest::SHA 'sha256_hex';
use Fcntl qw(LOCK_EX O_CREAT O_RDWR);
use File::Path 'make_path';
use File::Spec;
use File::Temp 'tempdir';
use IO::Compress::Zip 'zip';
use JSON::XS qw(decode_json encode_json);
use Mojo::IOLoop;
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
my $download_settings = "$admin_path/mirrors/download";
$app->put_ok($download_settings => json => {repository => 'extra', ipFamily => 'ipv6'})->status_is(401);
$app->put_ok($download_settings => $headers => json => {repository => 'extra', ipFamily => 'invalid'})->status_is(400);
$app->put_ok($download_settings => $headers => json => {repository => 'extra', downloadTimeout => -1})->status_is(400);
$app->put_ok($download_settings => $headers => json => {repository => 'extra', downloadParallelism => 0})->status_is(400);
$app->put_ok($download_settings => $headers => json => {repository => 'extra', downloadParallelism => 17})->status_is(400);
$app->put_ok($download_settings => $headers => json => {
  repository => 'extra', ipFamily => 'ipv6', downloadTimeout => 60, downloadParallelism => 4,
})->status_is(200);
$app->get_ok($inventory_path => $headers)->status_is(200)
  ->json_is('/repositories/1/download/ipFamily', 'ipv6')->json_is('/repositories/1/download/timeout', 60)
  ->json_is('/repositories/1/download/parallelism', 4);
is($db->repositories->{extra}->{url}, 'https://packages.example.invalid/', 'editing download settings keeps the upstream URL');
$app->put_ok($download_settings => $headers => json => {
  repository => 'extra', ipFamily => 'default', downloadTimeout => '', downloadParallelism => '',
})->status_is(200);
$app->get_ok($inventory_path => $headers)->status_is(200)
  ->json_is('/repositories/1/download/ipFamily', 'default')->json_is('/repositories/1/download/timeout', undef)
  ->json_is('/repositories/1/download/defaultTimeout', 120)->json_is('/repositories/1/download/parallelism', 1);

open my $package, '>', "$root/head/apt/package.deb" or die $!;
print {$package} 'fixture package';
close $package or die $!;

my $wait_for_job = sub {
  my ($id, $ready) = @_;
  return unless defined $id;
  for (1 .. 100) {
    my $report = $app->ua->get($operations => $headers)->result->json;
    my ($job) = grep { $_->{id} eq $id } @{ $report->{recent} // [] };
    return $job if $job && $ready->($job);
    sleep(0.05);
  }
  return;
};
my $finished = sub { shift->{state} !~ /\A(?:queued|running|cancelling)\z/ };
my $wait_for_operation = sub {
  my ($payload) = @_;
  $app->post_ok($operations => $headers => json => $payload)->status_is(202);
  return $wait_for_job->($app->tx->res->json->{id}, $finished);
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

my $long_payload = 'x' x 1000;
my $two_packages = $index . "\nPackage: slow\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/slow.deb\n"
  . 'Size: ' . length($long_payload) . "\nSHA256: " . sha256_hex($long_payload) . "\n";
my $two_package_release = "Suite: stable\nSHA256:\n " . sha256_hex($two_packages)
  . ' ' . length($two_packages) . " main/binary-amd64/Packages\n";
my ($complete_requests, $slow_requests) = (0, 0);
$upstream->app->routes->get('/resume/dists/stable/Release')->to(cb => sub { shift->render(data => $two_package_release) });
$upstream->app->routes->get('/resume/dists/stable/main/binary-amd64/Packages')->to(cb => sub { shift->render(data => $two_packages) });
$upstream->app->routes->get('/resume/pool/example.deb')->to(cb => sub {
  ++$complete_requests;
  shift->render(data => $payload);
});
$upstream->app->routes->get('/resume/pool/slow.deb')->to(cb => sub {
  my $c = shift;
  return $c->render(data => $long_payload) if ++$slow_requests > 1;
  $c->render_later;
  $c->write_chunk('x');
  my $timer = Mojo::IOLoop->recurring(0.15 => sub { $c->write_chunk('x') });
  $c->on(finish => sub { Mojo::IOLoop->remove($timer) });
});
my $resume_url = $upstream->ua->server->url->clone->path('/resume')->to_string;
$app->post_ok("$admin_path/mirrors" => $headers => json => {
  name => 'resumable', type => 'Apt', url => $resume_url, arch => 'amd64', dist => 'stable', component => 'main', sync => 1,
})->status_is(201)->json_has('/id');
my $sync_id = $app->tx->res->json->{id};
ok($wait_for_job->($sync_id, sub { shift->{state} eq 'running' && $slow_requests }), 'new mirror sync starts downloading automatically');
$app->get_ok("$operations/$sync_id")->status_is(401);
my $live;
my $live_file;
for (1 .. 100) {
  $live = $app->ua->get("$operations/$sync_id" => $headers)->result->json;
  ($live_file) = grep { ($_->{path} // '') eq '/resume/pool/slow.deb' } @{ $live->{progress}->{files} // [] };
  last if $live_file && $live_file->{receivedBytes};
  sleep(0.05);
}
is($live->{state}, 'running', 'job details report a live operation');
my $progress = $live->{progress};
is($progress->{phase}, 'packages', 'details identify the package download phase');
is($live_file->{path}, '/resume/pool/slow.deb', 'details identify the file being downloaded');
cmp_ok($live_file->{receivedBytes}, '>', 0, 'details count bytes from live chunks');
is($live_file->{totalBytes}, length($long_payload), 'details use the package index size for a chunked response');
is($progress->{totalPackageBytes}, length($payload) + length($long_payload), 'package plan counts both missing files');
is($progress->{remainingPackageBytes}, length($long_payload) - $live_file->{receivedBytes},
  'remaining bytes subtract completed packages and the current transfer');
cmp_ok($progress->{transferredBytes}, '>', length($payload) + $live_file->{receivedBytes},
  'transferred bytes include repository metadata');

my $control = "$operations/control";
$app->post_ok($control => json => {id => $sync_id, command => 'cancel'})->status_is(401);
$app->post_ok($operations => $headers => json => {repository => 'resumable', kind => 'mirror'})->status_is(409);
$app->post_ok($control => $headers => json => {id => $sync_id, command => 'cancel'})
  ->status_is(202)->json_is('/state', 'cancelling');
is(($wait_for_job->($sync_id, $finished) // {})->{state}, 'cancelled', 'active download was cancelled');
$app->get_ok("$operations/$sync_id" => $headers)->status_is(200)
  ->json_is('/progress/files/0/path', '/resume/pool/slow.deb');
ok(-f "$root/head/resumable/pool/example.deb", 'the completed package was kept');
ok(!-e "$root/head/resumable/pool/slow.deb" && !-e "$root/head/resumable/dists/stable/Release",
  'neither the interrupted package nor the new Release was published');
ok(!glob("$root/head/resumable/pool/.download-*"), 'cancelled download removed its temporary file');
$app->get_ok($inventory_path => $headers)->status_is(200);
my ($resumable) = grep { $_->{name} eq 'resumable' } @{ $app->tx->res->json->{repositories} };
ok(!$resumable->{ready}, 'partial first sync does not appear ready');

$app->post_ok($control => $headers => json => {id => $sync_id, command => 'resume'})->status_is(202);
my $resumed_id = $app->tx->res->json->{id};
isnt($resumed_id, $sync_id, 'resuming records a new attempt');
$app->post_ok($control => $headers => json => {id => $sync_id, command => 'resume'})->status_is(409);
is(($wait_for_job->($resumed_id, $finished) // {})->{state}, 'succeeded', 'resumed sync completed');
$app->get_ok("$operations/$resumed_id" => $headers)->status_is(200)
  ->json_is('/progress/totalPackageBytes', length($long_payload))
  ->json_is('/progress/remainingPackageBytes', 0)->json_is('/progress/files', []);
is($complete_requests, 1, 'resuming did not request the completed package again');
is($slow_requests, 2, 'resuming retried the interrupted package');
is(-s "$root/head/resumable/pool/slow.deb", length($long_payload), 'resumed package was published in full');

my ($timed_out_requests, $timeout_example_requests, $allow_timed_out_download) = (0, 0, 0);
$upstream->app->routes->get('/timeout/dists/stable/Release')->to(cb => sub { shift->render(data => $two_package_release) });
$upstream->app->routes->get('/timeout/dists/stable/main/binary-amd64/Packages')->to(cb => sub { shift->render(data => $two_packages) });
$upstream->app->routes->get('/timeout/pool/example.deb')->to(cb => sub {
  ++$timeout_example_requests;
  shift->render(data => $payload);
});
$upstream->app->routes->get('/timeout/pool/slow.deb')->to(cb => sub {
  my $c = shift;
  ++$timed_out_requests;
  $c->render_later;
  $c->write_chunk('x') if $timed_out_requests > 1;
  return unless $allow_timed_out_download;

  # Take longer than the configured inactivity limit while sending data frequently.
  my $sent = 1;
  my $timer = Mojo::IOLoop->recurring(0.25 => sub {
    return $c->write_chunk('x') if ++$sent < 6;
    $c->finish(substr($long_payload, $sent - 1));
  });
  $c->on(finish => sub { Mojo::IOLoop->remove($timer) });
});
my $timeout_url = $upstream->ua->server->url->clone->path('/timeout')->to_string;
$app->post_ok("$admin_path/mirrors" => $headers => json => {
  name => 'timeout', type => 'Apt', url => $timeout_url, arch => 'amd64', dist => 'stable', component => 'main',
  ipFamily => 'ipv4', downloadTimeout => 1, sync => 1,
})->status_is(201)->json_has('/id');
my $timeout_job = $app->tx->res->json->{id};
is(($wait_for_job->($timeout_job, $finished) // {})->{state}, 'failed', 'three idle attempts fail the mirror');
is($timed_out_requests, 3, 'retried the same package exactly three times, even after partial data');
$app->get_ok("$operations/$timeout_job" => $headers)->status_is(200)
  ->json_is('/latest', \1)
  ->json_like('/message', qr{Download-Timeout bei /timeout/pool/slow\.deb.*3 Versuchen.*eine Sekunde})
  ->json_is('/progress/files/0/path', '/timeout/pool/slow.deb');
ok(-f "$root/head/timeout/pool/example.deb", 'the timeout preserves complete packages');
ok(!-e "$root/head/timeout/pool/slow.deb" && !glob("$root/head/timeout/pool/.download-*"),
  'the incomplete package and its temporary file were discarded');

$allow_timed_out_download = 1;
$app->post_ok($control => $headers => json => {id => $timeout_job, command => 'resume'})->status_is(202);
my $timeout_resume = $app->tx->res->json->{id};
is(($wait_for_job->($timeout_resume, $finished) // {})->{state}, 'succeeded',
  'resuming a failed mirror succeeds as long as incoming data resets the timer');
is($timed_out_requests, 4, 'only one new request was needed to complete the timed-out package');
is($timeout_example_requests, 1, 'resuming after a timeout does not fetch complete packages again');
is(-s "$root/head/timeout/pool/slow.deb", length($long_payload), 'the resumed package was published in full');
$app->get_ok("$operations/$timeout_job" => $headers)->status_is(200)->json_is('/latest', \0);

my $parallel_a = 'a' x 1500;
my $parallel_b = 'b' x 1800;
my $parallel_index = "Package: alpha\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/a.deb\n"
  . 'Size: ' . length($parallel_a) . "\nSHA256: " . sha256_hex($parallel_a) . "\n\n"
  . "Package: beta\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/b.deb\n"
  . 'Size: ' . length($parallel_b) . "\nSHA256: " . sha256_hex($parallel_b) . "\n";
my $parallel_release = "Suite: stable\nSHA256:\n " . sha256_hex($parallel_index)
  . ' ' . length($parallel_index) . " main/binary-amd64/Packages\n";
my $trickle = sub {
  my ($c, $payload) = @_;
  $c->render_later;
  $c->write_chunk(substr($payload, 0, 1));
  my $sent = 1;
  my $timer = Mojo::IOLoop->recurring(0.2 => sub {
    return $c->finish if $sent >= length($payload);
    $c->write_chunk(substr($payload, $sent, 1));
    $sent++;
  });
  $c->on(finish => sub { Mojo::IOLoop->remove($timer) });
};
$upstream->app->routes->get('/parallel/dists/stable/Release')->to(cb => sub { shift->render(data => $parallel_release) });
$upstream->app->routes->get('/parallel/dists/stable/main/binary-amd64/Packages')->to(cb => sub {
  shift->render(data => $parallel_index);
});
$upstream->app->routes->get('/parallel/pool/a.deb')->to(cb => sub { $trickle->(shift, $parallel_a) });
$upstream->app->routes->get('/parallel/pool/b.deb')->to(cb => sub { $trickle->(shift, $parallel_b) });
my $parallel_url = $upstream->ua->server->url->clone->path('/parallel')->to_string;
$app->post_ok("$admin_path/mirrors" => $headers => json => {
  name => 'parallel', type => 'Apt', url => $parallel_url, arch => 'amd64', dist => 'stable', component => 'main',
  downloadParallelism => 2, sync => 1,
})->status_is(201)->json_has('/id');
my $parallel_id = $app->tx->res->json->{id};
my ($parallel_live, %parallel_files);
for (1 .. 100) {
  $parallel_live = $app->ua->get("$operations/$parallel_id" => $headers)->result->json;
  %parallel_files = map { $_->{path} => $_ } @{ $parallel_live->{progress}->{files} // [] };
  my ($alpha, $beta) = @parallel_files{'/parallel/pool/a.deb', '/parallel/pool/b.deb'};
  last if $alpha && $beta && $alpha->{receivedBytes} && $beta->{receivedBytes};
  sleep(0.05);
}
is($parallel_live->{state}, 'running', 'parallel downloads stay in progress');
my ($alpha, $beta) = @parallel_files{'/parallel/pool/a.deb', '/parallel/pool/b.deb'};
ok($alpha && $beta, 'details list both files downloading at once') or diag explain $parallel_live->{progress};
if ($alpha && $beta) {
  cmp_ok($alpha->{receivedBytes}, '>', 0, 'first parallel file reports received bytes');
  cmp_ok($beta->{receivedBytes}, '>', 0, 'second parallel file reports received bytes');
  is($alpha->{totalBytes}, length($parallel_a), 'first parallel file uses its package size');
  is($beta->{totalBytes}, length($parallel_b), 'second parallel file uses its package size');
  my $parallel_received = $alpha->{receivedBytes} + $beta->{receivedBytes};
  is($parallel_live->{progress}->{totalPackageBytes}, length($parallel_a) + length($parallel_b),
    'parallel plan counts both packages');
  is($parallel_live->{progress}->{remainingPackageBytes}, length($parallel_a) + length($parallel_b) - $parallel_received,
    'remaining bytes subtract every in-flight package');
}
$app->post_ok($control => $headers => json => {id => $parallel_id, command => 'cancel'})
  ->status_is(202)->json_is('/state', 'cancelling');
is(($wait_for_job->($parallel_id, $finished) // {})->{state}, 'cancelled', 'parallel download was cancelled');
ok(!-e "$root/head/parallel/pool/a.deb" && !-e "$root/head/parallel/pool/b.deb"
  && !-e "$root/head/parallel/dists/stable/Release", 'cancelled parallel sync published nothing');
ok(!glob("$root/head/parallel/pool/.download-*"), 'cancelled parallel sync removed both temporary files');

$app->post_ok($operations => json => {repository => 'doomed', kind => 'delete_mirror'})->status_is(401);
$app->post_ok($operations => $headers => json => {repository => 'missing', kind => 'delete_mirror'})->status_is(404);
$app->post_ok($operations => $headers => json => {repository => 'apt', kind => 'delete_mirror'})
  ->status_is(400)->json_is('/error', 'Nur ein Mirror mit Quelladresse kann entfernt werden.');

$app->post_ok("$admin_path/mirrors" => $headers => json => {
  name => 'doomed', type => 'Yum', url => 'https://packages.example.invalid/doomed',
})->status_is(201);
make_path("$root/head/doomed", "$root/kept/doomed");
open my $doomed_package, '>', "$root/head/doomed/package.rpm" or die $!;
print {$doomed_package} 'doomed package';
close $doomed_package or die $!;
open my $kept_package, '>', "$root/kept/doomed/package.rpm" or die $!;
print {$kept_package} 'kept snapshot';
close $kept_package or die $!;
my $server_config = decode_json($ENV{REPO_CONFIG});
$server_config->{Repository}->{doomed} = $db->repositories->{doomed};
$ENV{REPO_CONFIG} = encode_json($server_config);

is($db->import_repositories({
  outer => {type => 'Yum', local => 'nested', url => 'https://packages.example.invalid/outer'},
  inner => {type => 'Yum', local => 'nested/child', url => 'https://packages.example.invalid/inner'},
}), 2, 'imported overlapping mirror paths');
make_path("$root/head/nested", "$root/head/nested/child");
$app->post_ok($operations => $headers => json => {repository => 'outer', kind => 'delete_mirror'})
  ->status_is(409)->json_is('/error', 'Dieser Pfad wird mit einem anderen Repository geteilt.');
ok(-d "$root/head/nested" && -d "$root/head/nested/child", 'shared mirror paths stay in place');

my $busy_id = $db->queue_operation('doomed', 'storage');
ok(defined $busy_id, 'queued a job that blocks mirror removal');
$app->post_ok($operations => $headers => json => {repository => 'doomed', kind => 'delete_mirror'})
  ->status_is(409)->json_is('/error', 'Für dieses Repository läuft bereits ein Auftrag.');
ok(-f "$root/head/doomed/package.rpm" && -f "$root/kept/doomed/package.rpm", 'mirror files stay while a job is active');
$db->fail_operation($busy_id, 'Testauftrag beendet.');

my $removed = $wait_for_operation->({repository => 'doomed', kind => 'delete_mirror'});
is($removed->{state}, 'succeeded', 'mirror removal completed') or diag explain $removed;
ok(!-e "$root/head/doomed" && !-e "$root/kept/doomed", 'mirror head and snapshot were removed');
ok(-f "$root/head/apt/package.deb", 'another repository stays on disk');
ok(!exists $db->repositories->{doomed}, 'mirror row was deleted');
ok(!glob("$root/head/.repositorio-deleted-*"), 'temporary mirror directories were removed');
for (1 .. 50) {
  last unless exists decode_json($ENV{REPO_CONFIG})->{Repository}->{doomed};
  Mojo::IOLoop->one_tick;
  sleep 0.05;
}
my $remaining_config = decode_json($ENV{REPO_CONFIG});
ok(!exists $remaining_config->{Repository}->{doomed}, 'running server config forgets the removed mirror');
is($remaining_config->{RepositoryRoot}, $root, 'server config keeps the repository root');
ok(exists $remaining_config->{Repository}->{apt}, 'server config keeps the other repository');

$db->import_repositories({doomed => {type => 'Yum', local => 'doomed', url => 'https://packages.example.invalid/doomed'}});
ok(!-e "$root/head/doomed", 'retry starts without leftover directories');
my $removed_again = $wait_for_operation->({repository => 'doomed', kind => 'delete_mirror'});
is($removed_again->{state}, 'succeeded', 'mirror removal succeeds when the directories are already gone')
  or diag explain $removed_again;
ok(!exists $db->repositories->{doomed}, 'a second removal deletes the remaining row');

my $queued_id = $db->queue_operation('resumable', 'mirror');
$app->post_ok($control => $headers => json => {id => $queued_id, command => 'cancel'})
  ->status_is(202)->json_is('/state', 'cancelled');
my $ran_cancelled_job = 0;
$db->run_operation($queued_id, 'resumable', sub { $ran_cancelled_job = 1 });
ok(!$ran_cancelled_job, 'a cancelled queued sync cannot be claimed by its worker');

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

subtest 'I2: logout normalizes uppercase hex session tokens' => sub {
  $setup->do("UPDATE $schema.repositorio_admins SET failed_logins = 0, locked_until = NULL WHERE username = 'maintainer'");
  $app->post_ok($session_path => json => {username => 'maintainer', password => $password})->status_is(201);
  my $lower = $app->tx->res->json->{token};
  my $upper = uc $lower;

  $app->get_ok($inventory_path => {Authorization => "Bearer $upper"})->status_is(200);
  $app->delete_ok($session_path => {Authorization => "Bearer $upper"})->status_is(204);
  $app->get_ok($inventory_path => {Authorization => "Bearer $upper"})->status_is(401);
  $app->get_ok($inventory_path => {Authorization => "Bearer $lower"})->status_is(401);
};

subtest 'I3: login admission rate-limiting and concurrency guard throttle before Argon2id hashing' => sub {
  $setup->do("UPDATE $schema.repositorio_admins SET failed_logins = 0, locked_until = NULL WHERE username = 'maintainer'");
  require Crypt::Argon2;
  my $orig_verify = \&Crypt::Argon2::argon2id_verify;
  my $verify_calls = 0;
  no warnings 'redefine';
  local *Crypt::Argon2::argon2id_verify = sub {
    $verify_calls++;
    return $orig_verify->(@_);
  };

  my $lock_dir = tempdir(CLEANUP => 1);
  local $ENV{REPOSITORIO_LOGIN_LOCK_DIR} = $lock_dir;
  local $ENV{REPOSITORIO_LOGIN_RATE_LIMIT} = 2;
  local $ENV{REPOSITORIO_LOGIN_RATE_WINDOW} = 60;
  local $ENV{REPOSITORIO_MAX_CONCURRENT_LOGINS} = 1;

  my $rate_app = Test::Mojo->new('Rex::Repositorio::Server::Yum');
  $rate_app->post_ok($session_path => json => {username => 'maintainer', password => 'wrong-1'})->status_is(401);
  $rate_app->post_ok($session_path => json => {username => 'maintainer', password => 'wrong-2'})->status_is(401);
  is($verify_calls, 2, 'two allowed attempts for existing account hashed once each');

  $rate_app->post_ok($session_path => json => {username => 'maintainer', password => $password})
    ->status_is(429)->header_like('Retry-After', qr/\A[1-9][0-9]*\z/);
  is($verify_calls, 2, 'excess attempt for existing account throttled before Argon2id');

  my $unknown_app = Test::Mojo->new('Rex::Repositorio::Server::Yum');
  $unknown_app->post_ok($session_path => json => {username => 'unknown-user', password => 'wrong-1'})->status_is(401);
  $unknown_app->post_ok($session_path => json => {username => 'unknown-user', password => 'wrong-2'})->status_is(401);
  is($verify_calls, 4, 'two allowed attempts for unknown account ran dummy Argon2id timing guard');

  $unknown_app->post_ok($session_path => json => {username => 'unknown-user', password => 'wrong-3'})->status_is(429);
  is($verify_calls, 4, 'excess attempt for unknown account throttled before Argon2id');

  # Concurrency limit check: occupy the only login slot and verify 429 before hashing.
  my $slot_app = Test::Mojo->new('Rex::Repositorio::Server::Yum');
  my $slot_path = File::Spec->catfile($lock_dir, "repositorio-login-$<-slot-1.lock");
  sysopen(my $busy_slot, $slot_path, O_CREAT | O_RDWR, 0600) or die $!;
  flock($busy_slot, LOCK_EX) or die $!;

  $slot_app->post_ok($session_path => json => {username => 'maintainer', password => $password})
    ->status_is(429)->header_is('Retry-After', '1');
  is($verify_calls, 4, 'saturated concurrency slots reject login before Argon2id');
  close $busy_slot;

  # Once slot is free, normal sign-in succeeds and account lockout works when within rate limits.
  $slot_app->post_ok($session_path => json => {username => 'maintainer', password => $password})->status_is(201);
};

done_testing;
