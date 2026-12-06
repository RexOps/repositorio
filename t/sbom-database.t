use strict;
use warnings;
use utf8;

use File::Path 'make_path';
use File::Spec;
use File::Temp 'tempdir';
use JSON::XS qw(encode_json);
use Mojo::IOLoop;
use Test::Mojo;
use Test::More;
use Time::HiRes 'sleep';
use Rex::Repositorio::Database;

plan skip_all => 'Set REPOSITORIO_TEST_DB_DSN to run PostgreSQL integration tests'
  unless length($ENV{REPOSITORIO_TEST_DB_DSN} // '');

local $ENV{REPOSITORIO_DB_DSN} = $ENV{REPOSITORIO_TEST_DB_DSN};
local $ENV{REPOSITORIO_DB_USER} = $ENV{REPOSITORIO_TEST_DB_USER};
local $ENV{REPOSITORIO_DB_PASSWORD} = $ENV{REPOSITORIO_TEST_DB_PASSWORD};

require DBI;
my $setup = DBI->connect($ENV{REPOSITORIO_DB_DSN}, $ENV{REPOSITORIO_DB_USER}, $ENV{REPOSITORIO_DB_PASSWORD}, {RaiseError => 1});
my $schema = $setup->quote_identifier('repositorio_sbom_test_' . $$ . '_' . time);
$setup->do("CREATE SCHEMA $schema");
END { $setup->do("DROP SCHEMA $schema CASCADE") if $setup && $schema }

local $ENV{PGOPTIONS} = join ' ', grep { length } ($ENV{PGOPTIONS} // '', "-c search_path=$schema");
my $db = Rex::Repositorio::Database->connect_from_env;
$db->initialize;
$setup->do("ALTER TABLE $schema.repositorio_infrastructure_nodes
  DROP CONSTRAINT repositorio_infrastructure_nodes_kind_check,
  ADD CONSTRAINT repositorio_infrastructure_nodes_kind_check CHECK (kind IN ('group', 'system', 'service')),
  DROP CONSTRAINT repositorio_infrastructure_nodes_parent_check,
  ADD CHECK ((kind = 'group') = (parent_id IS NULL))");
$setup->do("DROP INDEX $schema.repositorio_infrastructure_node_name");
$setup->do("CREATE UNIQUE INDEX repositorio_infrastructure_node_name
  ON $schema.repositorio_infrastructure_nodes (COALESCE(parent_id, 0), lower(name))");
$db->initialize;
$db->initialize;
$db->create_admin('Maintainer', 'Beispielpasswort-Für-Tests');

my $temp = tempdir(CLEANUP => 1);
local $ENV{REPO_CONFIG} = encode_json({RepositoryRoot => $temp, Repository => {}});
my $scanner = File::Spec->catfile($temp, 'trivy');
open my $stub, '>', $scanner or die $!;
print {$stub} <<'SCRIPT';
#!/bin/sh
[ "$1" = sbom ] || exit 80
while [ "$#" -gt 1 ] && [ "$1" != --output ]; do shift; done
[ "$1" = --output ] && [ -f "$3" ] || exit 81
cat > "$2" <<'JSON'
{"SchemaVersion":2,"ArtifactName":"fixture.sbom","Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2099-0001","PkgName":"example","InstalledVersion":"1.0.0","PkgIdentifier":{"PURL":"pkg:npm/example@1.0.0"},"Severity":"HIGH","FixedVersion":"1.0.1"}]}]}
JSON
SCRIPT
close $stub or die $!;
chmod 0700, $scanner or die $!;
local $ENV{REPOSITORIO_TRIVY} = $scanner;
my $t = Test::Mojo->new('Rex::Repositorio::Server::Yum');
my $prefix = '/_repositorio/admin';
my $path = "$prefix/infrastructure";
$t->get_ok($path)->status_is(401);
$t->post_ok("$prefix/session" => json => {username => 'maintainer', password => 'Beispielpasswort-Für-Tests'})->status_is(201);
my $auth = {Authorization => 'Bearer ' . $t->tx->res->json->{token}};
$t->get_ok($path => $auth)->status_is(200)->json_is('/nodes', [])->json_is('/username', 'maintainer');

sub add_node {
  my ($kind, $name, $parent, $status) = @_;
  $t->post_ok("$path/nodes" => $auth => json => {kind => $kind, name => $name, parentId => $parent})->status_is($status // 201);
  return $t->tx->res->json->{id};
}

my $commerce = add_node('group', 'Team Commerce', undef);
my $finance = add_node('group', 'Team Finanzen', undef);
my $edge = add_node('system', 'edge-prod-01', $commerce);
my $shop = add_node('system', 'shop-prod-01', $commerce);
my $checkout = add_node('service', 'Checkout München', $shop);
add_node('service', 'Nicht zulässig', $finance, 400);
add_node('system', 'SHOP-PROD-01', $commerce, 409);
$t->put_ok("$path/nodes/$shop" => $auth => json => {name => 'edge-prod-01', parentId => $commerce})->status_is(409);

$t->post_ok("$path/links" => $auth => json => {sourceId => $edge, targetId => $checkout, relationship => 'forwards_to', impact => 'required'})
  ->status_is(200)->json_is('/targetId', $checkout);
my $connection = $t->tx->res->json->{id};
my $position = {parentId => $commerce, x => -24, y => 320};
$t->put_ok("$path/nodes/$shop/position" => json => $position)->status_is(401);
$t->put_ok("$path/nodes/$shop/position" => $auth => json => {%$position, x => '12.3'})->status_is(400);
$t->put_ok("$path/nodes/$shop/position" => $auth => json => $position)->status_is(204);
is $db->infrastructure->node($shop)->{positionX}, -24, 'map position is stored';
$t->put_ok("$path/nodes/$shop" => $auth => json => {name => 'shop-prod-02', parentId => $commerce})
  ->status_is(200)->json_is('/positionY', 320);
$t->put_ok("$path/nodes/$shop" => $auth => json => {name => 'shop-prod-01', parentId => $finance})
  ->status_is(200)->json_is('/parentId', $finance)->json_is('/positionX', undef);
$t->put_ok("$path/nodes/$shop/position" => $auth => json => $position)->status_is(409);

my $other_link = {sourceId => $edge, targetId => $shop, relationship => 'calls', impact => 'unknown', createOnly => '1'};
$t->post_ok("$path/links" => $auth => json => $other_link)->status_is(200);
my $other_id = $t->tx->res->json->{id};
$t->post_ok("$path/links" => $auth => json => {%$other_link, impact => 'required'})->status_is(409);
$t->put_ok("$path/links/$connection" => $auth => json => $other_link)->status_is(409);
$t->delete_ok("$path/links/$other_id" => $auth)->status_is(204);
$t->put_ok("$path/links/$connection" => $auth => json => {%$other_link, impact => 'redundant'})
  ->status_is(200)->json_is('/id', $connection)->json_is('/targetId', $shop)->json_is('/relationship', 'calls')->json_is('/impact', 'redundant');

my $bom = encode_json({
  bomFormat => 'CycloneDX', specVersion => '1.6',
  components => [{'bom-ref' => 'npm-example', type => 'library', name => 'example', version => '1.0.0', purl => 'pkg:npm/example@1.0.0'}],
});
my $upload = { %$auth, 'Content-Type' => 'application/octet-stream' };
$t->post_ok("$path/imports?target=$finance&filename=fixture.cdx.json" => $upload => $bom)->status_is(400);
$t->post_ok("$path/imports?target=$checkout&filename=fixture.cdx.json" => $upload => '{}')->status_is(422);
$t->post_ok("$path/imports?target=$checkout&filename=fixture.cdx.json" => $upload => $bom)->status_is(202);
my $id = $t->tx->res->json->{id};

sub wait_for_scan {
  my ($import) = @_;
  $import //= $id;
  my $info;
  for (1 .. 100) {
    Mojo::IOLoop->one_tick if Mojo::IOLoop->is_running;
    $info = $db->infrastructure->import_details($import);
    return $info if $info->{state} ne 'scanning' && $info->{state} ne 'queued';
    $t->ua->get("$path/imports/$import" => $auth);
    sleep 0.05;
  }
  return $info;
}

is wait_for_scan()->{state}, 'scanned', 'asynchronous scanner completes';
$t->get_ok("$path/imports/$id" => $auth)->status_is(200)->json_is('/findings/0/componentId', 'npm-example')
  ->json_is('/findings/0/fixedVersion', '1.0.1');
$t->get_ok($path => $auth)->status_is(200)->json_is('/latest/0/cves/0/id', 'CVE-2099-0001')
  ->json_is('/links/0/id', $connection);

{
  local $ENV{REPOSITORIO_TRIVY} = File::Spec->catfile($temp, 'missing-trivy');
  $t->post_ok("$path/imports/$id/rescan" => $auth)->status_is(202);
  is wait_for_scan()->{state}, 'failed', 'missing scanner marks the scan failed while preserving the import';
}
$t->post_ok("$path/imports/$id/rescan" => $auth)->status_is(202);
is wait_for_scan()->{state}, 'scanned', 'failed imports can be scanned again';
$t->delete_ok("$path/links/$connection" => $auth)->status_is(204);
$t->get_ok($path => $auth)->status_is(200)->json_is('/links', []);

my $project = add_node('project', 'Eigene Checkout-App', $commerce);
add_node('project', 'Ungültiges Projekt', $edge, 400);
$t->post_ok("$path/links" => $auth => json => {sourceId => $edge, targetId => $project, relationship => 'calls', impact => 'required'})
  ->status_is(400);
$t->post_ok("$path/imports?target=$project&filename=project.cdx.json" => $upload => $bom)->status_is(202);
my $project_import = $t->tx->res->json->{id};
my $report = wait_for_scan($project_import);
is $report->{state}, 'scanned', 'software project SBOM is scanned without repositories';
is $report->{nodeId}, $project, 'scan remains assigned to the project';
is $report->{findings}[0]{id}, 'CVE-2099-0001', 'project dependencies show version-specific findings';

$t->post_ok("$path/imports?target=$edge&filename=external-system.cdx.json" => $upload => $bom)->status_is(202);
is wait_for_scan($t->tx->res->json->{id})->{state}, 'scanned', 'external system SBOM is scanned without repositories';

add_node('system', 'Ohne Gruppe', undef, 400);
add_node('project', 'Ohne Gruppe', undef, 400);
my $standalone = add_node('service', 'docker-redis', undef);
is $t->tx->res->json->{parentId}, undef, 'unassigned service returns null parentId';
add_node('service', 'DOCKER-REDIS', undef, 409);
my $same_as_group = add_node('service', 'Team Commerce', '');
is $t->tx->res->json->{parentId}, undef, 'empty parentId creates unassigned service without colliding with group name';
$t->post_ok("$path/imports?target=$standalone&filename=docker-redis.cdx.json" => $upload => $bom)->status_is(202);
is wait_for_scan($t->tx->res->json->{id})->{state}, 'scanned', 'unassigned service SBOM is scanned';
$t->post_ok("$path/links" => $auth => json => {sourceId => $edge, targetId => $standalone, relationship => 'calls', impact => 'required'})
  ->status_is(200)->json_is('/targetId', $standalone);
$t->delete_ok("$path/links/" . $t->tx->res->json->{id} => $auth)->status_is(204);
$t->put_ok("$path/nodes/$standalone" => $auth => json => {name => 'docker-redis', parentId => $shop})
  ->status_is(200)->json_is('/parentId', $shop);
$t->put_ok("$path/nodes/$standalone" => $auth => json => {name => 'docker-redis', parentId => ''})
  ->status_is(200)->json_is('/parentId', undef);

# externalId lifecycle and validation
$t->post_ok("$path/nodes" => $auth => json => {kind => 'group', name => 'Cluster K8s', parentId => undef, externalId => "bad\ncontrol"})
  ->status_is(400);
$t->post_ok("$path/nodes" => $auth => json => {kind => 'group', name => 'Cluster K8s', parentId => undef, externalId => ('x' x 256)})
  ->status_is(400);
$t->post_ok("$path/nodes" => $auth => json => {kind => 'group', name => 'Cluster K8s', parentId => undef, externalId => 'k8s:prod:group'})
  ->status_is(201)->json_is('/externalId', 'k8s:prod:group');
my $k8s_group = $t->tx->res->json->{id};
$t->post_ok("$path/nodes" => $auth => json => {kind => 'system', name => 'worker-1', parentId => $k8s_group, externalId => 'k8s:prod:group'})
  ->status_is(409);
$t->post_ok("$path/nodes" => $auth => json => {kind => 'system', name => 'worker-1', parentId => $k8s_group, externalId => 'k8s:prod:node:worker-1'})
  ->status_is(201)->json_is('/externalId', 'k8s:prod:node:worker-1');
my $worker1 = $t->tx->res->json->{id};
$t->post_ok("$path/nodes" => $auth => json => {kind => 'service', name => 'prod/api', parentId => $worker1, externalId => 'k8s:prod:svc:api'})
  ->status_is(201);
my $k8s_api = $t->tx->res->json->{id};
$t->post_ok("$path/nodes" => $auth => json => {kind => 'service', name => 'prod/web', parentId => $worker1, externalId => 'k8s:prod:svc:web'})
  ->status_is(201);
my $k8s_web = $t->tx->res->json->{id};

# Omitting externalId on PUT preserves it; empty string clears it.
$t->put_ok("$path/nodes/$worker1" => $auth => json => {name => 'worker-01', parentId => $k8s_group, environment => 'Staging'})
  ->status_is(200)->json_is('/externalId', 'k8s:prod:node:worker-1');
$t->put_ok("$path/nodes/$worker1" => $auth => json => {name => 'worker-01', parentId => $k8s_group, environment => 'Staging', externalId => ''})
  ->status_is(200)->json_is('/externalId', undef);

# DELETE /infrastructure/nodes/:id validation, conflict protection, and cascade cleanup
$t->delete_ok("$path/nodes/$k8s_api")->status_is(401);
$t->delete_ok("$path/nodes/abc" => $auth)->status_is(400);
$t->delete_ok("$path/nodes/999999" => $auth)->status_is(404);
$t->delete_ok("$path/nodes/$worker1" => $auth)->status_is(409);
$t->delete_ok("$path/nodes/$k8s_group" => $auth)->status_is(409);

# Attach link and SBOM import to k8s_api and k8s_web, then verify leaf delete + cascade delete.
$t->post_ok("$path/links" => $auth => json => {sourceId => $k8s_api, targetId => $k8s_web, relationship => 'calls', impact => 'required'})
  ->status_is(200);
$t->post_ok("$path/imports?target=$k8s_api&filename=api.cdx.json" => $upload => $bom)->status_is(202);
is wait_for_scan($t->tx->res->json->{id})->{state}, 'scanned', 'k8s_api SBOM scanned before deletion';
$t->post_ok("$path/imports?target=$k8s_web&filename=web.cdx.json" => $upload => $bom)->status_is(202);
is wait_for_scan($t->tx->res->json->{id})->{state}, 'scanned', 'k8s_web SBOM scanned before cascade deletion';

# Aggregated scope findings endpoint: system aggregates child services, includes OSV/GHSA IDs and PURL metadata.
$t->get_ok("$path/findings")->status_is(401);
$t->get_ok("$path/findings?node=abc" => $auth)->status_is(400);
$t->get_ok("$path/findings?node=999999" => $auth)->status_is(404);
$t->get_ok("$path/findings?node=$worker1" => $auth)->status_is(200);
my $worker_findings = $t->tx->res->json->{findings};
is scalar(@$worker_findings), 2, 'system findings aggregate scanned child services';
is $worker_findings->[0]->{purl}, 'pkg:npm/example@1.0.0', 'finding includes component purl';
is $worker_findings->[0]->{relationship}, 'unknown', 'finding includes dependency relationship';
$t->get_ok("$path/findings?node=$k8s_api" => $auth)->status_is(200);
is scalar(@{$t->tx->res->json->{findings}}), 1, 'service findings return only that service';
$t->get_ok("$path/findings" => $auth)->status_is(200);
ok scalar(@{$t->tx->res->json->{findings}}) >= 2, 'global findings include scanned infrastructure targets';

$t->delete_ok("$path/nodes/$k8s_api" => $auth)->status_is(204);
is $db->infrastructure->node($k8s_api), undef, 'leaf service node removed';
$t->delete_ok("$path/nodes/$worker1?cascade=1" => $auth)->status_is(204);
is $db->infrastructure->node($worker1), undef, 'system node removed with cascade';
is $db->infrastructure->node($k8s_web), undef, 'child service node removed with cascade';
$t->delete_ok("$path/nodes/$k8s_group" => $auth)->status_is(204);
is $db->infrastructure->node($k8s_group), undef, 'empty group node removed';

subtest 'S4: concurrent SBOM scans are queued and bounded across workers' => sub {
  my $burst_dir = File::Spec->catdir($temp, 'burst');
  my $active_dir = File::Spec->catdir($burst_dir, 'active');
  make_path($active_dir);
  my $max_file = File::Spec->catfile($burst_dir, 'max_seen');
  my $lock_file = File::Spec->catfile($burst_dir, 'concurrency.lock');

  my $slow_scanner = File::Spec->catfile($temp, 'slow-trivy');
  open my $sfh, '>', $slow_scanner or die $!;
  print {$sfh} <<'SCRIPT';
#!/usr/bin/env perl
use strict;
use warnings;
use Fcntl qw(LOCK_EX);
use File::Spec;
use Time::HiRes 'sleep';

my $active_dir = $ENV{TEST_BURST_ACTIVE_DIR} or die;
my $max_file   = $ENV{TEST_BURST_MAX_FILE} or die;
my $lock_file  = $ENV{TEST_BURST_LOCK_FILE} or die;

my $marker = File::Spec->catfile($active_dir, $$);
open my $mfh, '>', $marker or die $!;
close $mfh;

open my $lfh, '>>', $lock_file or die $!;
flock($lfh, LOCK_EX) or die $!;
opendir(my $dh, $active_dir) or die $!;
my $count = grep { !/^\./ } readdir($dh);
closedir($dh);
my $prev = 0;
if (open my $rfh, '<', $max_file) {
  $prev = <$rfh> // 0;
  chomp $prev;
  close $rfh;
}
if ($count > $prev) {
  open my $wfh, '>', $max_file or die $!;
  print {$wfh} "$count\n";
  close $wfh;
}
close $lfh;

sleep 0.25;
unlink $marker;

my $out;
for (my $i = 0; $i < @ARGV; $i++) {
  $out = $ARGV[$i + 1] if $ARGV[$i] eq '--output' && $i + 1 < @ARGV;
}
die "missing --output" unless defined $out;
open my $ofh, '>', $out or die $!;
print {$ofh} '{"SchemaVersion":2,"ArtifactName":"burst.sbom","Results":[]}';
close $ofh;
SCRIPT
  close $sfh or die $!;
  chmod 0700, $slow_scanner or die $!;

  local $ENV{REPOSITORIO_TRIVY} = $slow_scanner;
  local $ENV{REPOSITORIO_MAX_SBOM_SCANS} = 2;
  local $ENV{TEST_BURST_ACTIVE_DIR} = $active_dir;
  local $ENV{TEST_BURST_MAX_FILE} = $max_file;
  local $ENV{TEST_BURST_LOCK_FILE} = $lock_file;

  my @ids;
  for my $n (1 .. 5) {
    $t->post_ok("$path/imports?target=$standalone&filename=burst-$n.cdx.json" => $upload => $bom)
      ->status_is(202);
    push @ids, $t->tx->res->json->{id};
  }

  my $queued = grep { $db->infrastructure->import_details($_)->{state} eq 'queued' } @ids;
  my $scanning = grep { $db->infrastructure->import_details($_)->{state} eq 'scanning' } @ids;
  ok($queued >= 1, "excess uploads remain queued ($queued queued)");
  ok($scanning <= 2, "active scanning count stays bounded ($scanning <= 2)");
  is($db->infrastructure->claim_next_scan(2), undef, 'another backend process cannot claim above capacity')
    if $scanning == 2;

  for my $job_id (@ids) {
    is(wait_for_scan($job_id)->{state}, 'scanned', "queued import $job_id completed");
  }

  open my $rfh, '<', $max_file or die $!;
  chomp(my $max_seen = <$rfh>);
  close $rfh;
  ok($max_seen >= 1 && $max_seen <= 2, "max observed concurrent scans stayed within limit ($max_seen <= 2)");
};

done_testing;
