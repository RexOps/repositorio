use strict;
use warnings;
use utf8;

use Encode 'encode_utf8';
use File::Path 'make_path';
use File::Spec;
use File::Temp 'tempdir';
use FindBin;
use JSON::XS qw(encode_json);
use Mojo::Server::Daemon;
use Mojo::UserAgent;
use Test::More;
use Time::HiRes 'sleep';
use Rex::Repositorio::Database;

plan skip_all => 'Set REPOSITORIO_TEST_DB_DSN to run PostgreSQL integration tests'
  unless length($ENV{REPOSITORIO_TEST_DB_DSN} // '');

local $ENV{REPOSITORIO_DB_DSN}      = $ENV{REPOSITORIO_TEST_DB_DSN};
local $ENV{REPOSITORIO_DB_USER}     = $ENV{REPOSITORIO_TEST_DB_USER};
local $ENV{REPOSITORIO_DB_PASSWORD} = $ENV{REPOSITORIO_TEST_DB_PASSWORD};
local $ENV{REPOSITORIO_JWT_SECRET}  = 'uploader-test-jwt-secret-with-enough-length';

require DBI;
my $setup = DBI->connect($ENV{REPOSITORIO_DB_DSN}, $ENV{REPOSITORIO_DB_USER}, $ENV{REPOSITORIO_DB_PASSWORD}, {
  RaiseError => 1, PrintError => 0,
});
my $schema = $setup->quote_identifier('repositorio_uploaders_test_' . $$ . '_' . time);
$setup->do("CREATE SCHEMA $schema");

local $ENV{PGOPTIONS} = join ' ', grep { length } ($ENV{PGOPTIONS} // '', "-c search_path=$schema");
my $db = Rex::Repositorio::Database->connect_from_env;
$db->initialize;
$db->create_admin('Maintainer', 'Beispielpasswort-Für-Tests');
my $infra_jwt = $db->create_api_token('maintainer', 'ci-uploader', scope => 'infrastructure')->{token};
my $session_token = $db->login('maintainer', 'Beispielpasswort-Für-Tests')->{token};

my $tmp = tempdir(CLEANUP => 1);
my $bin = File::Spec->catdir($tmp, 'bin');
my $repo_root = File::Spec->catdir($tmp, 'repos');
my $project_dir = File::Spec->catdir($tmp, 'demo-project');
make_path($bin, $repo_root, $project_dir);

my $env_leak_log = File::Spec->catfile($tmp, 'child-env-leaks.log');
my $trivy_stub = File::Spec->catfile($bin, 'trivy');
open my $tfh, '>', $trivy_stub or die $!;
print {$tfh} <<'SH';
#!/bin/sh
set -e
if [ -n "${REPOSITORIO_API_TOKEN-}" ] || [ -n "${REPOSITORIO_SESSION_TOKEN-}" ] || [ -n "${REPOSITORIO_PASSWORD-}" ]; then
  printf 'LEAKED_ENV\n' >> "$TEST_ENV_LEAK_LOG"
fi
bom='{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"pkg-1","type":"library","name":"demo","version":"1.0.0","purl":"pkg:generic/demo@1.0.0"}]}'
case "$1" in
  fs)
    printf '%s\n' "$bom"
    ;;
  rootfs)
    while [ "$#" -gt 1 ] && [ "$1" != --output ]; do shift; done
    printf '%s\n' "$bom" > "$2"
    ;;
  sbom)
    while [ "$#" -gt 1 ] && [ "$1" != --output ]; do shift; done
    printf '{"SchemaVersion":2,"ArtifactName":"fixture","Results":[]}\n' > "$2"
    ;;
  *)
    exit 2
    ;;
esac
SH
close $tfh or die $!;
chmod 0755, $trivy_stub or die $!;

my $docker_stub = File::Spec->catfile($bin, 'docker');
open my $dfh, '>', $docker_stub or die $!;
print {$dfh} <<'SH';
#!/bin/sh
set -e
if [ -n "${REPOSITORIO_API_TOKEN-}" ] || [ -n "${REPOSITORIO_SESSION_TOKEN-}" ] || [ -n "${REPOSITORIO_PASSWORD-}" ]; then
  printf 'LEAKED_ENV\n' >> "$TEST_ENV_LEAK_LOG"
fi
case "$1" in
  ps)
    printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef demo-container\n'
    ;;
  export)
    out=
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --output) out="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    python3 - "$out" <<'PY'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w") as tf:
    data = b"ID=debian\n"
    info = tarfile.TarInfo("etc/os-release")
    info.size = len(data)
    tf.addfile(info, io.BytesIO(data))
PY
    ;;
  *)
    exit 2
    ;;
esac
SH
close $dfh or die $!;
chmod 0755, $docker_stub or die $!;

local $ENV{PATH} = "$bin:$ENV{PATH}";
local $ENV{REPOSITORIO_TRIVY} = $trivy_stub;
local $ENV{TEST_ENV_LEAK_LOG} = $env_leak_log;
local $ENV{REPO_CONFIG} = encode_json({RepositoryRoot => $repo_root, Repository => {}});

my $port_file = File::Spec->catfile($tmp, 'server.port');
my $server_pid = fork;
die "Cannot fork test server: $!" unless defined $server_pid;
if ($server_pid == 0) {
  require Mojolicious::Commands;
  my $daemon = Mojo::Server::Daemon->new(
    listen => ['http://127.0.0.1:0'],
    silent => 1,
  );
  $daemon->build_app('Rex::Repositorio::Server::Yum');
  $daemon->start;
  my $port = $daemon->ioloop->acceptor($daemon->acceptors->[0])->port;
  open my $pf, '>', "$port_file.tmp" or die $!;
  print {$pf} "$port\n";
  close $pf or die $!;
  rename "$port_file.tmp", $port_file or die $!;
  $daemon->ioloop->start;
  exit 0;
}

END {
  local $?;
  if ($server_pid) {
    kill 'TERM', $server_pid;
    waitpid($server_pid, 0);
  }
  $setup->do("DROP SCHEMA $schema CASCADE") if $setup && $schema;
}

for (1 .. 100) {
  last if -s $port_file;
  sleep 0.05;
}
open my $pf, '<', $port_file or die "Test server did not start: $!";
chomp(my $port = <$pf>);
close $pf;
my $base_url = "http://127.0.0.1:$port";
my $ua = Mojo::UserAgent->new;

my $project_script = File::Spec->catfile($FindBin::Bin, '..', 'scripts', 'upload-project-sbom.sh');
my $docker_script  = File::Spec->catfile($FindBin::Bin, '..', 'scripts', 'upload-docker-container-sboms.sh');

{
  local $ENV{REPOSITORIO_API_URL} = $base_url;
  local $ENV{REPOSITORIO_API_TOKEN} = $infra_jwt;
  delete local $ENV{REPOSITORIO_SESSION_TOKEN};
  delete local $ENV{REPOSITORIO_USER};
  delete local $ENV{REPOSITORIO_PASSWORD};

  is(system($project_script, $project_dir), 0, 'upload-project-sbom.sh succeeds with infrastructure JWT');
  is($ua->get("$base_url/_repositorio/admin/infrastructure" => {Authorization => "Bearer $infra_jwt"})->result->code,
    200, 'caller-supplied infrastructure JWT remains valid after project upload');

  is(system($docker_script), 0, 'upload-docker-container-sboms.sh succeeds with infrastructure JWT');
  is($ua->get("$base_url/_repositorio/admin/infrastructure" => {Authorization => "Bearer $infra_jwt"})->result->code,
    200, 'caller-supplied infrastructure JWT remains valid after docker upload');
}

{
  local $ENV{REPOSITORIO_API_URL} = $base_url;
  local $ENV{REPOSITORIO_SESSION_TOKEN} = $session_token;
  delete local $ENV{REPOSITORIO_API_TOKEN};

  is(system($project_script, $project_dir), 0, 'upload-project-sbom.sh still works with REPOSITORIO_SESSION_TOKEN');
  is(system($docker_script), 0, 'upload-docker-container-sboms.sh still works with REPOSITORIO_SESSION_TOKEN');
  is($ua->get("$base_url/_repositorio/admin/repositories" => {Authorization => "Bearer $session_token"})->result->code,
    200, 'caller-supplied session token remains valid');
}

{
  my ($sessions_before) = $setup->selectrow_array("SELECT count(*) FROM $schema.repositorio_sessions");
  local $ENV{REPOSITORIO_API_URL} = $base_url;
  local $ENV{REPOSITORIO_USER} = 'maintainer';
  local $ENV{REPOSITORIO_PASSWORD} = encode_utf8('Beispielpasswort-Für-Tests');
  delete local $ENV{REPOSITORIO_API_TOKEN};
  delete local $ENV{REPOSITORIO_SESSION_TOKEN};

  is(system($project_script, $project_dir), 0, 'upload-project-sbom.sh works with user/password login');
  my ($sessions_after) = $setup->selectrow_array("SELECT count(*) FROM $schema.repositorio_sessions");
  is($sessions_after, $sessions_before, 'script-created session is revoked on exit');
}

{
  local $ENV{REPOSITORIO_API_URL} = $base_url;
  local $ENV{REPOSITORIO_API_TOKEN} = $infra_jwt;
  local $ENV{REPOSITORIO_SESSION_TOKEN} = $session_token;
  isnt(system("$project_script '$project_dir' 2>/dev/null"), 0, 'project uploader rejects both tokens together');
  isnt(system("$docker_script 2>/dev/null"), 0, 'docker uploader rejects both tokens together');
}

ok(!-e $env_leak_log, 'credentials were stripped from child tool environments');

done_testing();
