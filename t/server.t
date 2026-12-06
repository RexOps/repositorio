use strict;
use warnings;

use File::Path 'make_path';
use File::Temp 'tempdir';
use JSON::XS 'encode_json';
use Mojo::JSON qw(true false);
use Test::More;
use Test::Mojo;

local $ENV{REPOSITORIO_DB_DSN};

my $root = tempdir( CLEANUP => 1 );
make_path("$root/head/yum");
open my $package, '>', "$root/head/yum/example.rpm" or die $!;
print {$package} 'example package';
close $package or die $!;

local $ENV{REPO_CONFIG} = encode_json({
  RepositoryRoot => $root,
  Repository => {
    yum    => { type => 'Yum',    local => 'yum' },
    docker => { type => 'Docker', local => 'docker' },
  },
});

{
  local $ENV{REPO_NAME} = 'yum';
  local $ENV{REPOSITORIO_ADMIN_TOKEN};
  my $yum = Test::Mojo->new('Rex::Repositorio::Server::Yum');
  $yum->get_ok('/')->status_is(200)->content_like(qr{head});
  $yum->get_ok('/head/yum/example.rpm')->status_is(200)->content_is('example package');
  $yum->get_ok('/_repositorio/admin/repositories')->status_is(404);
}

{
  local $ENV{REPO_NAME};
  my $yum = Test::Mojo->new('Rex::Repositorio::Server::Yum');
  $yum->get_ok('/')->status_is(200)->content_like(qr{href="/head"});
  $yum->get_ok('/head')->status_is(200)->content_like(qr{href="/head/yum"});
  $yum->get_ok('/head/yum/example.rpm')->status_is(200)->content_is('example package');
}

for my $style ('TopDir', 'BottomDir') {
  my $dir = tempdir(CLEANUP => 1);
  make_path($style eq 'TopDir' ? ("$dir/head/apt", "$dir/release/apt")
    : ("$dir/apt/head", "$dir/apt/release"));

  local $ENV{REPO_CONFIG} = encode_json({
    RepositoryRoot => $dir,
    TagStyle => $style,
    Repository => {
      apt => {
        type => 'Apt', local => 'apt', arch => 'amd64', dist => 'stable', component => 'main',
        url => 'https://mirror-user:example-password@packages.example.invalid/path?secret=example',
      },
      docker => {type => 'Docker', local => 'docker'},
      yum    => {type => 'Yum', local => 'yum'},
    },
  });
  local $ENV{REPO_NAME} = 'apt';
  local $ENV{REPOSITORIO_ADMIN_TOKEN} = 'test-inventory-token';
  my $admin = Test::Mojo->new('Rex::Repositorio::Server::Yum');
  my $endpoint = '/_repositorio/admin/repositories';
  $admin->get_ok($endpoint)->status_is(401)->header_is('Cache-Control', 'no-store');
  $admin->get_ok($endpoint => {Authorization => 'Bearer wrong-token'})->status_is(401);
  $admin->get_ok($endpoint => {Authorization => 'Bearer test-inventory-token'})
    ->status_is(200)
    ->header_is('Cache-Control', 'no-store')
    ->json_is('/repositories', [
      {
        name => 'apt', format => 'Apt', kind => 'mirror', ready => true,
        architecture => 'amd64', distribution => 'stable', component => 'main',
        sourceHost => 'packages.example.invalid', snapshots => ['release'],
      },
      {
        name => 'yum', format => 'Yum', kind => 'local', ready => false,
        architecture => undef, distribution => undef, component => undef,
        sourceHost => undef, snapshots => [],
      },
    ], "$style returns local tags and safe repository metadata");
}

{
  local $ENV{REPO_NAME} = 'docker';
  my $docker = Test::Mojo->new('Rex::Repositorio::Server::Docker');
  $docker->get_ok('/v2/')->status_is(200)->json_is({});
}

done_testing();
