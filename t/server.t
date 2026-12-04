use strict;
use warnings;

use File::Path 'make_path';
use File::Temp 'tempdir';
use JSON::XS 'encode_json';
use Test::More;
use Test::Mojo;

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
  my $yum = Test::Mojo->new('Rex::Repositorio::Server::Yum');
  $yum->get_ok('/')->status_is(200)->content_like(qr{head});
  $yum->get_ok('/head/yum/example.rpm')->status_is(200)->content_is('example package');
}

{
  local $ENV{REPO_NAME} = 'docker';
  my $docker = Test::Mojo->new('Rex::Repositorio::Server::Docker');
  $docker->get_ok('/v1/_ping')->status_is(200)->content_is('true');
}

done_testing();
