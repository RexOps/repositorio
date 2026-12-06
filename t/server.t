use strict;
use warnings;

use Digest::SHA 'sha256_hex';
use File::Path 'make_path';
use File::Temp 'tempdir';
use IO::Socket::INET;
use JSON::XS 'encode_json';
use Mojo::JSON qw(true false);
use Mojo::Server::Daemon;
use Test::More;
use Test::Mojo;
use Time::HiRes 'sleep';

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

subtest 'A1: public downloads are restricted to published repositories and contained trees' => sub {
  my $outside = tempdir(CLEANUP => 1);
  make_path("$outside/dir");
  for my $path ("$outside/secret.txt", "$outside/dir/nested-secret.txt") {
    open my $fh, '>', $path or die $!;
    print {$fh} 'outside-secret';
    close $fh or die $!;
  }

  for my $style ('TopDir', 'BottomDir') {
    my $dir = tempdir(CLEANUP => 1);
    my $yum_dir = $style eq 'TopDir' ? "$dir/head/yum" : "$dir/yum/head";
    my $apt_dir = $style eq 'TopDir' ? "$dir/head/nested/apt" : "$dir/nested/apt/head";
    my $oci_dir = $style eq 'TopDir' ? "$dir/head/docker/oci" : "$dir/docker/head/oci";
    make_path($yum_dir, $apt_dir, $oci_dir);

    for my $pair (
      ["$yum_dir/example.rpm", 'rpm-bytes'],
      ["$apt_dir/example.deb", 'deb-bytes'],
      ["$oci_dir/secret.json", 'private-oci-layer'],
    ) {
      open my $fh, '>', $pair->[0] or die $!;
      print {$fh} $pair->[1];
      close $fh or die $!;
    }
    symlink "$outside/secret.txt", "$yum_dir/escape-file" or die $!;
    symlink "$outside/dir", "$yum_dir/escape-dir" or die $!;

    local $ENV{REPO_CONFIG} = encode_json({
      RepositoryRoot => $dir,
      TagStyle => $style,
      Repository => {
        yum    => { type => 'Yum', local => 'yum' },
        apt    => { type => 'Apt', local => 'nested/apt', arch => 'amd64', dist => 'stable', component => 'main' },
        docker => { type => 'Docker', local => 'docker', auth_user => 'robot' },
      },
    });

    # Multi-repository mode (REPO_NAME unset)
    {
      local $ENV{REPO_NAME};
      my $t = Test::Mojo->new('Rex::Repositorio::Server::Yum');
      my $yum_url = $style eq 'TopDir' ? '/head/yum' : '/yum/head';
      my $apt_url = $style eq 'TopDir' ? '/head/nested/apt' : '/nested/apt/head';
      my $oci_url = $style eq 'TopDir' ? '/head/docker/oci/secret.json' : '/docker/head/oci/secret.json';

      $t->get_ok('/')->status_is(200)->content_unlike(qr{docker});
      $t->get_ok("$yum_url/example.rpm")->status_is(200)->content_is('rpm-bytes');
      $t->get_ok("$apt_url/example.deb")->status_is(200)->content_is('deb-bytes');
      $t->get_ok($oci_url)->status_is(404);
      $t->get_ok($style eq 'TopDir' ? '/head/docker' : '/docker')->status_is(404);
      $t->get_ok("$yum_url/escape-file")->status_is(404);
      $t->get_ok("$yum_url/escape-dir/nested-secret.txt")->status_is(404);
      $t->get_ok($yum_url)->status_is(200)
        ->content_like(qr{example\.rpm})
        ->content_unlike(qr{escape-file|escape-dir});
    }

    # Single-repository mode (REPO_NAME=yum)
    {
      local $ENV{REPO_NAME} = 'yum';
      my $t = Test::Mojo->new('Rex::Repositorio::Server::Yum');
      my $yum_url = $style eq 'TopDir' ? '/head/yum' : '/yum/head';
      my $apt_url = $style eq 'TopDir' ? '/head/nested/apt/example.deb' : '/nested/apt/head/example.deb';
      my $oci_url = $style eq 'TopDir' ? '/head/docker/oci/secret.json' : '/docker/head/oci/secret.json';

      $t->get_ok('/')->status_is(200)->content_unlike(qr{apt|docker});
      $t->get_ok("$yum_url/example.rpm")->status_is(200)->content_is('rpm-bytes');
      $t->get_ok($apt_url)->status_is(404);
      $t->get_ok($oci_url)->status_is(404);
      $t->get_ok("$yum_url/escape-file")->status_is(404);
      $t->get_ok("$yum_url/escape-dir/nested-secret.txt")->status_is(404);
    }
  }

  # Proxy cache write containment
  my $upstream = Test::Mojo->new('Mojolicious');
  $upstream->app->routes->get('/escape-dir/payload.rpm')->to(cb => sub { shift->render(data => 'evil') });
  $upstream->app->routes->get('/ok/payload.rpm')->to(cb => sub { shift->render(data => 'cached-rpm') });
  my $up_url = $upstream->ua->server->url->to_string;

  my $pdir = tempdir(CLEANUP => 1);
  make_path("$pdir/head/proxy");
  symlink "$outside/dir", "$pdir/head/proxy/escape-dir" or die $!;
  local $ENV{REPO_CONFIG} = encode_json({
    RepositoryRoot => $pdir,
    TagStyle => 'TopDir',
    Repository => {
      proxy => { type => 'Yum', local => 'proxy', url => $up_url, proxy => 'true' },
    },
  });
  local $ENV{REPO_NAME} = 'proxy';
  my $pt = Test::Mojo->new('Rex::Repositorio::Server::Yum');
  $pt->get_ok('/head/proxy/escape-dir/payload.rpm')->status_is(404);
  ok(!-e "$outside/dir/payload.rpm", 'proxy cache write blocked for symlinked directory');
  $pt->get_ok('/head/proxy/ok/payload.rpm')->status_is(200)->content_is('cached-rpm');
  ok(-f "$pdir/head/proxy/ok/payload.rpm", 'contained proxy cache write succeeds');
};

subtest 'S3: mirror URL credentials and query values are redacted from server logs' => sub {
  my $upstream = Test::Mojo->new('Mojolicious');
  $upstream->app->routes->get('/repo/ok.rpm')->to(cb => sub { shift->render(data => 'ok-rpm') });
  $upstream->app->routes->get('/repo/fail.rpm')->to(cb => sub { shift->render(status => 502, text => 'bad gateway') });
  my $up = $upstream->ua->server->url;
  my $mirror_url = sprintf('http://mirror-user:secret-pass@%s:%d/repo?token=topsecretquery', $up->host, $up->port);

  my $dir = tempdir(CLEANUP => 1);
  make_path("$dir/head/mirror");
  open my $fh, '>', "$dir/head/mirror/local.rpm" or die $!;
  print {$fh} 'local-rpm';
  close $fh or die $!;

  local $ENV{MOJO_LOG_LEVEL} = 'debug';
  local $ENV{REPO_CONFIG} = encode_json({
    RepositoryRoot => $dir,
    TagStyle => 'TopDir',
    Repository => {
      mirror => { type => 'Yum', local => 'mirror', url => $mirror_url, proxy => 'true' },
    },
  });
  local $ENV{REPO_NAME} = 'mirror';
  my $t = Test::Mojo->new('Rex::Repositorio::Server::Yum');
  my @logs;
  $t->app->log->on(message => sub { my (undef, $level, @lines) = @_; push @logs, "[$level] @lines"; });

  $t->get_ok('/head/mirror/local.rpm')->status_is(200)->content_is('local-rpm');
  $t->get_ok('/head/mirror/ok.rpm')->status_is(200)->content_is('ok-rpm');
  $t->get_ok('/head/mirror/fail.rpm')->status_is(500);

  my $all_logs = join("\n", @logs);
  like($all_logs, qr/\Q@{[$up->host]}\E/, 'mirror hostname remains visible in logs for diagnosis');
  unlike($all_logs, qr/mirror-user|secret-pass|topsecretquery/, 'mirror username, password, and query values are absent from logs');
};

subtest 'S1: upload limits reject oversized requests while reading and permit large registry blobs' => sub {
  my $dir = tempdir(CLEANUP => 1);
  local $ENV{REPO_CONFIG} = encode_json({
    RepositoryRoot => $dir,
    Repository => {
      yum => { type => 'Yum', local => 'yum' },
      docker => { type => 'Docker', local => 'docker' },
    },
  });
  local $ENV{REPOSITORIO_ADMIN_TOKEN} = 's1-test-token';
  local $ENV{REPOSITORIO_MAX_REQUEST_SIZE} = 200;
  local $ENV{REPOSITORIO_REGISTRY_MAX_UPLOAD_SIZE} = 8192;

  my $port_file = "$dir/yum.port";
  my $pid = fork;
  die "fork failed: $!" unless defined $pid;
  if ($pid == 0) {
    my $daemon = Mojo::Server::Daemon->new(listen => ['http://127.0.0.1:0'], silent => 1);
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

  my $wait_port = sub {
    for (1 .. 100) {
      last if -s $port_file;
      sleep 0.05;
    }
    open my $pf, '<', $port_file or die $!;
    chomp(my $p = <$pf>);
    close $pf;
    return $p;
  };
  my $port = eval { $wait_port->() };
  my $cleanup_server = sub {
    if ($pid) {
      kill 'TERM', $pid;
      waitpid($pid, 0);
      $pid = 0;
    }
  };

  # Fixed-length oversized admin request receives 413 without buffering full body.
  my $sock1 = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'tcp', Timeout => 5)
    or die "connect failed: $!";
  print {$sock1} "POST /_repositorio/admin/repositories HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10000\r\n\r\n" . ('A' x 300);
  $sock1->flush;
  my $resp1 = do { local $/; <$sock1> };
  close $sock1;
  like($resp1, qr{\AHTTP/1\.[01] 413 }, 'fixed-length oversized admin request receives 413 while reading');

  # Chunked oversized admin request receives 413 while reading.
  my $sock2 = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'tcp', Timeout => 5)
    or die "connect failed: $!";
  my $chunk = 'B' x 300;
  print {$sock2} sprintf("POST /_repositorio/admin/repositories HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", length($chunk), $chunk);
  $sock2->flush;
  my $resp2 = do { local $/; <$sock2> };
  close $sock2;
  like($resp2, qr{\AHTTP/1\.[01] 413 }, 'chunked oversized admin request receives 413 while reading');

  $cleanup_server->();

  # Docker server allows blob upload larger than admin limit while enforcing manifest 4 MiB limit.
  local $ENV{REPO_NAME} = 'docker';
  my $docker = Test::Mojo->new('Rex::Repositorio::Server::Docker');
  my $blob = 'D' x 1024;
  my $digest = 'sha256:' . sha256_hex($blob);
  $docker->post_ok("/v2/team/app/blobs/uploads/?digest=$digest" => {'Content-Type' => 'application/octet-stream'} => $blob)
    ->status_is(201);
  $docker->put_ok('/v2/team/app/manifests/latest' => {'Content-Type' => 'application/vnd.oci.image.manifest.v1+json'} => ('X' x (4 * 1024 * 1024 + 64)))
    ->status_is(413);
};

done_testing();
