use strict;
use warnings;
use Digest::SHA qw(sha256_hex sha512_hex);
use File::Temp qw(tempdir);
use Mojo::JSON qw(encode_json);
use Mojo::Util qw(b64_encode);
use Test::Mojo;
use Test::More;

my $root = tempdir( CLEANUP => 1 );
my $secret = "$root/password";
open my $password, '>', $secret or die $!;
print {$password} "test-only-password\n";
close $password or die $!;

my $config = {
  RepositoryRoot => $root,
  Repository => {
    registry => { local => 'registry', type => 'Docker' },
    private => { local => 'private', type => 'Docker', auth_user => 'robot', auth_password_file => $secret },
  },
};
local $ENV{REPO_CONFIG} = encode_json($config);
local $ENV{REPO_NAME} = 'registry';
my $test = Test::Mojo->new('Rex::Repositorio::Server::Docker');
$test->app->log->level('fatal');
my $repo = '/v2/team/project/example';
my $oci_manifest = 'application/vnd.oci.image.manifest.v1+json';
my $oci_index = 'application/vnd.oci.image.index.v1+json';
my $docker_manifest = 'application/vnd.docker.distribution.manifest.v2+json';
my $cfg_type = 'application/vnd.oci.image.config.v1+json';
my $layer_type = 'application/vnd.oci.image.layer.v1.tar';
my $octet = { 'Content-Type' => 'application/octet-stream' };

sub descriptor {
  my ( $type, $bytes ) = @_;
  return { mediaType => $type, digest => 'sha256:' . sha256_hex($bytes), size => length $bytes };
}

$test->get_ok('/v2/')->status_is(200)->header_is('Docker-Distribution-Api-Version', 'registry/2.0')->json_is({});
$test->get_ok('/v1/_ping')->status_is(404);
$test->get_ok('/v2/_catalog')->status_is(200)->json_is('/repositories', []);
$test->get_ok('/v2/Upper/blobs/invalid')->status_is(400)->json_is('/errors/0/code', 'NAME_INVALID');
$test->get_ok("$repo/manifests/.unknown")->status_is(404)->json_is('/errors/0/code', 'MANIFEST_UNKNOWN');

subtest 'monolithic upload and download by digest' => sub {
  my $config_body = '{}';
  my $cfg = descriptor($cfg_type, $config_body);
  my $digest = $cfg->{digest};
  $test->post_ok("$repo/blobs/uploads/?digest=$digest" => $octet => $config_body)
    ->status_is(201)->header_is('Location', "$repo/blobs/$digest")->header_is('Docker-Content-Digest', $digest);
  $test->head_ok("$repo/blobs/$digest")->status_is(200)->header_is('Content-Length', 2)->content_is('');
  $test->get_ok("$repo/blobs/$digest")->status_is(200)->content_is($config_body);
  $test->get_ok("$repo/blobs/$digest" => { Range => 'bytes=-1' })->status_is(206)
    ->header_is('Content-Range', 'bytes 1-1/2')->content_is('}');
  $test->get_ok("$repo/blobs/$digest" => { Range => 'bytes=2-5' })->status_is(416);
  $test->post_ok("$repo/blobs/uploads/?digest=$digest" => $octet => 'not the config')
    ->status_is(400)->json_is('/errors/0/code', 'DIGEST_INVALID');
  $test->get_ok("$repo/blobs/$digest")->status_is(200)->content_is($config_body);
};

subtest 'ordered and resumable upload, completion, mount and cancel' => sub {
  my $layer = 'hello world';
  my $hash = 'sha256:' . sha256_hex($layer);
  $test->post_ok("$repo/blobs/uploads/")->status_is(202)->header_like('Docker-Upload-UUID', qr/^[a-f0-9-]{36}$/);
  my $upload = $test->tx->res->headers->location;
  $test->patch_ok($upload => { %$octet, 'Content-Range' => '0-5' } => 'hello ')
    ->status_is(202)->header_is('Range', '0-5')->header_is('Location', $upload);
  $test->patch_ok($upload => { %$octet, 'Content-Range' => '7-11' } => 'world')
    ->status_is(416)->header_is('Range', '0-5');
  $test->get_ok($upload)->status_is(204)->header_is('Range', '0-5');
  $test->put_ok("$upload?digest=$hash" => $octet => 'wrong')->status_is(400)->header_is('Range','0-5');
  $test->put_ok("$upload?digest=$hash" => { %$octet, 'Content-Range' => '6-10' } => 'world')
    ->status_is(201)->header_is('Docker-Content-Digest', $hash);
  $test->get_ok($upload)->status_is(404)->json_is('/errors/0/code', 'BLOB_UPLOAD_UNKNOWN');
  $test->get_ok("$repo/blobs/$hash")->status_is(200)->content_is($layer);

  my $other = '/v2/team/copy';
  $test->post_ok("$other/blobs/uploads/?mount=$hash&from=team/project/example")
    ->status_is(201)->header_is('Location', "$other/blobs/$hash");
  $test->get_ok("$other/blobs/$hash")->status_is(200)->content_is($layer);
  $test->delete_ok("$other/blobs/$hash")->status_is(202);
  $test->get_ok("$other/blobs/$hash")->status_is(404);
  $test->get_ok("$repo/blobs/$hash")->status_is(200)->content_is($layer);
  $test->post_ok("$other/blobs/uploads/?mount=$hash")->status_is(201);
  $test->get_ok("$other/blobs/$hash")->status_is(200)->content_is($layer);

  $test->post_ok("$other/blobs/uploads/?mount=$hash&from=missing")->status_is(202);
  my $cancel = $test->tx->res->headers->location;
  $test->delete_ok($cancel)->status_is(204);
  $test->get_ok($cancel)->status_is(404);

  my $empty = 'sha512:' . sha512_hex('');
  $test->post_ok("$other/blobs/uploads/?digest=$empty" => $octet => '')
    ->status_is(201)->header_is('Docker-Content-Digest', $empty);
  $test->get_ok("$other/blobs/$empty")->status_is(200)->content_is('');
};

subtest 'manifest types, OCI indexes, tags and referrers' => sub {
  my $cfg = descriptor($cfg_type, '{}');
  my $layer = descriptor($layer_type, 'hello world');
  my $image = encode_json({ schemaVersion => 2, mediaType => $oci_manifest, config => $cfg, layers => [$layer] });
  my $image_desc = descriptor($oci_manifest, $image);
  my $image_digest = $image_desc->{digest};
  $test->put_ok("$repo/manifests/v1.2.3" => { 'Content-Type' => $oci_manifest } => $image)
    ->status_is(201)->header_is('Docker-Content-Digest', $image_digest);
  $test->get_ok("$repo/manifests/v1.2.3" => { Accept => $oci_manifest })->status_is(200)
    ->header_is('Content-Type', $oci_manifest)->content_is($image);
  $test->head_ok("$repo/manifests/$image_digest")->status_is(200)->header_is('Docker-Content-Digest', $image_digest)
    ->header_is('Content-Length', length $image)->content_is('');
  $test->get_ok("$repo/manifests/v1.2.3" => { Accept => $docker_manifest })->status_is(406);

  my $index = encode_json({ schemaVersion => 2, mediaType => $oci_index, manifests => [
    { %$image_desc, platform => { architecture => 'arm64', os => 'linux' } },
  ], annotations => { description => 'a' x 1200 } });
  $test->put_ok("$repo/manifests/latest" => { 'Content-Type' => $oci_index } => $index)->status_is(201);
  $test->get_ok("$repo/manifests/latest" => { Accept => $oci_index, 'Accept-Encoding' => 'gzip' })->status_is(200)
    ->header_is('Content-Type', $oci_index)->header_is('Content-Encoding', undef)
    ->header_is('Content-Length', length $index)
    ->header_is('Docker-Content-Digest', 'sha256:' . sha256_hex($index))->content_is($index);

  my $docker = encode_json({ schemaVersion => 2, config => $cfg, layers => [$layer] });
  $test->put_ok("$repo/manifests/docker" => { 'Content-Type' => $docker_manifest } => $docker)->status_is(201);
  $test->get_ok("$repo/manifests/docker" => { Accept => $docker_manifest })
    ->status_is(200)->header_is('Content-Type', $docker_manifest)->content_is($docker);
  $test->get_ok("$repo/tags/list?n=2")->status_is(200)->json_is('/tags', ['docker','latest'])
    ->header_is('Link', "<$repo/tags/list?n=2&last=latest>; rel=\"next\"");
  $test->get_ok("$repo/tags/list?n=2&last=latest")->status_is(200)->json_is('/tags',['v1.2.3']);
  $test->get_ok("$repo/tags/list?n=0")->status_is(200)->json_is('/tags',[]);

  my $absent = descriptor($oci_manifest,'not uploaded');
  my $artifact = encode_json({ schemaVersion => 2, mediaType => $oci_manifest, config => $cfg,
    layers => [], artifactType => 'application/example', subject => $absent, annotations => { purpose => 'test' } });
  my $artifact_digest = 'sha256:' . sha256_hex($artifact);
  my $subject = $absent->{digest};
  $test->put_ok("$repo/manifests/$artifact_digest" => { 'Content-Type' => $oci_manifest } => $artifact)
    ->status_is(201)->header_is('OCI-Subject', $subject);
  $test->get_ok("$repo/referrers/$subject?artifactType=application/example")->status_is(200)
    ->header_is('Content-Type', $oci_index)->header_is('OCI-Filters-Applied', 'artifactType')
    ->json_is('/manifests/0/digest', $artifact_digest)->json_is('/manifests/0/annotations/purpose','test');
  $test->get_ok("$repo/referrers/$subject?artifactType=none")->status_is(200)->json_is('/manifests',[]);
  $test->delete_ok("$repo/manifests/$artifact_digest")->status_is(202);
  $test->get_ok("$repo/referrers/$subject")->status_is(200)->json_is('/manifests',[]);

  my $bad = encode_json({ schemaVersion => 2, config => $cfg, layers => [descriptor($layer_type,'unknown')] });
  $test->put_ok("$repo/manifests/bad" => { 'Content-Type' => $oci_manifest } => $bad)
    ->status_is(400)->json_is('/errors/0/code', 'MANIFEST_BLOB_UNKNOWN');
  $test->put_ok("$repo/manifests/$image_digest" => { 'Content-Type' => $docker_manifest } => $docker)
    ->status_is(400)->json_is('/errors/0/code','DIGEST_INVALID');

  $test->delete_ok("$repo/manifests/v1.2.3")->status_is(202);
  $test->get_ok("$repo/manifests/v1.2.3")->status_is(404);
  $test->get_ok("$repo/manifests/$image_digest")->status_is(200);
  $test->get_ok('/v2/_catalog?n=2')->status_is(200)->json_is('/repositories',['team/copy','team/project/example']);
};

subtest 'private registry protects reads and writes' => sub {
  local $ENV{REPO_NAME} = 'private';
  my $private = Test::Mojo->new('Rex::Repositorio::Server::Docker');
  $private->get_ok('/v2/')->status_is(401)->header_like('WWW-Authenticate', qr/\ABasic /)
    ->json_is('/errors/0/code', 'UNAUTHORIZED');
  $private->post_ok('/v2/team/repo/blobs/uploads/')->status_is(401);
  my $auth = { Authorization => 'Basic ' . b64_encode('robot:test-only-password', '') };
  $private->get_ok('/v2/' => $auth)->status_is(200);
  $private->post_ok('/v2/team/repo/blobs/uploads/' => $auth)->status_is(202);
};

done_testing;
