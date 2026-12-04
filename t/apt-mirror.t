use strict;
use warnings;
use Compress::Zlib qw(memGzip);
use Digest::SHA qw(sha1_hex sha256_hex sha512_hex);
use File::Spec;
use File::Temp qw(tempdir);
use HTTP::Response;
use IO::All;
use Log::Dispatch;
use Rex::Repositorio;
use Test::More;

{
  package Local::MirrorUA;

  sub get {
    my ( $self, $url, $callback_name, $callback ) = @_;
    push @{ $self->{requests} }, $url;
    return HTTP::Response->new( 404, 'Not Found' ) unless exists $self->{files}{$url};
    my $response = HTTP::Response->new( 200, 'OK' );
    $callback->( $self->{files}{$url}, $response, undef );
    return $response;
  }
}

my $tmp = tempdir( CLEANUP => 1 );
my $root = File::Spec->catdir( $tmp, 'mirror' );
my $logger = Log::Dispatch->new( outputs => [
  [ 'File', min_level => 'error', filename => File::Spec->catfile( $tmp, 'mirror.log' ) ],
] );
my $base = 'https://apt.example.invalid';
my @requests;
my $files;

{
  no warnings 'redefine';
  local *Rex::Repositorio::ua = sub {
    return bless { files => $files, requests => \@requests }, 'Local::MirrorUA';
  };

  my $index_path = 'main/binary-amd64/Packages.gz';
  my $pkgfile = 'pool/main/example.deb';
  my $first_index = binary_index( 'SHA512', [ $pkgfile, 'old package' ] );
  my $first_release = release_file( 'SHA512', $index_path, $first_index );
  my $first_hash_path = "main/binary-amd64/by-hash/SHA512/" . sha512_hex($first_index);
  my $suite = "$base/dists/modern";
  @$files{ "$suite/InRelease", "$suite/$first_hash_path", "$base/$pkgfile" } =
    ( clearsigned($first_release), $first_index, 'old package' );

  is( run_mirror('modern'), '', 'SHA512 InRelease-only mirror completes' );
  is( contents('modern', 'dists/modern/InRelease'), clearsigned($first_release), 'publishes upstream InRelease bytes' );
  is( contents('modern', "dists/modern/$index_path"), $first_index, 'publishes canonical index even if upstream only has by-hash' );
  is( contents('modern', "dists/modern/$first_hash_path"), $first_index, 'publishes SHA512 by-hash index' );
  is( contents('modern', $pkgfile), 'old package', 'downloads package with SHA512 checksum' );

  my $second_pkg = 'pool/main/other.deb';
  my $second_index = binary_index( 'SHA512', [ $pkgfile, 'new package' ], [ $second_pkg, 'good' ] );
  my $second_release = release_file( 'SHA512', $index_path, $second_index );
  @$files{ "$suite/InRelease", "$suite/$index_path", "$base/$pkgfile", "$base/$second_pkg" } =
    ( clearsigned($second_release), $second_index, 'new package', 'fail' );

  like( run_mirror('modern'), qr/APT checksum or size mismatch/, 'rejects a package with the wrong checksum' );
  is( contents('modern', 'dists/modern/InRelease'), clearsigned($first_release), 'failed update retains old InRelease' );
  is( contents('modern', "dists/modern/$index_path"), $first_index, 'failed update retains old canonical index' );
  is( contents('modern', $pkgfile), 'old package', 'failed update retains existing package with a replacement' );
  ok( !-e local_path('modern', $second_pkg), 'failed package stays outside the mirror' );

  $files->{"$base/$second_pkg"} = 'good';
  is( run_mirror('modern'), '', 'repeat mirrors newer metadata without an update flag' );
  is( contents('modern', 'dists/modern/InRelease'), clearsigned($second_release), 'publishes new snapshot' );
  is( contents('modern', $pkgfile), 'new package', 'publishes replacement after verification' );
  is( contents('modern', "dists/modern/$first_hash_path"), $first_index, 'keeps by-hash index for clients on the preceding snapshot' );
  my $second_hash_path = "main/binary-amd64/by-hash/SHA512/" . sha512_hex($second_index);
  is( contents('modern', "dists/modern/$second_hash_path"), $second_index, 'builds by-hash locally when upstream only offers canonical URL' );

  $files->{"$suite/Release"} = $first_release;
  like( run_mirror('modern'), qr/different snapshots/, 'rejects out-of-sync detached Release' );
  is( contents('modern', 'dists/modern/InRelease'), clearsigned($second_release), 'keeps the previous signed snapshot after release mismatch' );

  my $legacy = "$base/dists/legacy";
  my $legacy_index = binary_index( 'SHA1', [ 'pool/main/legacy.deb', 'legacy data' ] );
  my $legacy_release = release_file( 'SHA1', $index_path, $legacy_index );
  @$files{ "$legacy/Release", "$legacy/Release.gpg", "$legacy/$index_path", "$base/pool/main/legacy.deb" } =
    ( $legacy_release, 'detached signature', $legacy_index, 'legacy data' );
  is( run_mirror('legacy'), '', 'keeps detached-signature and SHA1 compatibility' );
  is( contents('legacy', 'dists/legacy/Release.gpg'), 'detached signature', 'copies the detached signature' );
  is( contents('legacy', 'pool/main/legacy.deb'), 'legacy data', 'copies legacy SHA1 package' );

  subtest 'SHA256 XZ indexes and architecture-independent packages' => sub {
    my $source = "$base/dists/security";
    my $native_path = 'main/binary-amd64/Packages.xz';
    my $all_path = 'main/binary-all/Packages.gz';
    # An empty index produced by xz -c.
    my $native = pack 'H*', 'fd377a585a000004e6d6b446000000001cdf44211fb6f37d010000000004595a';
    my $all = binary_index( 'SHA256', [ 'pool/main/independent.deb', 'all data' ] );
    my $release = release_file( 'SHA256', $native_path, $native );
    $release .= ' ' . sha256_hex($all) . ' ' . length($all) . " $all_path\n";
    @$files{ "$source/InRelease", "$source/$native_path", "$source/$all_path", "$base/pool/main/independent.deb" } =
      ( clearsigned($release), $native, $all, 'all data' );

    is( run_mirror('security', 'no-update-files' => 1), '', 'metadata-only run accepts XZ without decoding' );
    ok( !-f local_path('security', 'pool/main/independent.deb'), 'metadata-only run leaves package payloads alone' );
    SKIP: {
      skip 'xz not available', 2 unless grep { -x File::Spec->catfile( $_, 'xz' ) } File::Spec->path;
      is( run_mirror('security'), '', 'reads empty XZ index and mirrors architecture-all index' );
      is( contents('security', 'pool/main/independent.deb'), 'all data', 'downloads architecture-independent package' );
    }
  };
}

sub run_mirror {
  my ( $suite, %options ) = @_;
  my $app = Rex::Repositorio->new( logger => $logger, config => {
    RepositoryRoot => $root, DownloadRetryCount => 0,
    Repository => { $suite => {
      type => 'Apt', url => $base, local => $suite, dist => $suite, arch => 'amd64', component => 'main',
    } },
  } );
  eval { $app->run( mirror => 1, repo => $suite, %options ); 1 };
  return $@;
}

sub local_path {
  return File::Spec->catfile( $root, 'head', @_ );
}

sub contents {
  return io( local_path(@_) )->binary->all;
}

sub release_file {
  my ( $algorithm, $path, $index ) = @_;
  my %hash = ( SHA1 => \&sha1_hex, SHA256 => \&sha256_hex, SHA512 => \&sha512_hex );
  return "Origin: Fixture\nAcquire-By-Hash: yes\n$algorithm:\n "
    . $hash{$algorithm}->($index) . ' ' . length($index) . " $path\n";
}

sub binary_index {
  my ( $algorithm, @packages ) = @_;
  my %hash = ( SHA1 => \&sha1_hex, SHA256 => \&sha256_hex, SHA512 => \&sha512_hex );
  return memGzip( join '', map {
    my ( $path, $data ) = @$_;
    "Package: example\nFilename: $path\nSize: " . length($data)
      . "\n$algorithm: " . $hash{$algorithm}->($data) . "\n\n";
  } @packages );
}

sub clearsigned {
  return "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n"
    . $_[0] . "-----BEGIN PGP SIGNATURE-----\n\nfixture\n-----END PGP SIGNATURE-----\n";
}

done_testing;
