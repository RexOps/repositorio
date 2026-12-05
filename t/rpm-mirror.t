use strict;
use warnings;
use Compress::Zlib qw(memGzip);
use Digest::SHA qw(sha256_hex sha512_hex);
use File::Spec;
use File::Temp qw(tempdir tempfile);
use HTTP::Response;
use IO::All;
use Log::Dispatch;
use Rex::Repositorio;
use Rex::Repositorio::Repository::MirrorProgress;
use Test::More;

{
  package Local::RpmMirrorUA;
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
my $base = 'https://rpm.example.invalid';
my $zstd_available = grep { -x File::Spec->catfile( $_, 'zstd' ) } File::Spec->path;
my ( @requests, %files );
my $package_path = 'x86_64/example.rpm';
my $primary_path = 'repodata/indexes/primary.xml.gz';
my $manifest_path = 'repodata/repomd.xml';

{
  no warnings 'redefine';
  local *Rex::Repositorio::ua = sub {
    return bless { files => \%files, requests => \@requests }, 'Local::RpmMirrorUA';
  };

  subtest 'YUM refreshes signed gzip repositories safely' => sub {
    my $manifest_url = "$base/yum/$manifest_path";
    my $primary_url = "$base/yum/$primary_path";
    my $package_url = "$base/yum/$package_path";
    my $primary = memGzip( primary_xml('old package') );
    my $manifest = manifest_xml( 1, [ 'primary', $primary_path, $primary, 'sha256' ] );
    @files{ $manifest_url, $primary_url, "$manifest_url.asc", $package_url } =
      ( $manifest, $primary, 'old signature', 'old package' );

    is( run_mirror( 'yum', 'Yum' ), '', 'mirrors gzip repository and its packages' );
    is( contents( 'yum', $package_path ), 'old package', 'publishes package at its advertised path' );
    is( contents( 'yum', $primary_path ), $primary, 'preserves nested metadata paths' );
    is( contents( 'yum', "$manifest_path.asc" ), 'old signature', 'preserves detached signature' );
    is( scalar( grep { $_ eq $manifest_url } @requests ), 1, 'fetches the manifest once' );
    is( scalar( grep { $_ eq $primary_url } @requests ), 1, 'downloads and parses the same primary index' );

    my $updateinfo_path = 'repodata/updateinfo.xml';
    my $updateinfo = '<updates/>';
    my $next = memGzip( primary_xml('new package') );
    my $next_manifest = manifest_xml( 2, [ 'primary', $primary_path, $next, 'sha256' ],
      [ 'updateinfo', $updateinfo_path, $updateinfo, 'sha256' ] );
    @files{ $manifest_url, $primary_url, "$manifest_url.asc", "$base/yum/$updateinfo_path", $package_url } =
      ( $next_manifest, $next, 'new signature', 'corrupted', 'new package' );
    like( run_mirror( 'yum', 'Yum', checksums => 1 ), qr/RPM checksum or size mismatch/, 'rejects corrupted RPM metadata' );
    is( contents( 'yum', $manifest_path ), $manifest, 'keeps published manifest on failed refresh' );
    is( contents( 'yum', "$manifest_path.asc" ), 'old signature', 'keeps signature with its original manifest' );
    is( contents( 'yum', $primary_path ), $primary, 'keeps original primary even when new href is identical' );

    $files{"$base/yum/$updateinfo_path"} = $updateinfo;
    delete $files{"$manifest_url.asc"};
    is( run_mirror( 'yum', 'Yum', checksums => 1 ), '', 'refreshes without an update flag' );
    is( contents( 'yum', $manifest_path ), $next_manifest, 'publishes new metadata generation' );
    is( contents( 'yum', $package_path ), 'new package', 'replaces package of equal size using hash checks' );
    ok( !-e local_path( 'yum', "$manifest_path.asc" ), 'removes detached signature when upstream removes it' );

    is( run_mirror( 'yum', 'Yum', checksums => 1 ), '', 're-running succeeds' );
    ok( !grep( $_ eq $primary_url || $_ eq $package_url, @requests ), 'reuses verified metadata and packages' );

    unlink local_path( 'yum', $package_path ) or die $!;
    delete $files{$package_url};
    like( run_mirror( 'yum', 'Yum' ), qr/failed and exhausted all retries/, 'a missing package fails by default' );
    is( run_mirror( 'yum', 'Yum', skip_missing => 1 ), '', 'honors DownloadSkip404 for packages' );
  };

  subtest 'RPM progress counts only packages still missing' => sub {
    my $name = 'rpm-progress';
    my $package = 'new RPM for progress testing';
    my $primary = memGzip(primary_xml($package));
    @files{"$base/$name/$manifest_path", "$base/$name/$primary_path", "$base/$name/$package_path"} = (
      manifest_xml(1, ['primary', $primary_path, $primary, 'sha256']), $primary, $package,
    );
    my $app = Rex::Repositorio->new(logger => $logger, config => {
      RepositoryRoot => $root, TagStyle => 'TopDir', DownloadRetryCount => 0,
      Repository => {$name => {local => $name, type => 'Yum', url => "$base/$name"}},
    });
    my $snapshot;
    my $progress = Rex::Repositorio::Repository::MirrorProgress->new(sub { $snapshot = shift });
    $app->mirror(repo => $name, update_files => 1, mirror_progress => $progress);
    is($snapshot->{totalPackageBytes}, length($package), 'RPM index reports the planned package bytes');
    is($snapshot->{remainingPackageBytes}, 0, 'successful transfer finishes the plan');
    is(contents($name, $package_path), $package, 'reporting still publishes the downloaded RPM');

    $progress = Rex::Repositorio::Repository::MirrorProgress->new(sub { $snapshot = shift });
    @requests = ();
    $app->mirror(repo => $name, update_files => 1, mirror_progress => $progress);
    is($snapshot->{totalPackageBytes}, 0, 'reused RPM is excluded from the plan');
    ok(!grep($_ eq "$base/$name/$package_path", @requests), 'completed RPM was not fetched again');
  };

  subtest 'progress publishes the next file before its request can block' => sub {
    local *Rex::Repositorio::Repository::MirrorProgress::clock_gettime = sub { 100 };
    my $snapshot;
    my $progress = Rex::Repositorio::Repository::MirrorProgress->new(sub { $snapshot = shift });
    $progress->plan_packages(30, 0);
    $progress->begin_file('/first.rpm', 10);
    $progress->receive('/first.rpm', 10, 10);
    $progress->finish_file('/first.rpm');
    $progress->package_done(10, 1);

    $progress->begin_file('/second.rpm', 20);
    is_deeply($snapshot->{files}, [{path => '/second.rpm', receivedBytes => 0, totalBytes => 20}],
      'publishes the new file without waiting for its first bytes');
    is($snapshot->{remainingPackageBytes}, 20, 'includes completion of the previous file');
    ok(!exists $snapshot->{files}[0]{packageBytes}, 'package byte budget stays internal');
  };

  subtest 'progress counts every package file still downloading' => sub {
    local *Rex::Repositorio::Repository::MirrorProgress::clock_gettime = sub { 100 };
    my $snapshot;
    my $progress = Rex::Repositorio::Repository::MirrorProgress->new(sub { $snapshot = shift });
    $progress->plan_packages(30, 0);
    $progress->begin_file('/first.rpm', 10);
    $progress->receive('/first.rpm', 4);
    $progress->begin_file('/second.rpm', 20);
    $progress->receive('/second.rpm', 6);
    $progress->flush;
    is($snapshot->{remainingPackageBytes}, 20, 'remaining bytes subtract both partial downloads');
    is_deeply($snapshot->{files}, [
      {path => '/first.rpm', receivedBytes => 4, totalBytes => 10},
      {path => '/second.rpm', receivedBytes => 6, totalBytes => 20},
    ], 'lists every file downloading at once');
    $progress->begin_file('/first.rpm', 10);
    is_deeply([map { $_->{path} } @{ $snapshot->{files} }], ['/first.rpm', '/second.rpm'],
      'retrying a file keeps a single entry');
    is($snapshot->{files}[0]{receivedBytes}, 0, 'a retry starts that file at zero bytes');
  };

  subtest 'OpenSuSE uses root RPM-MD and SHA512' => sub {
    plan skip_all => 'zstd not available' unless $zstd_available;
    my $manifest_url = "$base/suse/$manifest_path";
    my $path = 'repodata/primary.xml.zst';
    my $primary = compress_zstd( primary_xml('rpm signed payload') );
    my $manifest = manifest_xml( 1, [ 'primary', $path, $primary, 'sha512' ] );
    @files{ $manifest_url, "$manifest_url.asc", "$manifest_url.key", "$base/suse/$path", "$base/suse/$package_path" } =
      ( $manifest, 'suse signature', 'suse key', $primary, 'rpm signed payload' );
    is( run_mirror( 'suse', 'OpenSuSE', checksums => 1 ), '', 'mirrors SHA512 metadata and Zstandard package index' );
    is( contents( 'suse', $package_path ), 'rpm signed payload', 'mirrors package from repository root' );
    is( contents( 'suse', "$manifest_path.asc" ), 'suse signature', 'retains signature' );
    is( contents( 'suse', "$manifest_path.key" ), 'suse key', 'retains public key' );
    ok( !grep( $_ eq "$base/suse/content", @requests ), 'root RPM-MD works without YaST control file' );
  };

  subtest 'metadata-only RPM mirror keeps compressed bytes' => sub {
    my $zst_path = 'repodata/primary.xml.zst';
    my $zck_path = 'repodata/primary.xml.zck';
    my $opaque = 'compressed metadata placeholder';
    @files{ "$base/metadata/$manifest_path", "$base/metadata/$zst_path", "$base/metadata/$zck_path" } =
      ( manifest_xml( 1, [ 'primary', $zst_path, $opaque, 'sha256' ],
          [ 'primary_zck', $zck_path, 'zchunk fixture', 'sha256' ] ),
        $opaque, 'zchunk fixture' );
    is( run_mirror( 'metadata', 'Yum', 'no-update-files' => 1 ), '', 'mirrors metadata without a decompressor or package fetch' );
    is( contents( 'metadata', $zst_path ), $opaque, 'publishes original zstd bytes' );
    is( contents( 'metadata', $zck_path ), 'zchunk fixture', 'mirrors Zchunk variant unchanged' );
  };

  subtest 'OpenSuSE falls back to legacy YaST when root repomd is absent' => sub {
    my $nested_url = "$base/legacy/old";
    my $description = 'fixture description';
    my $primary = memGzip( primary_xml('legacy rpm') );
    my $manifest = manifest_xml( 1, [ 'primary', $primary_path, $primary, 'sha256' ] );
    @files{ "$base/legacy/content", "$base/legacy/content.asc", "$base/legacy/descr/packages",
      "$nested_url/$manifest_path", "$nested_url/$primary_path", "$nested_url/$package_path" } =
      ( "DATADIR old\nDESCRDIR descr\nMETA SHA256 " . sha256_hex($description) . " packages\n",
        'legacy signature', $description, $manifest, $primary, 'legacy rpm' );
    is( run_mirror( 'legacy', 'OpenSuSE' ), '', 'mirrors YaST content and nested RPM-MD' );
    is( contents( 'legacy', 'descr/packages' ), $description, 'checks and publishes YaST metadata' );
    is( contents( 'legacy', "old/$package_path" ), 'legacy rpm', 'retains legacy package location' );
    is( contents( 'legacy', 'content.asc' ), 'legacy signature', 'retains YaST content signature' );
  };
}

sub run_mirror {
  my ( $name, $type, %options ) = @_;
  @requests = ();
  my $skip_missing = delete $options{skip_missing};
  my $app = Rex::Repositorio->new( logger => $logger, config => {
    RepositoryRoot => $root, DownloadRetryCount => 0, DownloadSkip404 => $skip_missing,
    Repository => { $name => { local => $name, type => $type, url => "$base/$name" } },
  } );
  eval { $app->run( mirror => 1, repo => $name, %options ); 1 };
  return $@;
}

sub local_path {
  return File::Spec->catfile( $root, 'head', @_ );
}

sub contents {
  return io( local_path(@_) )->binary->all;
}

sub primary_xml {
  my ($package) = @_;
  return '<metadata xmlns="http://linux.duke.edu/metadata/common"><package type="rpm">'
    . '<name>example</name><checksum type="sha512">' . sha512_hex($package)
    . '</checksum><size package="' . length($package) . '"/><location href="' . $package_path . '"/></package></metadata>';
}

sub manifest_xml {
  my ( $revision, @metadata ) = @_;
  my $data = join '', map {
    my ( $type, $path, $content, $algorithm ) = @$_;
    my $checksum = $algorithm eq 'sha512' ? sha512_hex($content) : sha256_hex($content);
    "<data type=\"$type\"><checksum type=\"$algorithm\">$checksum</checksum>"
      . '<size>' . length($content) . "</size><location href=\"$path\"/></data>";
  } @metadata;
  return "<repo:repomd xmlns:repo=\"http://linux.duke.edu/metadata/repo\"><revision>$revision</revision>"
    . "$data</repo:repomd>";
}

sub compress_zstd {
  my ($bytes) = @_;
  my ( $input, $file ) = tempfile( DIR => $tmp, UNLINK => 1 );
  print {$input} $bytes;
  close $input or die $!;
  open my $zstd, '-|', 'zstd', '-q', '-c', '--', $file or die $!;
  binmode $zstd;
  local $/;
  my $result = <$zstd>;
  close $zstd or die 'zstd failed';
  return $result;
}

done_testing;
