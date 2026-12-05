use strict;
use warnings;
use Cwd 'getcwd';
use Digest::SHA 'sha256_hex';
use File::Basename 'dirname';
use File::Path 'make_path';
use File::Temp 'tempdir';
use IO::Compress::Zip qw($ZipError);
use JSON::XS qw(decode_json encode_json);
use Log::Dispatch;
use Mojo::Transaction::HTTP;
use Test::More;
use Rex::Repositorio;
use Rex::Repositorio::Errata::Version 'compare_versions';
use Rex::Repositorio::Server::Yum;

local $ENV{REPOSITORIO_DB_DSN};

my $bin = getcwd() . '/bin/repositorio';
my $root = tempdir(CLEANUP => 1);
my $archive = "$root/advisories.zip";
my $config = {
  RepositoryRoot => "$root/mirror", TagStyle => 'BottomDir',
  Repository => {
    deb => {type => 'Apt', local => 'debian/mirror', dist => 'stable', arch => 'amd64',
      component => 'main', errata => 'osv', errata_ecosystem => 'Debian:13', errata_archive => $archive},
    rpm => {type => 'Yum', local => 'rpm', errata => 'osv', errata_ecosystem => 'Rocky Linux:9',
      errata_archive => $archive},
  },
};
my $app = Rex::Repositorio->new(config => $config, logger => Log::Dispatch->new);

sub write_file {
  my ($path, $contents) = @_;
  make_path(dirname($path));
  open my $fh, '>:raw', $path or die "$path: $!";
  print {$fh} $contents or die "$path: $!";
  close $fh or die "$path: $!";
}

sub advisory {
  my ($id, $ecosystem, $package, @events) = @_;
  return {
    id => $id, summary => "Advisory $id",
    affected => [{package => {ecosystem => $ecosystem, name => $package},
      ranges => [{type => 'ECOSYSTEM', events => \@events}]}],
  };
}

sub write_archive {
  my ($file, @records) = @_;
  my $zip = IO::Compress::Zip->new($file, Name => "$records[0]->{id}.json") or die $ZipError;
  for my $i (0 .. $#records) {
    $zip->newStream(Name => "$records[$i]->{id}.json") or die $ZipError if $i;
    $zip->print(encode_json($records[$i])) or die $ZipError;
  }
  $zip->close or die $ZipError;
}

sub apt_index {
  my ($tag, @versions) = @_;
  my $dir = "$root/mirror/debian/mirror/$tag";
  my $base = 'main/binary-amd64/Packages';
  my $index = join '', map {
    my ($binary, $source, $file) = @$_;
    "Package: example-bin\nVersion: $binary\nSource: example-src ($source)\n"
      . "Architecture: amd64\nFilename: pool/$file\n\n"
  } @versions;
  write_file("$dir/dists/stable/$base", $index);
  write_file("$dir/dists/stable/Release", "SHA256:\n " . sha256_hex($index) . ' '
    . length($index) . " $base\n");
  write_file("$dir/pool/$_->[2]", 'deb fixture') for @versions;
}

sub report {
  my (%options) = @_;
  return $app->errata_report(
    repo => 'deb', package => 'example-bin', version => '1:1.9-1+b1', arch => 'amd64', %options,
  );
}

sub by_id {
  my ($report) = @_;
  return { map { $_->{id} => $_ } @{ $report->{advisories} } };
}

sub request {
  my ($path) = @_;
  local $ENV{REPO_CONFIG} = encode_json($config);
  local $ENV{REPO_NAME} = 'deb';
  my $web = Rex::Repositorio::Server::Yum->new;
  my $transaction = Mojo::Transaction::HTTP->new;
  $transaction->req->method('GET')->url->parse($path);
  $web->handler($transaction);
  return ($transaction->res->code, decode_json($transaction->res->body));
}

sub cli {
  my (@options) = @_;
  my $cwd = getcwd();
  chdir $root or die $!;
  open my $pipe, '-|', $^X, $bin, @options or die $!;
  chdir $cwd or die $!;
  local $/;
  my $output = <$pipe> // '';
  close $pipe or die "CLI failed: $?";
  return $output;
}

subtest 'distribution versions' => sub {
  is(compare_versions('Yum', '1.10-1', '1.9-1'), 1, 'RPM numeric segments');
  is(compare_versions('Yum', '1:1.0-1', '9999-2'), 1, 'RPM epoch');
  is(compare_versions('Yum', '0:1.0-01', '1.0-1'), 0, 'RPM implicit epoch and leading zeroes');
  is(compare_versions('Yum', '1.0~rc1-1', '1.0-1'), -1, 'RPM tilde');
  is(compare_versions('Yum', '1.0^git1-1', '1.0-1'), 1, 'RPM caret after the base');
  is(compare_versions('Yum', '1.0^git1-1', '1.0.1-1'), -1, 'RPM caret before the next release');
  is(compare_versions('Apt', '1:1.0-1', '9999-2'), 1, 'Debian epoch');
  is(compare_versions('Apt', '1.0~rc1-1', '1.0-1'), -1, 'Debian tilde');
  is(compare_versions('Apt', '1.0', '1.0-0'), 0, 'Debian implicit revision');
  is(compare_versions('Apt', '1.0-1+deb13u10', '1.0-1+deb13u9'), 1, 'Debian security revision');
};

my $fixed = advisory('TEST-1', 'Debian:13', 'example-src',
  {introduced => '1:1.9-1'}, {fixed => '1:1.10-1'}, {introduced => '1:2.0-1'}, {fixed => '1:2.1-1'});
$fixed->{aliases} = ['CVE-2099-1000'];
my $open = advisory('TEST-2', 'Debian:13', 'example-src', {introduced => '0'});
my $bounded = advisory('TEST-3', 'Debian:13', 'example-src',
  {introduced => '0'}, {last_affected => '1:1.9-1'});
my $withdrawn = advisory('TEST-4', 'Debian:13', 'example-src', {introduced => '0'});
$withdrawn->{withdrawn} = '2026-12-01T00:00:00Z';
my $other = advisory('TEST-5', 'Debian:12', 'example-src', {introduced => '0'});
my $rpm = advisory('TEST-6', 'Rocky Linux:9', 'example-source', {introduced => '0'});
$rpm->{aliases} = ['CVE-2099-1001'];
write_archive($archive, $fixed, $open, $bounded, $withdrawn, $other, $rpm);

subtest 'OSV import and the existing CLI and HTTP entry points' => sub {
  my $installed = ['1:1.9-1+b1', '1:1.9-1', 'current.deb'];
  my $patched = ['1:1.10-1', '1:1.10-1', 'patched.deb'];
  my $reintroduced = ['1:2.0-1', '1:2.0-1', 'reintroduced.deb'];
  apt_index('head', $installed, $reintroduced);
  apt_index('stable', $installed, $patched);

  is(report()->{status}, 'unknown', 'no data before import');
  write_file("$root/repositorio.conf", <<"CONF");
RepositoryRoot = $root/mirror
TagStyle = BottomDir
<Repository deb>
  type = Apt
  local = debian/mirror
  dist = stable
  arch = amd64
  component = main
  errata = osv
  errata_ecosystem = Debian:13
  errata_archive = $archive
</Repository>
CONF
  like(cli('--repo=deb', '--update-errata'), qr/Imported OSV advisories/, 'imports the ZIP through the CLI');

  my $head = report();
  is($head->{status}, 'affected', 'source advisory applies to a rebuilt binary');
  my $advisories = by_id($head);
  is_deeply([sort keys %$advisories], [qw(TEST-1 TEST-2 TEST-3)], 'filters release and withdrawn entries');
  is($advisories->{'TEST-1'}->{status}, 'fix_not_available', 'later affected range is not a fix');
  is($advisories->{'TEST-2'}->{status}, 'fix_not_published', 'open range has no fix');
  is($advisories->{'TEST-3'}->{status}, 'fix_not_published', 'last affected is not a fix version');

  my $stable = report(tag => 'stable');
  my $available = by_id($stable)->{'TEST-1'};
  is($available->{status}, 'fix_available', 'selected snapshot contains a suitable fixed version');
  is($available->{available_version}, '1:1.10-1', 'reports binary package version');
  ok($available->{fix_mirrored}, 'reports downloaded package');
  my $cli_report = decode_json(cli('--repo=deb', '--errata', '--errata-json', '--tag=stable',
    '--package=example-bin', '--arch=amd64', '--version=1:1.9-1+b1'));
  is_deeply($cli_report, $stable, 'CLI JSON uses the selected tag and shared logic');

  my $query = 'package=example-bin&arch=amd64&version=1%3A1.9-1%2Bb1';
  my ($code, $http) = request("/stable/deb/errata?$query&format=details");
  is($code, 200, 'HTTP tag lookup works with BottomDir and a different local path');
  is_deeply($http, $stable, 'HTTP details match CLI');
  ($code, $http) = request("/stable/deb/errata?$query");
  is_deeply($http, $stable->{updates}, 'existing HTTP format remains version keyed');
  ($code) = request('/stable/deb/errata?format=details');
  is($code, 400, 'rejects incomplete parameters');
  ($code) = request("/missing/deb/errata?$query");
  is($code, 404, 'unknown tag');

  my $bad = "$root/bad.zip";
  write_file($bad, 'not a ZIP');
  local $config->{Repository}->{deb}->{errata_archive} = $bad;
  my $imported = eval { $app->update_errata(repo => 'deb'); 1 };
  ok(!$imported, 'failed refresh is reported');
  is_deeply(report(tag => 'stable'), $stable, 'keeps the previous complete snapshot after failure');
};

subtest 'RPM updateinfo and legacy errata' => sub {
  my $dir = "$root/mirror/rpm/head";
  my $primary = <<'XML';
<metadata xmlns:rpm="http://linux.duke.edu/metadata/rpm">
 <package><name>example</name><arch>noarch</arch><version epoch="0" ver="1.9" rel="1"/>
  <format><rpm:sourcerpm>example-source-1.9-1.src.rpm</rpm:sourcerpm></format><location href="current.rpm"/></package>
 <package><name>example</name><arch>noarch</arch><version epoch="0" ver="1.10" rel="1"/>
  <format><rpm:sourcerpm>example-source-1.10-1.src.rpm</rpm:sourcerpm></format><location href="fixed.rpm"/></package>
</metadata>
XML
  my $updateinfo = <<'XML';
<updates><update type="security"><id>RLSA-FIXTURE</id><title>Security update</title>
 <references><reference type="cve" id="CVE-2099-1001" href="https://example.invalid/advisory"/></references>
 <pkglist><collection><package name="example" arch="noarch" epoch="0" version="1.10" release="1"/></collection></pkglist>
</update></updates>
XML
  my $manifest = '<repomd>';
  for my $entry (['primary', $primary], ['updateinfo', $updateinfo]) {
    my ($type, $content) = @$entry;
    my $file = "repodata/$type.xml";
    write_file("$dir/$file", $content);
    $manifest .= qq{<data type="$type"><checksum type="sha256">} . sha256_hex($content)
      . qq{</checksum><location href="$file"/></data>};
  }
  write_file("$dir/repodata/repomd.xml", "$manifest</repomd>");
  write_file("$dir/fixed.rpm", 'rpm fixture');
  write_file("$dir/errata/noarch/e/example/errata.json", encode_json({
    '1.10-1' => [{advisory_name => 'OLD-1'}, {advisory_name => 'OLD-2'}],
  }));
  $app->update_errata(repo => 'rpm');
  my $report = report(repo => 'rpm', package => 'example', arch => 'x86_64', version => '1.9-1');
  my $match = by_id($report)->{'TEST-6'};
  is($match->{status}, 'fix_available', 'matching vendor update supplies a fix for a source advisory');
  is_deeply($match->{vendor_fixed_versions}, ['1.10-1'], 'CVE alias links the vendor advisory');
  is_deeply([map { $_->{advisory_name} } @{$report->{updates}->{'1.10-1'}}],
    [qw(OLD-1 OLD-2 RLSA-FIXTURE TEST-6)], 'returns all legacy, RPM and OSV advisories');
  my $fixed = report(repo => 'rpm', package => 'example', arch => 'x86_64', version => '1.10-1');
  is($fixed->{status}, 'no_known_issues', 'exact vendor fix closes the open OSV range for this build');
  local $config->{Repository}->{rpm}->{errata} = 'updateinfo';
  $app->update_errata(repo => 'rpm');
  my $rpm_only = report(repo => 'rpm', package => 'example', arch => 'x86_64', version => '1.9-1');
  is($rpm_only->{status}, 'unknown', 'updateinfo supplies updates without asserting affected ranges');
  is($rpm_only->{updates}->{'1.10-1'}->[-1]->{status}, 'fix_available', 'RPM-only query reports mirrored build');
};

done_testing();
