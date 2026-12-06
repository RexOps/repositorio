package Rex::Repositorio::Errata::Catalog;

use strict;
use warnings;
use File::Spec;
use File::Temp 'tempdir';
use URI::Escape 'uri_escape_utf8';

# VERSION

my @ecosystems = (
  'AlmaLinux', 'Alpaquita', 'Alpine', 'Android', 'Azure Linux', 'Bitnami', 'CRAN',
  'Chainguard', 'Debian', 'GitHub Actions', 'Go', 'Hackage', 'Hex', 'Julia', 'Linux', 'Mageia', 'Maven', 'NuGet',
  'Packagist', 'Pub', 'PyPI', 'Red Hat', 'Rocky Linux', 'RubyGems', 'SUSE',
  'SwiftURL', 'TuxCare', 'Ubuntu', 'VSCode', 'Wolfi', 'crates.io', 'npm', 'opam', 'openEuler', 'openSUSE',
);
my %ecosystem = map { $_ => 1 } @ecosystems;

sub ecosystems { return [@ecosystems] }
sub supported { return defined($_[0]) && !ref($_[0]) && $ecosystem{$_[0]} }

sub package_key {
  my ($ecosystem, $package) = @_;
  if ($ecosystem eq 'PyPI') {
    $package = lc $package;
    $package =~ s/[-_.]+/-/g;
  }
  elsif ($ecosystem eq 'NuGet' || $ecosystem eq 'Packagist') {
    $package = lc $package;
  }
  elsif ($ecosystem eq 'crates.io') {
    $package = lc $package;
    $package =~ tr/_/-/;
  }
  return $package;
}

sub download_url {
  my ($ecosystem) = @_;
  die "Unsupported OSV ecosystem\n" unless supported($ecosystem);
  return 'https://storage.googleapis.com/osv-vulnerabilities/' . uri_escape_utf8($ecosystem) . '/all.zip';
}

sub update {
  my ($app, $db, $ecosystem) = @_;
  my $url = download_url($ecosystem);
  my $dir = tempdir(CLEANUP => 1);
  my $archive = File::Spec->catfile($dir, 'osv.zip');
  my $ua = $app->ua(timeout => 60);
  $ua->max_redirect(0);
  $ua->max_size(512 * 1024 * 1024);
  my $response = $ua->get($url, ':content_file' => $archive);
  die "OSV catalog download failed for $ecosystem: " . $response->status_line . "\n"
    if !$response->is_success || $response->header('Client-Aborted');
  $db->replace_osv_catalog($ecosystem, $archive);
  return;
}

1;
