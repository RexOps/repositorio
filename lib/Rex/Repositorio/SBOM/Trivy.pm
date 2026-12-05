package Rex::Repositorio::SBOM::Trivy;

use strict;
use warnings;
use utf8;
use File::Spec;
use File::Temp 'tempdir';
use JSON::XS qw(decode_json);
use POSIX qw(_exit WNOHANG);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC sleep);

# VERSION

use constant SCAN_SECONDS => 600;
use constant MAX_REPORT => 50 * 1024 * 1024;

my %severity = (UNKNOWN => 0, LOW => 1, MEDIUM => 2, HIGH => 3, CRITICAL => 4);

sub _text {
  my ($value) = @_;
  return '' if !defined($value) || ref($value);
  $value =~ s/[\x00-\x1f\x7f]/ /g;
  return $value;
}

sub scan {
  my ($class, $document, $inventory) = @_;
  my $binary = $ENV{REPOSITORIO_TRIVY} || 'trivy';
  ($binary) = grep { -f $_ && -x _ } map { File::Spec->catfile($_, $binary) } File::Spec->path
    unless File::Spec->file_name_is_absolute($binary);
  return ([], [], 'Trivy wurde auf dem Server nicht gefunden.') unless defined $binary && -f $binary && -x _;

  my $dir = tempdir(CLEANUP => 1);
  my $input = File::Spec->catfile($dir, 'input.sbom');
  my $output = File::Spec->catfile($dir, 'report.json');
  open my $file, '>:raw', $input or die 'Unable to open temporary SBOM';
  print {$file} $document or die 'Unable to write temporary SBOM';
  close $file or die 'Unable to close temporary SBOM';

  local $SIG{CHLD} = 'DEFAULT';
  my $pid = fork;
  die 'Unable to start Trivy' unless defined $pid;
  unless ($pid) {
    open STDOUT, '>', File::Spec->devnull or _exit(126);
    open STDERR, '>&', \*STDOUT or _exit(126);
    exec {$binary} $binary, 'sbom', '--scanners', 'vuln', '--offline-scan', '--format', 'json',
      '--list-all-pkgs=false', '--exit-code', '0',
      '--timeout', '9m', '--output', $output, $input or _exit(127);
  }
  my $deadline = clock_gettime(CLOCK_MONOTONIC) + SCAN_SECONDS;
  while (waitpid($pid, WNOHANG) == 0) {
    if (clock_gettime(CLOCK_MONOTONIC) >= $deadline || (-s $output // 0) > MAX_REPORT) {
      kill 'KILL', $pid;
      waitpid($pid, 0);
      return ([], [], 'Der Trivy-Scan hat das Zeit- oder Ausgabelimit erreicht.');
    }
    sleep 0.1;
  }
  return ([], [], 'Trivy konnte das SBOM nicht scannen. Prüfe Installation und Schwachstellendatenbank.')
    if $? || !-f $output;
  return ([], [], 'Der Trivy-Bericht überschreitet das Ausgabelimit.') if -s $output > MAX_REPORT;
  open my $report, '<:raw', $output or die 'Unable to read Trivy report';
  my $body = do { local $/; <$report> };
  close $report;
  my $decoded = eval { decode_json($body // '') };
  return ([], [], 'Trivy hat keinen gültigen JSON-Bericht geliefert.')
    unless ref($decoded) eq 'HASH' && defined($decoded->{SchemaVersion}) && defined($decoded->{ArtifactName})
    && (!defined $decoded->{Results} || ref($decoded->{Results}) eq 'ARRAY');
  return $class->findings($decoded, $inventory);
}

sub findings {
  my ($class, $report, $inventory) = @_;
  my (%by_id, %by_purl, %by_name);
  for my $item (@{$inventory->{components}}) {
    next if $item->{kind} eq 'file';
    $by_id{$item->{id}} = $item;
    push @{$by_purl{$item->{purl}}}, $item if length $item->{purl};
    my @names = ($item->{name});
    push @names, "$item->{group}/$item->{name}", "$item->{group}:$item->{name}" if length $item->{group};
    push @{$by_name{$_}->{$item->{version}}}, $item for @names;
  }
  my (@findings, %seen, %cves);
  for my $result (@{$report->{Results} // []}) {
    next unless ref($result) eq 'HASH' && ref($result->{Vulnerabilities}) eq 'ARRAY';
    for my $vulnerability (@{$result->{Vulnerabilities}}) {
      next unless ref($vulnerability) eq 'HASH';
      my ($id, $pkg, $version, $level, $path, $fix) = map { _text($vulnerability->{$_}) }
        qw(VulnerabilityID PkgName InstalledVersion Severity PkgPath FixedVersion);
      next unless length($id);
      $level = uc $level;
      $level = 'UNKNOWN' unless exists $severity{$level};
      my $identifier = ref($vulnerability->{PkgIdentifier}) eq 'HASH' ? $vulnerability->{PkgIdentifier} : {};
      my $purl = _text($identifier->{PURL});
      my $item = $by_id{_text($identifier->{BOMRef})};
      unless ($item) {
        my @candidates = @{length($purl) ? ($by_purl{$purl} // []) : ($by_name{$pkg}->{$version} // [])};
        if (@candidates > 1 && length $path) {
          @candidates = grep { grep { $_ eq $path } @{$_->{paths}} } @candidates;
        }
        $item = $candidates[0] if @candidates == 1;
      }
      my $component = $item ? $item->{id} : undef;
      my $key = join "\0", $id, $component // '', $pkg, $version, $path, $level, $fix, $purl;
      next if $seen{$key}++;
      push @findings, {id => $id, componentId => $component, package => $pkg, version => $version,
        severity => $level, fixedVersion => $fix, path => $path, title => _text($vulnerability->{Title})};
      if ($id =~ /\ACVE-[0-9]{4}-[0-9]{4,}\z/i) {
        my $cve = uc $id;
        $cves{$cve} = $level if !exists $cves{$cve} || $severity{$level} > $severity{$cves{$cve}};
      }
    }
  }
  my @cves = map { {id => $_, severity => $cves{$_}} } sort keys %cves;
  return (\@findings, \@cves, undef);
}

1;
