package Rex::Repositorio::Errata;

use strict;
use warnings;
use Carp 'confess';
use Fcntl 'LOCK_EX';
use File::Path 'make_path';
use File::Temp;
use JSON::XS qw(decode_json);
use Rex::Repositorio::Errata::OSV;
use Rex::Repositorio::Errata::Version qw(compare_versions valid_version);

# VERSION

sub valid_component {
  my ($value) = @_;
  return defined $value && !ref $value && $value =~ /\A[A-Za-z0-9_][A-Za-z0-9_.+-]{0,255}\z/;
}

sub valid_query {
  my (%query) = @_;
  return valid_component($query{package}) && valid_component($query{arch})
    && valid_component($query{tag}) && valid_version($query{version});
}

sub update {
  my ($repo) = @_;
  my $config = $repo->repo;
  if (($config->{errata} // '') eq 'updateinfo' && $config->{type} =~ /\A(?:Yum|OpenSuSE)\z/) {
    my $inventory = $repo->errata_inventory('head', '', '');
    confess 'No usable updateinfo in the mirror. Mirror this repository first.'
      unless exists $inventory->{updates};
    return;
  }
  confess 'Configure errata = osv and errata_ecosystem, or errata = updateinfo for a RPM mirror'
    unless ($config->{errata} // '') eq 'osv';
  confess 'OSV errata require an Apt, Yum or OpenSuSE repository'
    unless $config->{type} =~ /\A(?:Apt|Yum|OpenSuSE)\z/;
  my $ecosystem = $config->{errata_ecosystem};
  my $url = Rex::Repositorio::Errata::OSV::download_url($ecosystem);
  my $dir = _directory($repo, 'head');
  make_path($dir);
  open my $lock, '>>', "$dir/.osv.lock" or confess "Cannot open OSV import lock: $!";
  flock $lock, LOCK_EX or confess "Cannot lock OSV import: $!";

  my $archive = $config->{errata_archive};
  my $temp;
  if (!defined $archive) {
    $temp = File::Temp->newdir('.osv-download-XXXXXX', DIR => $dir);
    $archive = "$temp/all.zip";
    $repo->_download_binary_file(url => $url, dest => $archive);
  }
  my $count = Rex::Repositorio::Errata::OSV::import_archive(
    "$dir/osv.db", $archive, $ecosystem, $temp ? $url : 'local archive',
  );
  $repo->app->logger->notice("Imported OSV advisories for $count packages in $ecosystem");
}

sub _directory {
  my ($repo, $tag) = @_;
  return $repo->app->get_errata_dir(repo => $repo->repo->{name}, tag => $tag);
}

sub report {
  my ($repo, %query) = @_;
  $query{tag} //= 'head';
  confess 'Invalid package, architecture, version or tag' unless valid_query(%query);
  my ($name, $version, $arch, $tag) = @query{qw(package version arch tag)};
  my $type = $repo->repo->{type};
  my $use_osv = ($repo->repo->{errata} // '') eq 'osv';
  my $use_rpm = $type =~ /\A(?:Yum|OpenSuSE)\z/;
  my $inventory = ($use_rpm || ($use_osv && $type eq 'Apt'))
    ? $repo->errata_inventory($tag, $name, $arch) : {};
  my $index = $inventory->{packages};
  my @packages = grep { valid_version($_->{version}) } @{ $index // [] };
  my ($installed) = grep { compare_versions($type, $_->{version}, $version) == 0 } @packages;

  my $updates = _legacy_updates($repo, $tag, $name, $arch, $version);
  my @rpm_updates = grep { valid_version($_->{fix_version}) } @{ $inventory->{updates} // [] };
  for my $record (@rpm_updates) {
    next unless compare_versions($type, $record->{fix_version}, $version) > 0;
    my ($available) = grep { compare_versions($type, $_->{version}, $record->{fix_version}) == 0 } @packages;
    $record->{status} = $available ? 'fix_available'
      : defined $index ? 'fix_not_available' : 'fix_availability_unknown';
    $record->{fix_mirrored} = $available->{mirrored} ? JSON::XS::true : JSON::XS::false if $available;
    _add_update($updates, $record->{fix_version}, $record);
  }

  my ($metadata, @advisories);
  if ($use_osv) {
    my $ecosystem = $repo->repo->{errata_ecosystem};
    Rex::Repositorio::Errata::OSV::download_url($ecosystem);
    my %versions = ($name => $version, '*' => $version);
    if ($installed && defined $installed->{source} && valid_version($installed->{source_version})) {
      $versions{$installed->{source}} = $installed->{source_version};
    }
    my $records;
    ($metadata, $records) = Rex::Repositorio::Errata::OSV::read_packages(
      _directory($repo, 'head') . '/osv.db', $ecosystem, sort keys %versions,
    );

    my %matches;
    for my $package (sort keys %$records) {
      for my $record (@{ $records->{$package} }) {
        my ($affected, @fixes) = _affected($record, $type, $versions{$package});
        my $match = $matches{$record->{id}} //= {
          id => $record->{id}, aliases => $record->{aliases}, synopsis => $record->{synopsis},
          references => $record->{references}, severity => $record->{severity}, modified => $record->{modified},
          rules => [],
        };
        push @{ $match->{rules} }, [$package, $record, \@fixes];
        $match->{affected} ||= $affected;
      }
    }

    for my $match (map { $matches{$_} } sort keys %matches) {
      next unless delete $match->{affected};
      my %fixed = map { $_ => 1 } map { @{ $_->[2] } } @{ $match->{rules} };
      my @fixed = sort { compare_versions($type, $a, $b) } keys %fixed;
      my @vendor_fixes = _vendor_fixes($match, \@rpm_updates);
      next if !@fixed && grep { compare_versions($type, $version, $_) == 0 } @vendor_fixes;
      my @vendor = grep { compare_versions($type, $_, $version) > 0 } @vendor_fixes;
      my @available;
      for my $candidate (@packages) {
        next unless compare_versions($type, $candidate->{version}, $version) > 0;
        my $vendor_fix = grep { compare_versions($type, $candidate->{version}, $_) == 0 } @vendor;
        # A matching vendor build can supply the fix when OSV has an open range.
        push @available, $candidate if ($vendor_fix && !@fixed)
          || _candidate_fixed($match->{rules}, $type, $name, $candidate);
      }
      my ($available) = sort {
        compare_versions($type, $a->{version}, $b->{version})
          || ($b->{mirrored} <=> $a->{mirrored})
      } @available;
      my $status = $available ? 'fix_available'
        : !(@fixed || @vendor) ? 'fix_not_published'
        : defined $index ? 'fix_not_available' : 'fix_availability_unknown';
      delete $match->{rules};
      $match->{status} = $status;
      $match->{fixed_versions} = \@fixed;
      $match->{vendor_fixed_versions} = \@vendor;
      if ($available) {
        $match->{available_version} = $available->{version};
        $match->{fix_mirrored} = $available->{mirrored} ? JSON::XS::true : JSON::XS::false;
        _add_update($updates, $available->{version}, {
          %$match, advisory_name => $match->{id}, type => 'security', source => 'osv',
        });
      }
      push @advisories, $match;
    }
  }

  return {
    package => $name, version => $version, arch => $arch, tag => $tag,
    status => @advisories ? 'affected' : ($metadata && $installed ? 'no_known_issues' : 'unknown'),
    osv => $metadata, package_index => defined $index ? JSON::XS::true : JSON::XS::false,
    advisories => \@advisories, updates => $updates,
  };
}

sub _add_update {
  my ($updates, $version, $record) = @_;
  my $entries = $updates->{$version} //= [];
  return if grep { ($_->{advisory_name} // '') eq $record->{advisory_name} } @$entries;
  push @$entries, $record;
}

sub _legacy_updates {
  my ($repo, $tag, $name, $arch, $installed) = @_;
  my $dir = _directory($repo, $tag);
  my @archs = ($arch);
  my $type = $repo->repo->{type};
  my $independent = $type eq 'Apt' ? 'all' : 'noarch';
  push @archs, $independent if $arch ne $independent;
  my %updates;
  for my $package_arch (@archs) {
    my $file = "$dir/$package_arch/" . substr($name, 0, 1) . "/$name/errata.json";
    next unless -f $file;
    open my $fh, '<:raw', $file or confess "Cannot read legacy errata: $!";
    my $data = decode_json(do { local $/; <$fh> });
    for my $version (keys %$data) {
      next unless valid_version($version) && compare_versions($type, $version, $installed) > 0;
      _add_update(\%updates, $version, $_) for @{ $data->{$version} };
    }
  }
  return \%updates;
}

sub _vendor_fixes {
  my ($advisory, $updates) = @_;
  my %ids = map { $_ => 1 } ($advisory->{id}, @{ $advisory->{aliases} });
  my %versions;
  for my $update (@$updates) {
    next unless lc($update->{type}) eq 'security';
    next unless grep { $ids{$_} } ($update->{id}, @{ $update->{aliases} });
    $versions{$update->{fix_version}} = 1;
  }
  return sort { compare_versions('Yum', $a, $b) } keys %versions;
}

sub _candidate_fixed {
  my ($rules, $type, $name, $candidate) = @_;
  my $includes_fix = 0;
  for my $rule (@$rules) {
    my ($package, $record, $fixes) = @$rule;
    my $version = $package eq $name || $package eq '*' ? $candidate->{version} : undef;
    if (($candidate->{source} // '') eq $package && valid_version($candidate->{source_version})) {
      $version = $candidate->{source_version};
    }
    return 0 unless defined $version;
    my ($affected) = _affected($record, $type, $version);
    return 0 if $affected;
    $includes_fix ||= grep { compare_versions($type, $version, $_) >= 0 } @$fixes;
  }
  return $includes_fix;
}

sub _affected {
  my ($record, $type, $version) = @_;
  my $affected = grep { valid_version($_) && compare_versions($type, $version, $_) == 0 }
    @{ $record->{versions} };
  my @fixes;
  for my $range (@{ $record->{ranges} }) {
    next unless ($range->{type} // '') eq 'ECOSYSTEM';
    my @events = @{ $range->{events} // [] };
    my @limits = map { $_->{limit} } grep { exists $_->{limit} } @events;
    next if @limits && !grep {
      $_ eq '*' || (valid_version($_) && compare_versions($type, $version, $_) < 0)
    } @limits;
    my @boundaries;
    for my $event (@events) {
      my ($kind) = grep { exists $event->{$_} } qw(introduced fixed last_affected);
      push @boundaries, [$kind, $event->{$kind}] if defined $kind && valid_version($event->{$kind});
    }
    @boundaries = sort {
      (($b->[0] eq 'introduced' && $b->[1] eq '0') <=> ($a->[0] eq 'introduced' && $a->[1] eq '0'))
        || compare_versions($type, $a->[1], $b->[1])
    } @boundaries;
    my $active = 0;
    for my $event (@boundaries) {
      my ($kind, $boundary) = @$event;
      my $order = compare_versions($type, $version, $boundary);
      if ($kind eq 'introduced') {
        last if $boundary ne '0' && $order < 0;
        $active = 1;
        next;
      }
      next unless $active;
      if ($order < 0 || ($order == 0 && $kind eq 'last_affected')) {
        push @fixes, $boundary if $kind eq 'fixed';
        last;
      }
      $active = 0;
    }
    $affected ||= $active;
  }
  return ($affected, @fixes);
}

1;
