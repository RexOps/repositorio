package Rex::Repositorio::SBOM;

use strict;
use warnings;
use utf8;
use JSON::XS qw(decode_json);
use Encode qw(decode FB_CROAK);

# VERSION

use constant MAX_UPLOAD => 10 * 1024 * 1024;

sub _text {
  my ($value) = @_;
  return '' if !defined($value) || ref($value);
  $value =~ s/[\x00-\x1f\x7f]/ /g;
  return $value;
}

sub _list { return ref($_[0]) eq 'ARRAY' ? @{$_[0]} : () }
sub _objects { return grep { ref($_) eq 'HASH' } _list($_[0]) }

sub parse {
  my ($class, $bytes) = @_;
  die "Leere SBOM-Datei.\n" unless length $bytes;
  die "Die SBOM-Datei ist größer als 10 MiB.\n" if length($bytes) > MAX_UPLOAD;
  $bytes =~ s/\A\xef\xbb\xbf//;
  my $data = $bytes =~ /\A\s*\{/ ? eval { decode_json($bytes) } : _tag_value($bytes);
  die "Ungültiges SBOM. Erwartet werden CycloneDX-JSON oder SPDX 2.x.\n" unless ref($data) eq 'HASH';
  my $result = (_text($data->{bomFormat}) eq 'CycloneDX' && _text($data->{specVersion}) =~ /\A1\.\d+\z/)
    ? _cyclonedx($data)
    : _text($data->{spdxVersion}) =~ /\ASPDX-2\.\d+\z/ ? _spdx($data) : undef;
  die "Ungültiges SBOM. Erwartet werden CycloneDX-JSON oder SPDX 2.x.\n" unless $result;
  die "Das SBOM enthält keine Komponenten oder Dateien.\n" unless @{$result->{components}};
  return $result;
}

sub _inventory {
  my ($format, $artifact, $components, $edges, $roots) = @_;
  my (%ids, %edges, %roots);
  for my $component (@$components) {
    die "Das SBOM enthält doppelte Komponenten-IDs.\n" if $ids{$component->{id}}++;
  }
  my @edges = grep {
    $ids{$_->[0]} && $ids{$_->[1]} && $_->[0] ne $_->[1]
      && !$edges{$_->[0]}->{$_->[1]}++
  } @$edges;
  my @roots = grep { $ids{$_} && !$roots{$_}++ } @$roots;
  my %paths = map { $_ => 1 } map { @{$_->{paths}} } @$components;
  return {
    format => $format, artifact => $artifact, components => $components, dependencies => \@edges, roots => \@roots,
    packageCount => scalar(grep { $_->{kind} eq 'package' } @$components),
    fileCount => scalar(keys %paths),
  };
}

sub _cyclonedx {
  my ($data) = @_;
  die "Ungültige CycloneDX-Komponentenliste.\n"
    if exists $data->{components} && ref($data->{components}) ne 'ARRAY';
  my $metadata = ref($data->{metadata}) eq 'HASH' ? $data->{metadata}->{component} : undef;
  my $artifact = ref($metadata) eq 'HASH' ? _text($metadata->{name}) : '';
  my $root = ref($metadata) eq 'HASH' ? _text($metadata->{'bom-ref'}) : '';
  my @queue = _objects($data->{components});
  push @queue, $metadata if ref($metadata) eq 'HASH';
  my @components;
  my %reserved;
  for (my $index = 0; $index < @queue; $index++) {
    my $item = $queue[$index];
    push @queue, _objects($item->{components});
    my $id = _text($item->{'bom-ref'});
    $reserved{$id} = 1 if length $id;
  }
  my $next_id = 0;
  my %included;
  for my $item (@queue) {
    my $name = _text($item->{name});
    next unless length $name;
    my $id = _text($item->{'bom-ref'});
    next if ref($metadata) eq "HASH" && $item == $metadata && length($id) && $included{$id};
    unless (length $id) {
      do { $id = 'local-component-' . ++$next_id } while $reserved{$id};
    }
    $included{$id} = 1;
    my $type = _text($item->{type});
    my $kind = $type eq 'file' ? 'file'
      : ($id eq $root || (ref($metadata) eq "HASH" && $item == $metadata) || $type =~ /\A(?:container|operating-system|platform)\z/) ? 'artifact' : 'package';
    my $evidence = ref($item->{evidence}) eq 'HASH' ? $item->{evidence} : {};
    my @paths = (
      (map { _text($_->{location}) } _objects($evidence->{occurrences})),
      (map { _text($_->{value}) } grep { _text($_->{name}) eq 'aquasecurity:trivy:FilePath' } _objects($item->{properties})),
    );
    push @paths, $name if $kind eq 'file';
    my %paths;
    push @components, {
      id => $id, name => $name, group => _text($item->{group}), version => _text($item->{version}),
      purl => _text($item->{purl}), kind => $kind, paths => [grep { length($_) && !$paths{$_}++ } @paths],
    };
  }
  my @edges;
  for my $relation (_objects($data->{dependencies})) {
    my $from = _text($relation->{ref});
    push @edges, map { [$from, _text($_)] } _list($relation->{dependsOn});
  }
  return _inventory('CycloneDX', $artifact, \@components, \@edges, [$root]);
}

sub _spdx {
  my ($data) = @_;
  my @roots = map { _text($_) } _list($data->{documentDescribes});
  my $document_id = _text($data->{SPDXID}) || 'SPDXRef-DOCUMENT';
  my (%files, %paths, @edges);
  my @files = map {
    my $id = _text($_->{SPDXID});
    my $name = _text($_->{fileName});
    $files{$id} = $name;
    {id => $id, name => $name, kind => 'file', group => '', version => '', purl => '', paths => [$name]}
  } grep { length(_text($_->{SPDXID})) && length(_text($_->{fileName})) } _objects($data->{files});

  for my $relation (_objects($data->{relationships})) {
    my ($from, $type, $to) = map { _text($relation->{$_}) } qw(spdxElementId relationshipType relatedSpdxElement);
    if ($type eq 'DESCRIBES' && $from eq $document_id) { push @roots, $to }
    elsif ($type eq 'DESCRIBED_BY' && $to eq $document_id) { push @roots, $from }
    elsif ($type eq 'DEPENDS_ON') { push @edges, [$from, $to] }
    elsif ($type =~ /\A(?:DEPENDENCY_OF|RUNTIME_DEPENDENCY_OF)\z/) { push @edges, [$to, $from] }
    elsif ($type eq 'CONTAINS' && exists $files{$to}) { push @{$paths{$from}}, $files{$to} }
    elsif ($type eq 'CONTAINED_BY' && exists $files{$from}) { push @{$paths{$to}}, $files{$from} }
  }
  my %roots = map { $_ => 1 } @roots;
  my @packages = map {
    my $id = _text($_->{SPDXID});
    my ($purl) = map { _text($_->{referenceLocator}) }
      grep { _text($_->{referenceType}) eq 'purl' } _objects($_->{externalRefs});
    my @paths = (@{$paths{$id} // []}, map { $files{_text($_)} // '' } _list($_->{hasFiles}));
    my %seen;
    {
      id => $id, name => _text($_->{name}), group => '', version => _text($_->{versionInfo}), purl => $purl // '',
      kind => $roots{$id} || _text($_->{primaryPackagePurpose}) =~ /\A(?:CONTAINER|OPERATING-SYSTEM)\z/ ? 'artifact' : 'package',
      paths => [grep { length($_) && !$seen{$_}++ } @paths],
    }
  } grep { length(_text($_->{SPDXID})) && length(_text($_->{name})) } _objects($data->{packages});
  return _inventory('SPDX', _text($data->{name}), [@packages, @files], \@edges, \@roots);
}

sub _tag_value {
  my ($bytes) = @_;
  return unless $bytes =~ /\A\s*(?:\#[^\n]*\n\s*)*SPDXVersion:/;
  my $document = eval { decode('UTF-8', $bytes, FB_CROAK) };
  return unless defined $document;
  my ($data, $item) = ({}, {});
  my $multiline;
  for my $line (split /\r?\n/, $document) {
    if ($multiline) {
      $multiline = 0 if index($line, '</text>') >= 0;
      next;
    }
    next unless $line =~ /\A([A-Za-z]+):[ \t]*(.*)\z/;
    my ($tag, $value) = ($1, $2);
    if ($value =~ /\A<text>/) {
      $multiline = index($value, '</text>') < 0;
      next;
    }
    if ($tag eq 'SPDXVersion') { $data->{spdxVersion} = $value; $item = $data }
    elsif ($tag eq 'DocumentName') { $data->{name} = $value }
    elsif ($tag eq 'PackageName') { $item = {name => $value}; push @{$data->{packages}}, $item }
    elsif ($tag eq 'FileName') { $item = {fileName => $value}; push @{$data->{files}}, $item }
    elsif ($tag eq 'SPDXID') { $item->{SPDXID} = $value }
    elsif ($tag eq 'PackageVersion') { $item->{versionInfo} = $value }
    elsif ($tag eq 'PrimaryPackagePurpose') { $item->{primaryPackagePurpose} = $value }
    elsif ($tag eq 'ExternalRef' && $value =~ /\A\S+\s+purl\s+(\S+)/) {
      push @{$item->{externalRefs}}, {referenceType => 'purl', referenceLocator => $1};
    }
    elsif ($tag eq 'Relationship' && $value =~ /\A(\S+)\s+(\S+)\s+(\S+)/) {
      push @{$data->{relationships}}, {spdxElementId => $1, relationshipType => $2, relatedSpdxElement => $3};
    }
  }
  return $data;
}

1;
