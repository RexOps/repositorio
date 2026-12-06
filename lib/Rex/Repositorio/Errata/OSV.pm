package Rex::Repositorio::Errata::OSV;

use strict;
use warnings;
use Carp 'confess';
use DB_File qw($DB_BTREE);
use Fcntl qw(O_RDONLY O_RDWR O_CREAT O_TRUNC SEEK_END);
use File::Basename 'dirname';
use File::Temp;
use IO::Uncompress::Unzip qw($UnzipError);
use JSON::XS qw(decode_json encode_json);
use POSIX 'strftime';
use URI::Escape 'uri_escape_utf8';

# VERSION

sub download_url {
  my ($ecosystem) = @_;
  my ($name, $release) = split /:/, $ecosystem // '', 2;
  confess 'Configure errata_ecosystem with an OSV ecosystem and release (for example Debian:13)'
    unless defined $release && $name =~ /\A[A-Za-z][A-Za-z0-9 ._-]*\z/
      && $release =~ /\A[A-Za-z0-9][A-Za-z0-9 ._:+-]*\z/;
  return 'https://storage.googleapis.com/osv-vulnerabilities/' . uri_escape_utf8($name) . '/all.zip';
}

sub import_archive {
  my ($destination, $archive, $ecosystem, $source) = @_;
  my $temp = File::Temp->new(TEMPLATE => '.osv-XXXXXX', DIR => dirname($destination));
  close $temp or confess "Cannot close temporary OSV index: $!";
  my (%index, %counts);
  my $db = tie %index, 'DB_File', "$temp", O_RDWR | O_CREAT | O_TRUNC, 0600, $DB_BTREE
    or confess "Cannot create OSV index: $!";

  each_advisory($archive, $ecosystem, sub {
    my ($name, undef, $record) = @_;
    my $slot = ++$counts{$name};
    _put($db, "package\0$name\0$slot", encode_json($record));
  });
  confess "OSV archive does not contain package data for $ecosystem" unless %counts;

  _put($db, "packages\0$_", $counts{$_}) for keys %counts;
  _put($db, 'metadata', encode_json({
    ecosystem => $ecosystem, source => $source, packages => scalar keys %counts,
    imported_at => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime),
  }));
  $db->sync == 0 or confess "Cannot sync OSV index: $!";
  undef $db;
  untie %index;
  chmod(0666 & ~umask(), "$temp") or confess "Cannot set OSV index permissions: $!";
  rename "$temp", $destination or confess "Cannot publish OSV index: $!";
  return scalar keys %counts;
}

sub each_advisory {
  my ($archive, $ecosystem, $consume, %options) = @_;
  my $entry_count = _zip_entry_count($archive);
  my $zip = IO::Uncompress::Unzip->new($archive, Transparent => 0, Strict => 1)
    or confess "Cannot open OSV ZIP: $UnzipError";
  my ($entries, $next) = (0, 1);
  while ($next > 0) {
    my $name = $zip->getHeaderInfo->{Name};
    my $content = '';
    my $read;
    while (($read = $zip->read(my $chunk, 65536)) > 0) {
      next unless $name =~ /\.json\z/;
      $content .= $chunk;
      confess "OSV ZIP entry is too large: $name" if length($content) > 16 * 1024 * 1024;
    }
    confess "Cannot read OSV ZIP entry $name: $UnzipError" if $read < 0;
    _each_affected(decode_json($content), $ecosystem, $consume, $options{include_releases}) if $name =~ /\.json\z/;
    $entries++;
    $next = $zip->nextStream;
  }
  confess "Incomplete OSV ZIP: $UnzipError"
    if $next < 0 || ($entry_count != 65535 && $entries != $entry_count);
  $zip->close or confess "Cannot close OSV ZIP: $UnzipError";
}

sub _zip_entry_count {
  my ($archive) = @_;
  open my $fh, '<:raw', $archive or confess "Cannot read OSV ZIP: $!";
  my $size = -s $fh;
  my $length = $size < 65557 ? $size : 65557;
  seek $fh, -$length, SEEK_END or confess "Cannot seek in OSV ZIP: $!";
  my $read = read($fh, my $tail, $length);
  confess 'Incomplete OSV ZIP directory' unless defined $read && $read == $length;
  my $end = rindex $tail, "PK\x05\x06";
  confess 'Missing OSV ZIP directory' if $end < 0 || $length - $end < 22;
  my ($disk, $first_disk, $disk_entries, $entries, undef, undef, $comment_length) =
    unpack 'v4V2v', substr($tail, $end + 4, 18);
  confess 'Invalid OSV ZIP directory' if $disk || $first_disk || $disk_entries != $entries
    || $end + 22 + $comment_length != $length;
  return $entries;
}

sub _put {
  my ($db, $key, $value) = @_;
  $db->put($key, $value) == 0 or confess "Cannot write OSV index: $!";
}

sub _each_affected {
  my ($record, $ecosystem, $consume, $include_releases) = @_;
  confess 'OSV advisory is missing a valid ID' unless ref($record) eq 'HASH'
    && defined $record->{id} && !ref($record->{id}) && length $record->{id};
  return if $record->{withdrawn};
  confess "Invalid affected entries in $record->{id}"
    if exists $record->{affected} && ref($record->{affected}) ne 'ARRAY';
  my $position = 0;
  for my $affected (@{ $record->{affected} // [] }) {
    ++$position;
    next unless ref($affected) eq 'HASH';
    my $package = $affected->{package};
    next unless ref($package) eq 'HASH';
    my $release = $package->{ecosystem} // '';
    next unless !ref($release) && ($release eq $ecosystem || ($include_releases && index($release, "$ecosystem:") == 0));
    my $name = $package->{name};
    confess "Invalid OSV package name in $record->{id}"
      unless defined $name && !ref($name) && length($name) && $name !~ /\0/;
    confess "Invalid version data in $record->{id}"
      if (exists $affected->{versions} && ref($affected->{versions}) ne 'ARRAY')
      || (exists $affected->{ranges} && ref($affected->{ranges}) ne 'ARRAY');
    $consume->($name, $release, {
      id => $record->{id}, aliases => $record->{aliases} // [],
      synopsis => $record->{summary} || $record->{details} || '',
      references => $record->{references} // [], modified => $record->{modified},
      versions => $affected->{versions} // [], ranges => $affected->{ranges} // [],
      severity => $affected->{severity} || $record->{severity} || [],
    }, $position);
  }
}

sub read_packages {
  my ($path, $ecosystem, @names) = @_;
  return (undef, {}) unless -f $path;
  my %index;
  tie %index, 'DB_File', $path, O_RDONLY, 0, $DB_BTREE or confess "Cannot read OSV index: $!";
  my $metadata = decode_json($index{metadata});
  return (undef, {}) unless $metadata->{ecosystem} eq $ecosystem;
  my %packages;
  for my $name (@names) {
    my $count = $index{"packages\0$name"} // 0;
    next unless $count;
    $packages{$name} = [ map { decode_json($index{"package\0$name\0$_"}) } 1 .. $count ];
  }
  return ($metadata, \%packages);
}

1;
