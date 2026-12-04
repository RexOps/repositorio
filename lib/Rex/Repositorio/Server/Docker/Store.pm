package Rex::Repositorio::Server::Docker::Store;

use Mojo::Base -base;
use Digest::SHA;
use Errno qw(ENOENT);
use Fcntl qw(LOCK_EX LOCK_SH);
use File::Basename qw(dirname);
use File::Find qw(find);
use File::Path qw(make_path);
use File::Temp;
use Mojo::Util qw(random_bytes);

# VERSION

has 'root';

sub valid_name {
  my ( $self, $name ) = @_;
  my $part = qr/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*/;
  return defined $name && length($name) <= 255 && $name =~ /\A$part(?:\/$part)*\z/;
}

sub valid_digest {
  my ( $self, $value ) = @_;
  return defined $value && $value =~ /\A(?:sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})\z/;
}

sub valid_tag {
  my ( $self, $value ) = @_;
  return defined $value && $value =~ /\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\z/;
}

sub digest {
  my ( $self, $data, $expected ) = @_;
  my $bits = ( $expected // '' ) =~ /^sha512:/ ? 512 : 256;
  return "sha$bits:" . Digest::SHA->new($bits)->add($data)->hexdigest;
}

sub lock {
  my ( $self, $shared ) = @_;
  make_path( $self->root );
  my $path = $self->root . '/.lock';
  open my $lock, '>>', $path or die "Cannot open $path: $!";
  flock $lock, $shared ? LOCK_SH : LOCK_EX or die "Cannot lock $path: $!";
  return $lock;
}

sub repository {
  my ( $self, $name ) = @_;
  die 'Invalid repository name' unless $self->valid_name($name);
  return $self->root . "/repositories/$name/_registry";
}

sub repositories {
  my ($self) = @_;
  my $base = $self->root . '/repositories';
  return [] unless -d $base;
  my @names;
  find({
    no_chdir => 1,
    wanted => sub {
      my $path = $File::Find::name;
      return unless -d $path && $path =~ m{^\Q$base\E/(.+)/_registry$};
      my $name = $1;
      $File::Find::prune = 1;
      push @names, $name if $self->valid_name($name);
    },
  }, $base);
  return \@names;
}

sub blob_path {
  my ( $self, $repo, $digest ) = @_;
  my $key = $self->_digest_key($digest);
  return "$repo/blobs/$key";
}

sub upload_path {
  my ( $self, $repo, $id ) = @_;
  return unless defined $id && $id =~ /\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\z/;
  return "$repo/uploads/$id";
}

sub create_upload {
  my ( $self, $repo ) = @_;
  my @bytes = unpack 'C16', random_bytes(16);
  $bytes[6] = ( $bytes[6] & 15 ) | 64;
  $bytes[8] = ( $bytes[8] & 63 ) | 128;
  my $hex = unpack 'H32', pack 'C16', @bytes;
  my $id = join '-', $hex =~ /(.{8})(.{4})(.{4})(.{4})(.{12})/;
  my $file = $self->upload_path($repo, $id);
  make_path( dirname($file) );
  open my $fh, '>:raw', $file or die "Cannot create upload: $!";
  close $fh or die "Cannot close upload: $!";
  return $id;
}

sub append_asset {
  my ( $self, $file, $asset ) = @_;
  my $start = -s $file;
  open my $fh, '>>:raw', $file or die "Cannot append to upload: $!";
  my $ok = eval {
    my $length = $asset->size;
    for ( my $offset = 0; $offset < $length; ) {
      my $chunk = $asset->get_chunk($offset);
      die 'Cannot read upload body' unless defined $chunk && length $chunk;
      print {$fh} $chunk or die "Cannot write upload: $!";
      $offset += length $chunk;
    }
    close $fh or die "Cannot close upload: $!";
    1;
  };
  unless ($ok) {
    my $error = $@;
    close $fh if defined fileno($fh);
    $self->truncate_upload($file, $start);
    die $error;
  }
}

sub truncate_upload {
  my ( $self, $file, $size ) = @_;
  truncate $file, $size or die "Cannot truncate upload: $!";
}

sub file_matches_digest {
  my ( $self, $file, $digest ) = @_;
  my ($digits) = $digest =~ /\Asha(256|512):/;
  open my $fh, '<:raw', $file or die "Cannot read upload: $!";
  return $digest eq "sha$digits:" . Digest::SHA->new($digits)->addfile($fh)->hexdigest;
}

sub publish_blob {
  my ( $self, $repo, $digest, $upload ) = @_;
  my $global = $self->_global_blob_path($digest);
  make_path( dirname($global) );
  if ( !-f $global ) {
    link $upload, $global or die "Cannot publish blob: $!";
  }
  $self->mount_blob( $repo, $digest, $global );
  $self->remove_file($upload);
}

sub shared_blob {
  my ( $self, $digest ) = @_;
  my $global = $self->_global_blob_path($digest);
  my @info = stat $global;
  return @info && $info[3] > 1 ? $global : undef;
}

sub mount_blob {
  my ( $self, $repo, $digest, $source ) = @_;
  my $target = $self->blob_path($repo, $digest);
  return if -f $target;
  make_path( dirname($target) );
  link $source, $target or die "Cannot link blob: $!";
}

sub remove_blob {
  my ( $self, $repo, $digest ) = @_;
  return 0 unless $self->remove_file( $self->blob_path($repo, $digest) );
  my $global = $self->_global_blob_path($digest);
  $self->remove_file($global) unless defined $self->shared_blob($digest);
  return 1;
}

sub manifest_digest {
  my ( $self, $repo, $reference ) = @_;
  return $reference if $self->valid_digest($reference);
  return unless $self->valid_tag($reference);
  return $self->_read("$repo/tags/$reference");
}

sub manifest {
  my ( $self, $repo, $digest ) = @_;
  my $key = $self->_digest_key($digest);
  my $body = $self->_read("$repo/manifests/$key/data");
  return unless defined $body;
  my $type = $self->_read("$repo/manifests/$key/type");
  return ( $body, $type );
}

sub manifest_exists {
  my ( $self, $repo, $digest ) = @_;
  return -f "$repo/manifests/" . $self->_digest_key($digest) . '/data';
}

sub save_manifest {
  my ( $self, $repo, $reference, $digest, $type, $body ) = @_;
  my $key = $self->_digest_key($digest);
  unless ( $self->manifest_exists($repo, $digest) ) {
    make_path("$repo/manifests");
    my $stage = File::Temp->newdir( '.incoming-XXXXXXXX', DIR => "$repo/manifests" );
    $self->_write("$stage/data", $body);
    $self->_write("$stage/type", $type);
    rename "$stage", "$repo/manifests/$key" or die "Cannot publish manifest: $!";
  }
  if ( $self->valid_tag($reference) ) {
    make_path("$repo/tags");
    my $temp = File::Temp->new( TEMPLATE => '.tag-XXXXXXXX', DIR => "$repo/tags" );
    binmode $temp;
    print {$temp} $digest or die "Cannot write tag: $!";
    close $temp or die "Cannot close tag: $!";
    rename "$temp", "$repo/tags/$reference" or die "Cannot publish tag: $!";
  }
}

sub remove_manifest {
  my ( $self, $repo, $reference ) = @_;
  if ( $self->valid_tag($reference) ) {
    return $self->remove_file("$repo/tags/$reference");
  }
  return 0 unless $self->manifest_exists($repo, $reference);
  for my $tag ( @{ $self->tags($repo) } ) {
    $self->remove_file("$repo/tags/$tag") if ( $self->manifest_digest($repo, $tag) // '' ) eq $reference;
  }
  my $key = $self->_digest_key($reference);
  # Rename first so readers never observe only part of the stored manifest.
  my $stage = File::Temp->newdir( '.deleted-XXXXXXXX', DIR => "$repo/manifests" );
  rename "$repo/manifests/$key", "$stage/manifest" or die "Cannot delete manifest: $!";
  return 1;
}

sub remove_file {
  my ( $self, $path ) = @_;
  return 1 if unlink $path;
  return 0 if $! == ENOENT;
  die "Cannot remove registry file: $!";
}

sub tags {
  my ( $self, $repo ) = @_;
  return [ grep { $self->valid_tag($_) && -f "$repo/tags/$_" } $self->_entries("$repo/tags") ];
}

sub manifest_digests {
  my ( $self, $repo ) = @_;
  my @digests = map { s/_/:/r } $self->_entries("$repo/manifests");
  return [ grep { $self->valid_digest($_) } @digests ];
}

sub _digest_key {
  my ( $self, $digest ) = @_;
  die 'Invalid digest' unless $self->valid_digest($digest);
  return $digest =~ s/:/_/r;
}

sub _global_blob_path {
  my ( $self, $digest ) = @_;
  return $self->root . '/blobs/' . $self->_digest_key($digest);
}

sub _entries {
  my ( $self, $path ) = @_;
  unless ( opendir my $dh, $path ) {
    return () if $! == ENOENT;
    die "Cannot list registry directory: $!";
  }
  else {
    return readdir $dh;
  }
}

sub _read {
  my ( $self, $path ) = @_;
  unless ( open my $fh, '<:raw', $path ) {
    return if $! == ENOENT;
    die "Cannot read registry file: $!";
  }
  else {
    local $/;
    return <$fh> // '';
  }
}

sub _write {
  my ( $self, $path, $value ) = @_;
  open my $fh, '>:raw', $path or die "Cannot write registry file: $!";
  print {$fh} $value or die "Cannot write registry file: $!";
  close $fh or die "Cannot close registry file: $!";
}

1;
