#
# (c) Jan Gehring <jan.gehring@gmail.com>
#
# vim: set ts=2 sw=2 tw=0:
# vim: set expandtab:
#

package Rex::Repositorio::Repository::Apt;

use Moose;
use Carp;
use File::Basename qw(basename dirname);
use File::Path qw(make_path);
use File::Spec;
use File::Temp;
use IO::All;
use IO::Uncompress::Bunzip2 qw(bunzip2 $Bunzip2Error);
use Params::Validate qw(:all);

# VERSION

extends "Rex::Repositorio::Repository::Base";

my @hash_fields = qw(SHA512 SHA256 SHA1 SHA1Sum MD5Sum);
my %hash_lengths = ( SHA512 => 128, SHA256 => 64, SHA1 => 40, SHA1Sum => 40, MD5Sum => 32 );
my @index_extensions = qw(.gz .xz .bz2);
my @compressed_extensions = ( @index_extensions, qw(.zst .lz4) );
my $compressed_extension = join '|', map { quotemeta $_ } @compressed_extensions;

sub mirror {
  my ( $self, %option ) = @_;

  my $base_url = $self->repo->{url};
  return unless $base_url;
  $base_url =~ s{/$}{};
  my $dist = $self->_mirror_relative_path( $self->repo->{dist} );
  my @archs = split /\s*,\s*/, $self->repo->{arch};
  my @components = split /\s*,\s*/, ( $self->repo->{components} // $self->repo->{component} );
  confess 'Configure at least one APT architecture and component' unless @archs && @components;
  my %requested_archs = map { $_ => 1 } @archs;
  my $images = ( $self->repo->{images} // '' ) eq 'true';

  my $repo_dir = $self->app->get_repo_dir( repo => $self->repo->{name} );
  my $suite_dir = File::Spec->catdir( $repo_dir, 'dists', $dist );
  my $suite_url = "$base_url/dists/$dist";
  my $lock = $self->_lock_mirror_directory($suite_dir);
  my $staging = File::Temp->newdir( '.repositorio-XXXXXX', DIR => $suite_dir );

  $self->app->logger->notice("Downloading APT metadata for $dist...");
  my %release_files;
  for my $file (qw(InRelease Release Release.gpg)) {
    next if $file eq 'Release.gpg' && !$release_files{Release};
    $release_files{$file} = $self->_fetch_apt_file(
      "$suite_url/$file", "$staging/$file", missing_ok => 1,
    );
  }
  confess "Neither InRelease nor Release is available at $suite_url"
    unless $release_files{InRelease} || $release_files{Release};

  my $detached = $release_files{Release} ? io("$staging/Release")->binary->all : undef;
  my $release_text = $release_files{InRelease}
    ? _cleartext_release( io("$staging/InRelease")->binary->all )
    : $detached;
  if ( $release_files{InRelease} && defined $detached ) {
    confess "InRelease and Release describe different snapshots at $suite_url"
      if _normalize_cleartext($detached) ne _normalize_cleartext($release_text);
  }
  my $release = $self->_parse_debian_release_file($release_text);
  confess "No supported checksum section in the APT Release at $suite_url"
    unless grep { @{ $release->{$_} // [] } } @hash_fields;
  my $by_hash = lc( $release->{'Acquire-By-Hash'} // '' ) eq 'yes';

  # Some archives publish a separate index for architecture-independent packages.
  my @index_archs = @archs;
  push @index_archs, 'all' unless grep { $_ eq 'all' } @archs;
  my $arch_pattern = join '|', map { quotemeta $_ } @index_archs;
  my $component_pattern = join '|', map { quotemeta $self->_mirror_relative_path($_) } @components;
  my $selected = qr{\A(?:Contents-(?:udeb-)?(?:$arch_pattern)(?:\.|\z)|
    (?:$component_pattern)/(?:i18n/|dep11/(?:Components-(?:$arch_pattern)\.|icons-)|
      cnf/Commands-(?:$arch_pattern)(?:\.|\z)|Contents-(?:udeb-)?(?:$arch_pattern)(?:\.|\z)|
      binary-(?:$arch_pattern)/))}x;
  my $installer = qr{\A(?:$component_pattern)/(?:debian-installer/binary-(?:$arch_pattern)/|
    ubuntu-installer/binary-(?:$arch_pattern)/|installer-(?:$arch_pattern)/current/images/SHA256SUMS\z)}x;

  my %entries;
  for my $field (@hash_fields) {
    for my $entry ( @{ $release->{$field} // [] } ) {
      my $file = $entry->{file};
      next unless $file =~ $selected || ( $images && $file =~ $installer );
      next if $file =~ m{(?:^|/)[^/]+\.diff/};
      $entries{$file} //= $entry;
    }
  }
  # The Release file may include checksums for virtual uncompressed variants.
  # Only fetch a plain index if a compressed variant could not be fetched.
  my @files = sort {
    ( $b =~ /(?:$compressed_extension)\z/ ) <=> ( $a =~ /(?:$compressed_extension)\z/ )
      || $a cmp $b
  } keys %entries;
  my ( %staged, %hashed );
  for my $file (@files) {
    next if grep { $staged{"$file$_"} } @compressed_extensions;
    my $entry = $entries{$file};
    my $directory = dirname($file);
    my $hash_path = $by_hash ? join( '/',
      ( $directory eq '.' ? () : $directory ), 'by-hash', $entry->{algorithm}, $entry->{checksum},
    ) : undef;
    my $destination = "$staging/$file";
    my $reused = !$option{update_metadata} && (
      ( defined $hash_path && $self->_reuse_mirror_file( "$suite_dir/$hash_path", $destination, $entry ) )
      || $self->_reuse_mirror_file( "$suite_dir/$file", $destination, $entry )
    );
    $staged{$file} = $reused
      || ( defined $hash_path && $self->_fetch_apt_file(
        "$suite_url/$hash_path", $destination, entry => $entry, missing_ok => 1,
      ) )
      || $self->_fetch_apt_file( "$suite_url/$file", $destination, entry => $entry, missing_ok => 1 );
    $hashed{$file} = $hash_path if $staged{$file} && defined $hash_path;
  }

  my %replacements;
  my (@package_indexes, @installer_archs);
  for my $component (@components) {
    for my $arch (@index_archs) {
      my $path = "$component/binary-$arch/Packages";
      my $index = _package_index( \%staged, $path );
      next if !$requested_archs{$arch} && !grep { exists $entries{"$path$_"} } ( '', @compressed_extensions );
      confess "No usable package index for $dist/$component/$arch at $suite_url" unless $index;
      next unless $option{update_files} || $option{force};
      push @package_indexes, "$staging/$index";

      next unless $images && $component eq 'main' && $arch ne 'all';
      my $udeb = _package_index( \%staged, "$component/debian-installer/binary-$arch/Packages" )
        || _package_index( \%staged, "$component/ubuntu-installer/binary-$arch/Packages" );
      confess "No usable installer package index for $dist/$arch at $suite_url" unless $udeb;
      push @package_indexes, "$staging/$udeb";
      push @installer_archs, $arch;
    }
  }
  if (@package_indexes) {
    $self->_mirror_package_downloads($repo_dir, sub {
      my ($visit) = @_;
      $self->_each_apt_package($_, $visit) for @package_indexes;
    }, sub {
      my ($file, $entry) = @_;
      return {
        url => "$base_url/$file", destination => "$repo_dir/$file", entry => $entry, format => 'APT',
        reuse => !$option{force}, replacements => \%replacements,
      };
    }, $option{force});
  }

  my $progress = $self->mirror_progress;
  $progress->phase('images') if $progress && @installer_archs;
  for my $arch (@installer_archs) {
    my $image_dir = "main/installer-$arch/current/images";
    my $sums = "$image_dir/SHA256SUMS";
    unless ( $staged{$sums} ) {
      $staged{$sums} = $self->_fetch_apt_file( "$suite_url/$sums", "$staging/$sums" );
    }
    for my $image ( @{ $self->_parse_sha256sum_file("$staging/$sums") } ) {
      my $file = "$image_dir/$image->{file}";
      $self->_fetch_apt_file(
        "$suite_url/$file", "$suite_dir/$file", entry => $image, reuse => !$option{force},
        replacements => \%replacements,
      );
    }
  }

  # Publish the verified payload and immutable indexes before the new Release.
  $self->_check_mirror_cancel(1);
  $progress->phase('publishing') if $progress;
  for my $file ( sort keys %replacements ) {
    $self->_publish_mirror_file( "$replacements{$file}", $file );
  }
  for my $file ( sort keys %hashed ) {
    my $hash_file = "$suite_dir/$hashed{$file}";
    next if -f $hash_file && $self->_mirror_file_matches( $hash_file, $entries{$file} );
    my $stage_hash = "$staging/$hashed{$file}";
    make_path( dirname($stage_hash) );
    link "$staging/$file", $stage_hash or confess "Cannot link $stage_hash: $!";
    $self->_publish_mirror_file( $stage_hash, $hash_file );
  }
  for my $file ( ( sort keys %staged ), qw(Release.gpg Release InRelease) ) {
    my $destination = "$suite_dir/$file";
    if ( $staged{$file} || $release_files{$file} ) {
      $self->_publish_mirror_file( "$staging/$file", $destination );
    }
    elsif ( -e $destination || -l $destination ) {
      unlink $destination or confess "Cannot remove stale $destination: $!";
    }
  }
}

sub _fetch_apt_file {
  my ( $self, $url, $destination, %option ) = @_;
  return $self->_fetch_mirror_file( $url, $destination, %option, format => 'APT' );
}

sub _package_index {
  my ( $indexes, $path ) = @_;
  my ($index) = grep { $indexes->{$_} } map { "$path$_" } ( @index_extensions, '' );
  return $index;
}

sub errata_inventory {
  my ( $self, $tag, $name, $arch ) = @_;
  my $repo_dir = $self->app->get_repo_dir( repo => $self->repo->{name}, tag => $tag );
  my $suite_dir = "$repo_dir/dists/" . $self->_mirror_relative_path($self->repo->{dist});
  my $release_text;
  if ( -f "$suite_dir/InRelease" ) {
    $release_text = _cleartext_release( io("$suite_dir/InRelease")->binary->all );
  }
  elsif ( -f "$suite_dir/Release" ) {
    $release_text = io("$suite_dir/Release")->binary->all;
  }
  return {} unless defined $release_text;

  my $release = $self->_parse_debian_release_file($release_text);
  my %entries;
  for my $field (@hash_fields) {
    $entries{$_->{file}} //= $_ for @{ $release->{$field} // [] };
  }
  my @components = split /\s*,\s*/, ( $self->repo->{components} // $self->repo->{component} );
  my @archs = $arch eq 'all' ? ('all') : ($arch, 'all');
  my ( @packages, $indexes );
  for my $component (@components) {
    $component = $self->_mirror_relative_path($component);
    for my $index_arch (@archs) {
      my $base = "$component/binary-$index_arch/Packages";
      my ($index) = grep { $entries{$_} && -f "$suite_dir/$_" }
        map { "$base$_" } ( @index_extensions, '' );
      next unless $index;
      return {} unless $self->_mirror_file_matches( "$suite_dir/$index", $entries{$index} );
      $indexes++;
      my $records = $self->_parse_debian_package_file( $self->_read_package_index("$suite_dir/$index") );
      for my $record (@$records) {
        next unless ($record->{Package} // '') eq $name;
        my $package_arch = $record->{Architecture} // '';
        next unless $package_arch eq $arch || $package_arch eq 'all';
        my ( $source, $source_version ) = ($record->{Source} // '') =~ /\A(\S+)(?:\s+\(([^()]+)\))?\z/;
        push @packages, {
          version => $record->{Version}, arch => $package_arch,
          source => $source // $name, source_version => $source_version // $record->{Version},
          mirrored => defined $record->{Filename}
            && -f "$repo_dir/" . $self->_mirror_relative_path($record->{Filename}),
        };
      }
    }
  }
  return $indexes ? {packages => \@packages} : {};
}

sub _read_package_index {
  my ( $self, $file ) = @_;
  if ( $file =~ /\.gz\z/ ) {
    my $content = $self->gunzip( io($file)->binary->all );
    confess "Cannot decompress $file" unless defined $content;
    return $content;
  }
  if ( $file =~ /\.bz2\z/ ) {
    my $content;
    bunzip2 $file => \$content or confess "Cannot decompress $file: $Bunzip2Error";
    return $content;
  }
  if ( $file =~ /\.xz\z/ ) {
    open my $xz, '-|', 'xz', '-dc', '--', $file or confess "Cannot run xz for $file: $!";
    binmode $xz;
    local $/;
    my $content = <$xz> // '';
    close $xz or confess "Cannot decompress $file with xz (exit status $?)";
    return $content;
  }
  return io($file)->binary->all;
}

sub _each_apt_package {
  my ( $self, $index, $visit ) = @_;
  my $packages = $self->_parse_debian_package_file( $self->_read_package_index($index) );
  $self->app->logger->notice("Reading package index " . basename($index) . "...");
  for my $package (@$packages) {
    my $file = $self->_mirror_relative_path( $package->{Filename} );
    my ($field) = grep { defined $package->{$_} } ( @hash_fields, 'MD5sum' );
    confess "No checksum for $file in $index" unless $field;
    my $algorithm = _hash_algorithm($field);
    my $checksum = _valid_hash( $algorithm, $package->{$field} );
    my $entry = { algorithm => $algorithm, checksum => $checksum, size => $package->{Size} };
    $visit->($file, $entry);
  }
}

sub _hash_algorithm {
  my ($field) = @_;
  return 'SHA1' if $field eq 'SHA1Sum';
  return 'MD5Sum' if $field eq 'MD5sum';
  return $field;
}

sub _valid_hash {
  my ( $algorithm, $checksum ) = @_;
  my $length = $hash_lengths{$algorithm};
  confess "Invalid $algorithm checksum in APT metadata"
    unless defined $checksum && $checksum =~ /\A[[:xdigit:]]{$length}\z/;
  return lc $checksum;
}

sub _cleartext_release {
  my ($armored) = @_;
  confess 'Invalid APT InRelease cleartext signature format'
    unless $armored =~ s/\A-----BEGIN PGP SIGNED MESSAGE-----\r?\n(?:[^\r\n]+\r?\n)*\r?\n//
    && $armored =~ s/^-----BEGIN PGP SIGNATURE-----\r?\n.+?^-----END PGP SIGNATURE-----\r?\n?\z//ms;
  $armored =~ s/^- //mg;
  return $armored;
}

sub _normalize_cleartext {
  my ($text) = @_;
  $text =~ s/\r\n/\n/g;
  $text =~ s/[ \t]+$//mg;
  $text =~ s/\n*\z/\n/;
  return $text;
}

sub _parse_debian_release_file {
  my ( $self, $content ) = @_;
  my ( %release, $section );
  for my $line ( split /\r?\n/, $content ) {
    if ( $line =~ /\A([^:\s]+):[ \t]*(.*)\z/ ) {
      ( $section, my $value ) = ( $1, $2 );
      $release{$section} = exists $hash_lengths{$section} ? [] : $value;
    }
    elsif ( $line =~ /\A[ \t]+\S/ && defined $section && exists $hash_lengths{$section} ) {
      my ( $checksum, $size, $file ) = split ' ', $line;
      my $algorithm = _hash_algorithm($section);
      confess "Invalid $section entry in APT Release" unless defined $file && $size =~ /\A[0-9]+\z/;
      push @{ $release{$section} }, {
        algorithm => $algorithm, checksum => _valid_hash( $algorithm, $checksum ),
        size => $size, file => $self->_mirror_relative_path($file),
      };
    }
  }
  return \%release;
}

sub _parse_debian_package_file {
  my ( $self, $content ) = @_;
  my @packages;
  for my $paragraph ( split /(?:\r?\n){2,}/, $content ) {
    my %fields = $paragraph =~ /^([A-Za-z0-9-]+):[ \t]*([^\r\n]*)/mg;
    push @packages, \%fields if %fields;
  }
  return \@packages;
}

sub _parse_sha256sum_file {
  my ( $self, $file ) = @_;
  open my $fh, '<', $file or confess "Cannot open $file: $!";
  my @files;
  while ( my $line = <$fh> ) {
    my ( $sum, $name ) = split ' ', $line, 2;
    next unless defined $sum;
    confess "Invalid SHA256SUMS entry in $file" unless defined $name;
    $name =~ s/\r?\n\z//;
    $name =~ s/\A\*//;
    push @files, {
      file => $self->_mirror_relative_path($name), algorithm => 'SHA256', checksum => _valid_hash( 'SHA256', $sum ),
    };
  }
  return \@files;
}

sub init {
  my $self = shift;

  my $dist      = $self->repo->{dist};
  my $arch      = $self->repo->{arch};
  my $component = $self->repo->{component};
  my $desc      = $self->repo->{description} || "$component repository";

  my $repo_dir = $self->app->get_repo_dir( repo => $self->repo->{name} );

  File::Path->make_path(File::Spec->catdir($repo_dir,'dists',$dist,$component,"binary-$arch"));
  File::Path->make_path(File::Spec->catdir($repo_dir,'pool',$dist,$component));

  my $aptftp      = io("$repo_dir/aptftp.conf");
  my $aptgenerate = io("$repo_dir/aptgenerate.conf");

  $aptftp->print(<<"  EOF");
APT::FTPArchive::Release {
  Origin "$component";
  Label "$component";
  Suite "$dist";
  Codename "$dist";
  Architectures "$arch";
  Components "$component";
  Description "$desc";
};

  EOF

  $aptgenerate->print(<<"  EOF");
Dir::ArchiveDir ".";
Dir::CacheDir ".";
TreeDefault::Directory "pool/$dist/";
TreeDefault::SrcDirectory "pool/$dist/";
Default::Packages::Extensions ".deb";
Default::Packages::Compress ". gzip bzip2";
Default::Sources::Compress "gzip bzip2";
Default::Contents::Compress "gzip bzip2";

BinDirectory "dists/$dist/$component/binary-$arch" {
  Packages "dists/$dist/$component/binary-$arch/Packages";
  Contents "dists/$dist/Contents-$arch";
};

Tree "dists/$dist" {
  Sections "$component";
  Architectures "$arch";
};
  EOF

  $self->_run_ftp_archive();
}

sub add_file {
  my $self   = shift;
  my %option = validate(
    @_,
    {
      file => {
        type => SCALAR
      },
    }
  );

  my $dist      = $self->repo->{dist};
  my $component = $self->repo->{component};

  my $dest = File::Spec->catdir(
      $self->app->get_repo_dir( repo => $self->repo->{name} ),
     'pool',$dist,$component,basename( $option{file} ));

  $self->add_file_to_repo( source => $option{file}, dest => $dest );

  $self->_run_ftp_archive();
}

sub remove_file {
  my $self = shift;

  my %option = validate(
    @_,
    {
      file => {
        type => SCALAR
      },
    }
  );

  my $dist      = $self->repo->{dist};
  my $component = $self->repo->{component};

  my $file = File::Spec->catdir(
      $self->app->get_repo_dir( repo => $self->repo->{name} ),
     'pool',$dist,$component,basename( $option{file} ));

  $self->remove_file_from_repo( file => $file );

  $self->_run_ftp_archive();
}

sub _run_ftp_archive {
  my $self = shift;

  my $dist = $self->repo->{dist};
  my $repo_dir = $self->app->get_repo_dir( repo => $self->repo->{name} );

  # TODO: should probably check that apt-ftparchive exists and is executable

  system
    "cd $repo_dir ; apt-ftparchive generate -c=aptftp.conf aptgenerate.conf";

  if ( $? != 0 ) {
    confess "Error running apt-ftparchive generate";
  }

  system
    "cd $repo_dir ; apt-ftparchive release -c=aptftp.conf dists/$dist >dists/$dist/Release";

  if ( $? != 0 ) {
    confess "Error running apt-ftparchive release";
  }

  if ( exists $self->repo->{gpg} && $self->repo->{gpg}->{key} ) {
    my $key  = $self->repo->{gpg}->{key};
    my $pass = $self->repo->{gpg}->{password};
    if ( !$pass ) {
      $pass = $self->read_password("GPG key passphrase: ");
    }

    unlink "$repo_dir/dists/$dist/Release.gpg";

    my $cmd =
        "cd $repo_dir ; gpg -u $key "
      . "--batch --passphrase '"
      . $pass
      . "' -bao dists/$dist/Release.gpg dists/$dist/Release";

    system $cmd;

    if ( $? != 0 ) {
      $cmd =~ s/\Q$pass\E/\*\*\*\*\*\*\*/;
      confess "Error running gpg sign: $cmd";
    }

    # export pub key as asc file
    my $pub_file = $self->repo->{name} . ".asc";
    $cmd = "cd $repo_dir ; gpg -a --output $pub_file --export $key";
    system $cmd;

    if ( $? != 0 ) {
      confess "Error running gpg export: $cmd";
    }
  }
}

# test if all necessary parameters are available
override verify_options => sub {
  my $self = shift;
  super();

  if ( !exists $self->repo->{local} ) {
    confess "No local path (local) given for: " . $self->repo->{name};
  }

  if ( !exists $self->repo->{arch} ) {
    confess "No architecture (arch) given for: " . $self->repo->{name};
  }

  if ( !exists $self->repo->{dist} ) {
    confess "No distribution (dist) given for: " . $self->repo->{name};
  }

  if ( !exists $self->repo->{component} ) {
    confess "No component (component) given for: " . $self->repo->{name};
  }
};

1;
