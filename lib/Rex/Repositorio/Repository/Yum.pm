#
# (c) Jan Gehring <jan.gehring@gmail.com>
#
# vim: set ts=2 sw=2 tw=0:
# vim: set expandtab:
#

package Rex::Repositorio::Repository::Yum;

use Moose;
use Try::Tiny;
use Carp;
use File::Basename qw(basename);
use File::Spec;
use File::Path qw(make_path);
use File::Temp;
use IO::Uncompress::Bunzip2 qw($Bunzip2Error);
use IO::Uncompress::Gunzip qw($GunzipError);
use Params::Validate qw(:all);
use XML::LibXML::Reader;

# VERSION

extends "Rex::Repositorio::Repository::Base";

my %hash_lengths = ( md5 => 32, sha => 40, sha1 => 40, sha224 => 56, sha256 => 64, sha384 => 96, sha512 => 128 );
my %xml_options = ( no_network => 1, load_ext_dtd => 0, expand_entities => 0 );

sub mirror {
  my ( $self, %option ) = @_;
  my $url = $self->repo->{url};
  unless ($url) {
    $self->app->logger->notice('No URL, skipping mirror');
    return;
  }
  $url =~ s{/+\z}{};
  my $repo_dir = $self->app->get_repo_dir( repo => $self->repo->{name} );
  $self->_mirror_rpmmd( $url, $repo_dir, \%option );
}

sub _mirror_rpmmd {
  my ( $self, $url, $repo_dir, $option, %settings ) = @_;
  my $lock = $settings{lock} // $self->_lock_mirror_directory($repo_dir);
  my $stage = File::Temp->newdir( '.repositorio-XXXXXX', DIR => $repo_dir );

  my $manifest = 'repodata/repomd.xml';
  $self->app->logger->notice("Downloading RPM metadata from $url...");
  return 0 unless $self->_fetch_mirror_file(
    "$url/$manifest", "$stage/$manifest",
    format => 'RPM', missing_ok => $settings{missing_ok} // 0,
  );

  my @sidecars = map { "$manifest.$_" } qw(asc key);
  my %sidecars = map {
    $_ => $self->_fetch_mirror_file( "$url/$_", "$stage/$_", missing_ok => 1 ),
  } @sidecars;

  my $metadata = $self->_read_repomd("$stage/$manifest");
  my $download_packages = $option->{update_files} || $option->{force};
  my ($primary) = grep { $_->{type} eq 'primary' } @$metadata;
  unless ( $primary || ( !$download_packages && grep { $_->{type} eq 'primary_zck' } @$metadata ) ) {
    confess "No primary RPM metadata in $url/$manifest";
  }

  my %files;
  for my $entry (@$metadata) {
    my $file = $entry->{file};
    confess "Invalid RPM metadata location $file"
      if $file eq $manifest || exists $sidecars{$file};
    if ( $files{$file} ) {
      confess "Conflicting RPM metadata for $file" unless $self->_mirror_file_matches( "$stage/$file", $entry );
      next;
    }
    $self->_fetch_mirror_file( "$url/$file", "$stage/$file", entry => $entry, format => 'RPM' )
      unless !$option->{update_metadata} && $self->_reuse_mirror_file( "$repo_dir/$file", "$stage/$file", $entry );
    $files{$file} = 1;
  }

  my %replacements;
  my $progress = $self->mirror_progress;
  if ($download_packages) {
    $self->app->logger->notice("Downloading RPM packages from $url...");
    $self->_mirror_rpm_packages( $url, $repo_dir, "$stage/$primary->{file}", $option, \%replacements );
  }
  if ( ( $self->repo->{images} // '' ) eq 'true' ) {
    $progress->phase('images') if $progress;
    $self->_mirror_rpm_images( $url, $repo_dir );
  }

  # Readers must see the old metadata until the new files have passed their checks.
  $self->_check_mirror_cancel(1);
  $progress->phase('publishing') if $progress;
  for my $file ( sort keys %replacements ) {
    $self->_publish_mirror_file( "$replacements{$file}", $file );
  }
  for my $file ( sort keys %files ) {
    $self->_publish_mirror_file( "$stage/$file", "$repo_dir/$file" );
  }
  for my $file (@sidecars) {
    if ( $sidecars{$file} ) {
      $self->_publish_mirror_file( "$stage/$file", "$repo_dir/$file" );
    }
    elsif ( -e "$repo_dir/$file" || -l "$repo_dir/$file" ) {
      unlink "$repo_dir/$file" or confess "Cannot remove stale $repo_dir/$file: $!";
    }
  }
  $self->_publish_mirror_file( "$stage/$manifest", "$repo_dir/$manifest" );
  return 1;
}

sub _read_repomd {
  my ( $self, $file ) = @_;
  my $document = XML::LibXML->load_xml( location => $file, %xml_options );
  my $root = $document->documentElement;
  confess "Invalid RPM metadata manifest $file" unless $root->localname eq 'repomd';

  my @entries;
  for my $data ( $root->getChildrenByLocalName('data') ) {
    my ($location) = $data->getChildrenByLocalName('location');
    my ($checksum) = $data->getChildrenByLocalName('checksum');
    my ($size) = $data->getChildrenByLocalName('size');
    confess "Missing RPM metadata location or checksum in $file" unless $location && $checksum;
    my $path = $self->_mirror_relative_path( $location->getAttribute('href') );
    push @entries, {
      type => $data->getAttribute('type'), file => $path,
      $self->_rpm_checksum( $checksum->getAttribute('type'), $checksum->textContent, $path ),
      size => $size ? _rpm_size( $size->textContent, $path ) : undef,
    };
  }
  return \@entries;
}

sub _mirror_rpm_packages {
  my ( $self, $url, $repo_dir, $primary, $option, $replacements ) = @_;
  my $skip_missing = $self->app->config->{DownloadSkip404} // 0;
  $self->_mirror_package_downloads($repo_dir, sub {
    $self->_each_rpm_package($primary, $option->{checksums}, @_);
  }, sub {
    my ($file, $entry) = @_;
    my $downloaded = $self->_fetch_mirror_file(
      "$url/$file", "$repo_dir/$file", entry => $entry, format => 'RPM',
      reuse => !$option->{force}, replacements => $replacements, missing_ok => $skip_missing,
    );
    $self->app->logger->warning("Skipping missing RPM package $url/$file due to DownloadSkip404")
      unless $downloaded;
    return $downloaded;
  }, $option->{force});
}

sub _each_rpm_package {
  my ($self, $primary, $checksums, $visit) = @_;
  my $input = _open_rpm_metadata($primary);
  my $reader = XML::LibXML::Reader->new( IO => $input, %xml_options )
    or confess "Cannot read RPM primary metadata $primary";
  my ( $root_seen, $status );
  while ( ( $status = $reader->read ) > 0 ) {
    next unless $reader->nodeType == XML_READER_TYPE_ELEMENT;
    if ( $reader->depth == 0 ) {
      confess "Invalid RPM primary metadata $primary" unless $reader->localName eq 'metadata';
      $root_seen = 1;
    }
    next unless $reader->depth == 1 && $reader->localName eq 'package';
    my $package = $reader->copyCurrentNode(1);
    my ($location) = $package->getChildrenByLocalName('location');
    my ($size) = $package->getChildrenByLocalName('size');
    my ($checksum) = $package->getChildrenByLocalName('checksum');
    confess "Missing RPM package location in $primary" unless $location;
    my $file = $self->_mirror_relative_path( $location->getAttribute('href') );
    my %entry = ( size => $size ? _rpm_size( $size->getAttribute('package'), $file ) : undef );
    if ( $checksums || !defined $entry{size} ) {
      confess "Missing RPM package checksum for $file" unless $checksum;
      %entry = ( %entry, $self->_rpm_checksum( $checksum->getAttribute('type'), $checksum->textContent, $file ) );
    }
    $visit->($file, \%entry);
  }
  confess "Invalid RPM primary metadata $primary" if $status < 0;
  $reader->close;
  close $input or confess "Cannot read RPM primary metadata $primary: " . ( $? || $! );
  confess "Empty RPM primary metadata $primary" unless $root_seen;
}

sub _open_rpm_metadata {
  my ($file) = @_;
  if ( $file =~ /\.gz\z/ ) {
    return IO::Uncompress::Gunzip->new( $file, Transparent => 0, MultiStream => 1 )
      // confess "Cannot unpack $file: $GunzipError";
  }
  if ( $file =~ /\.bz2\z/ ) {
    return IO::Uncompress::Bunzip2->new( $file, Transparent => 0, MultiStream => 1 )
      // confess "Cannot unpack $file: $Bunzip2Error";
  }
  my %programs = ( zst => 'zstd', xz => 'xz' );
  if ( $file =~ /\.(zst|xz)\z/ ) {
    my $program = $programs{$1};
    open my $fh, '-|', $program, '-dc', '--', $file
      or confess "Cannot run $program for $file: $!";
    binmode $fh;
    return $fh;
  }
  confess "Unsupported RPM primary metadata compression: $file" unless $file =~ /\.xml\z/;
  open my $fh, '<:raw', $file or confess "Cannot read $file: $!";
  return $fh;
}

sub _errata_rpm_dir {
  my ( $self, $tag ) = @_;
  return $self->app->get_repo_dir( repo => $self->repo->{name}, tag => $tag );
}

sub errata_inventory {
  my ( $self, $tag, $name, $arch ) = @_;
  my $repo_dir = $self->_errata_rpm_dir($tag);
  my $manifest = "$repo_dir/repodata/repomd.xml";
  return {} unless -f $manifest;
  my $entries = $self->_read_repomd($manifest);
  my %inventory;
  for my $entry (@$entries) {
    my $file = "$repo_dir/$entry->{file}";
    next unless $entry->{type} eq 'primary' || $entry->{type} eq 'updateinfo';
    next unless $self->_mirror_file_matches($file, $entry);
    if ($entry->{type} eq 'primary') {
      $inventory{packages} = _rpm_errata_packages($file, $repo_dir, $name, $arch);
    }
    else {
      $inventory{updates} = _rpm_errata_updates($file, $name, $arch);
    }
  }
  return \%inventory;
}

sub _rpm_errata_packages {
  my ( $file, $repo_dir, $name, $arch ) = @_;
  my @packages;
  _read_errata_xml($file, 'metadata', 'package', sub {
    my ($node) = @_;
    return unless ($node->findvalue('./*[local-name()="name"]')) eq $name;
    my $package_arch = $node->findvalue('./*[local-name()="arch"]');
    return unless $package_arch eq $arch || $package_arch eq 'noarch';
    my ($version) = $node->getChildrenByLocalName('version');
    return unless $version;
    my $evr = _rpm_evr($version);
    my ($source, $source_version) = $node->findvalue('.//*[local-name()="sourcerpm"]')
      =~ /\A(.+)-([^-]+-[^-]+)\.(?:no)?src\.rpm\z/;
    # A source RPM filename carries no epoch. Its binary normally carries the same epoch.
    $source_version = "$1:$source_version" if defined $source_version && $evr =~ /\A([0-9]+):/;
    my ($location) = $node->getChildrenByLocalName('location');
    push @packages, {
      version => $evr, source => $source, source_version => $source_version, arch => $package_arch,
      mirrored => $location && -f "$repo_dir/" . __PACKAGE__->_mirror_relative_path($location->getAttribute('href')),
    };
  });
  return \@packages;
}

sub _rpm_errata_updates {
  my ( $file, $name, $arch ) = @_;
  my @updates;
  _read_errata_xml($file, 'updates', 'update', sub {
    my ($node) = @_;
    my %versions;
    for my $package ($node->findnodes('./*[local-name()="pkglist"]/*[local-name()="collection"]/*[local-name()="package"]')) {
      next unless $package->getAttribute('name') eq $name;
      my $package_arch = $package->getAttribute('arch');
      next unless $package_arch eq $arch || $package_arch eq 'noarch';
      $versions{_rpm_evr($package)} = 1;
    }
    return unless %versions;
    my $id = $node->findvalue('./*[local-name()="id"]');
    my @references = map {
      +{ type => $_->getAttribute('type'), id => $_->getAttribute('id'), url => $_->getAttribute('href') }
    } $node->findnodes('./*[local-name()="references"]/*[local-name()="reference"]');
    push @updates, map {
      +{ id => $id, advisory_name => $id, synopsis => $node->findvalue('./*[local-name()="title"]'),
        type => $node->getAttribute('type') // '', severity => $node->findvalue('./*[local-name()="severity"]'),
        references => \@references, fix_version => $_,
        aliases => [ map { $_->{id} } grep { lc($_->{type}) eq 'cve' && $_->{id} } @references ],
        source => 'updateinfo' }
    } sort keys %versions;
  });
  return \@updates;
}

sub _rpm_evr {
  my ($node) = @_;
  my $epoch = $node->getAttribute('epoch') || 0;
  my $version = $node->getAttribute('ver') // $node->getAttribute('version') // '';
  my $release = $node->getAttribute('rel') // $node->getAttribute('release') // '';
  return ($epoch eq '0' ? '' : "$epoch:") . $version . '-' . $release;
}

sub _read_errata_xml {
  my ( $file, $root, $element, $visit ) = @_;
  my $input = _open_rpm_metadata($file);
  my $reader = XML::LibXML::Reader->new( IO => $input, %xml_options )
    or confess "Cannot read RPM metadata $file";
  my ( $status, $root_seen );
  while ( ($status = $reader->read) > 0 ) {
    next unless $reader->nodeType == XML_READER_TYPE_ELEMENT;
    if ($reader->depth == 0) {
      confess "Invalid RPM metadata root in $file" unless $reader->localName eq $root;
      $root_seen = 1;
    }
    $visit->($reader->copyCurrentNode(1)) if $reader->depth == 1 && $reader->localName eq $element;
  }
  confess "Invalid RPM metadata $file" unless $status == 0 && $root_seen;
  $reader->close;
  close $input or confess "Cannot finish reading RPM metadata $file: " . ($? || $!);
}

sub _rpm_size {
  my ( $size, $file ) = @_;
  $size =~ s/\A\s+|\s+\z//g if defined $size;
  confess "Invalid RPM size for $file" unless defined $size && $size =~ /\A[0-9]+\z/;
  return $size;
}

sub _rpm_checksum {
  my ( $self, $algorithm, $checksum, $file ) = @_;
  $algorithm = lc( $algorithm // '' );
  $checksum =~ s/\A\s+|\s+\z//g if defined $checksum;
  my $length = $hash_lengths{$algorithm};
  confess "Invalid RPM checksum ($algorithm) for $file"
    unless $length && defined $checksum && $checksum =~ /\A[[:xdigit:]]{$length}\z/;
  return ( algorithm => $algorithm, checksum => $checksum );
}

sub _mirror_rpm_images {
  my ( $self, $url, $repo_dir ) = @_;
  $self->app->logger->notice('Downloading images...');
  for my $file (qw(
    images/boot.iso images/efiboot.img images/efidisk.img images/install.img
    images/pxeboot/initrd.img images/pxeboot/vmlinuz images/upgrade.img LiveOS/squashfs.img
  )) {
    next if -f "$repo_dir/$file";
    try {
      $self->_fetch_mirror_file( "$url/$file", "$repo_dir/$file", missing_ok => 1 );
    }
    catch {
      $self->_check_mirror_cancel;
      $self->app->logger->error("Error downloading $url/$file: $_");
    };
  }
}

sub init {
  my $self = shift;

  my $repo_dir = $self->app->get_repo_dir(repo => $self->repo->{name});
  my $repodata_path = File::Spec->catdir($repo_dir, 'repodata');
  $self->app->logger->debug("init: repodata_path: ${repodata_path}");
  unless (-d $repodata_path) {
    $self->app->logger->debug("init: make_path: ${repodata_path}");
    my $make_path_error;
    #my $dirs = File::Path->make_path($repodata_path, { error => \$make_path_error },);
    #my $dirs = File::Path->make_path($repodata_path);
    unless (make_path($repodata_path)) {
      $self->app->logger->log_and_croak(level => 'error', message => "init: unable to create path: ${repodata_path}");
    }
  }

  $self->_run_createrepo();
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

  my $dest = File::Spec->catfile($self->app->get_repo_dir(repo => $self->repo->{name}), basename( $option{file} ));

  $self->add_file_to_repo( source => $option{file}, dest => $dest );

  $self->_run_createrepo();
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

  my $file = File::Spec->catfile($self->app->get_repo_dir(repo => $self->repo->{name}), basename( $option{file} ));

  $self->remove_file_from_repo( file => $file );

  $self->_run_createrepo();
}

sub _run_createrepo {
  my $self = shift;

  my $repo_dir = $self->app->get_repo_dir(repo => $self->repo->{name});

  if ( exists $self->repo->{gpg} && $self->repo->{gpg}->{key} ) {
    unlink File::Spec->catfile($repo_dir, qw/ repodata repomd.xml.asc /);
  }

  system "cd $repo_dir ; createrepo .";
  if ( $? != 0 ) {
    confess "Error running createrepo.";
  }

  if ( exists $self->repo->{gpg} && $self->repo->{gpg}->{key} ) {
    my $key  = $self->repo->{gpg}->{key};
    my $pass = $self->repo->{gpg}->{password};
    if ( !$pass ) {
      $pass = $self->read_password("GPG key passphrase: ");
    }

    my $cmd =
        "cd $repo_dir ; gpg --default-key $key -a --batch --passphrase '"
      . $pass
      . "' --detach-sign repodata/repomd.xml";
    system $cmd;

    if ( $? != 0 ) {
      $cmd =~ s/\Q$pass\E/\*\*\*\*\*\*\*/;
      confess "Error running: $cmd";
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
};

1;
