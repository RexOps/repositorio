#
# (c) Jan Gehring <jan.gehring@gmail.com>
#
# vim: set ts=2 sw=2 tw=0:
# vim: set expandtab:

package Rex::Repositorio::Repository::Base;

use Moose;
use Try::Tiny;
use common::sense;
use Carp;
use English;
use LWP::UserAgent;
use XML::LibXML;
use XML::Simple;
use Params::Validate qw(:all);
use File::Path 'make_path';
use File::Basename qw'dirname';
use File::Spec;
use File::Temp;
use File::Copy;
use Digest::SHA;
use Digest::MD5;
use Errno qw(EAGAIN EINTR EWOULDBLOCK);
use Fcntl qw(LOCK_EX LOCK_NB);
use JSON::XS qw(encode_json decode_json);
use Rex::Repositorio::Errata;
use Rex::Repositorio::Repository::DownloadTimeout;
use Time::HiRes qw(alarm sleep);
use URI;

# VERSION

has app  => ( is => 'ro' );
has repo => ( is => 'ro' );
has mirror_cancel => ( is => 'ro' );
has mirror_progress => ( is => 'ro' );

use constant DEFAULT_DOWNLOAD_TIMEOUT => 120;
use constant DOWNLOAD_TIMEOUT_ATTEMPTS => 3;

my %download_address = (both => undef, ipv4 => '0.0.0.0', ipv6 => '::');

sub _check_mirror_cancel {
  my ($self, $force) = @_;
  my $check = $self->mirror_cancel;
  $check->($force) if $check;
}

sub _lock_mirror_directory {
  my ($self, $directory) = @_;
  make_path($directory);
  open my $lock, '>>', "$directory/.repositorio.lock" or confess "Cannot open mirror lock: $!";
  unless ($self->mirror_cancel) {
    flock $lock, LOCK_EX or confess "Cannot lock $directory: $!";
    return $lock;
  }
  until (flock $lock, LOCK_EX | LOCK_NB) {
    confess "Cannot lock $directory: $!" unless $! == EWOULDBLOCK || $! == EAGAIN || $! == EINTR;
    $self->_check_mirror_cancel;
    sleep(0.25);
  }
  $self->_check_mirror_cancel(1);
  return $lock;
}

sub ua {
  my ($self, %option) = @_;

  my $family = $self->repo->{ip_family};
  $option{local_address} = $download_address{$family}
    if defined $family && exists $download_address{$family};
  if ( exists $self->repo->{key} && exists $self->repo->{cert} ) {

    # we need ssl client cert authentication
    $option{ssl_opts} = {
      SSL_cert_file => $self->repo->{cert},
      SSL_key_file  => $self->repo->{key},
      SSL_ca_file   => $self->repo->{ca},
    };
  }

  return $self->app->ua(%option);
}

sub _get_with_idle_timeout {
  my ($self, $url, $timeout, $receive) = @_;
  # The socket timeout can apply separately to multiple resolved addresses.
  # Limit the entire wait for data, including connection setup and redirects.
  my $ua = $self->ua(timeout => $timeout + 1);
  my ($response, $timed_out);
  local $SIG{ALRM} = sub {
    $timed_out = 1;
    die "Download idle timeout\n";
  };
  try {
    alarm($timeout);
    $response = $ua->get($url, ':content_cb' => sub {
      my ($data) = @_;
      return unless length $data;
      alarm(0);
      $receive->(@_);
      alarm($timeout);
    });
  } catch {
    die $_ unless $timed_out;
  } finally {
    alarm(0);
  };
  return ($response, $timed_out);
}

sub download_gzip {
  my ( $self, $url ) = @_;

  my $content = $self->download($url);

  require Compress::Zlib;

  my $t1 = time();
  my $un_content = Compress::Zlib::memGunzip($content);
  my $tdiff = time() - $t1;
  $self->app->logger->debug("Uncompressing: $url took: ${tdiff} seconds");
  if ( !$un_content ) {
    $self->app->logger->log_and_croak(level => 'error', message => 'Error uncompressing data.');
  }

  return $un_content;
}

sub gunzip {
  my ( $self, $data ) = @_;
  require Compress::Zlib;

  return Compress::Zlib::memGunzip($data);
}

sub download {
  my ( $self, $url ) = @_;

  my $retry_count = 0;
  my $max_retries = $self->app->config->{DownloadRetryCount} // 3;
  my $success;
  my $content;

  while (!$success && $retry_count <= $max_retries ) {
    my $t1 = time();
    my $resp = $self->ua->get($url);
    my $tdiff = time() - $t1;
    $self->app->logger->debug("Download: ${url} took: ${tdiff} seconds");

    if ( !$resp->is_success ) {
      $self->app->logger->error("Download: ${url} failed with status: " . $resp->status_line);
      $retry_count++;
      if ($retry_count <= $max_retries) {
        $self->app->logger->error("Download: ${url} retrying");
      }
      else {
        $self->app->logger->log_and_croak(level => 'error', message=> "download: ${url} failed and exhausted all retries.");
      }
    }
    else {
      $success = 1;
      $content = $resp->content;
    }
  }

  return $content;
}

sub get_xml {
  my ( $self, $xml ) = @_;
  return XML::LibXML->load_xml( string => $xml );
}

sub decode_xml {
  my ( $self, $xml ) = @_;
  return XMLin( $xml, ForceArray => 1 );
}

sub download_package {
  my $self   = shift;
  my %option = validate(
    @_,
    {
      name => {
        type => SCALAR
      },
      url => {
        type => SCALAR
      },
      dest => {
        type => SCALAR
      },
      cb => {
        type     => CODEREF,
        optional => 1,
      },
      update_file => {
        type     => BOOLEAN,
        optional => 1,
      },
      force => {
        type     => BOOLEAN,
        optional => 1,
      },
    }
  );

  my $repo_dir = $self->app->get_repo_dir(repo => $self->repo->{name});
  my $package_file = File::Spec->catfile($repo_dir, $option{dest});

  $self->_download_binary_file(
    dest        => $package_file,
    url         => $option{url},
    cb          => $option{cb},
    force       => $option{force},
    update_file => $option{update_file},
  );
}

sub download_metadata {
  my $self   = shift;
  my %option = validate(
    @_,
    {
      url => {
        type => SCALAR
      },
      dest => {
        type => SCALAR
      },
      cb => {
        type     => CODEREF,
        optional => 1,
      },
      force => {
        type     => BOOLEAN,
        optional => 1,
      }
    }
  );

  my $repo_dir = $self->app->get_repo_dir(repo => $self->repo->{name});
  my $metadata_file = File::Spec->catfile($repo_dir, $option{dest});

  $self->_download_binary_file(
    dest  => $metadata_file,
    url   => $option{url},
    cb    => $option{cb},
    force => $option{force},
  );
}

sub _download_binary_file {
  my $self   = shift;
  my %option = validate(
    @_,
    {
      url => {
        type => SCALAR
      },
      dest => {
        type => SCALAR
      },
      cb => {
        type     => CODEREF | UNDEF,
        optional => 1,
      },
      force => {
        type     => BOOLEAN,
        optional => 1,
      },
      update_file => {
        type     => BOOLEAN,
        optional => 1,
      },
      missing_ok => {
        type     => BOOLEAN,
        optional => 1,
      },
      expected_size => {
        type     => SCALAR | UNDEF,
        optional => 1,
      },
    }
  );

  $self->app->logger->debug("_download_binary_file: $option{url} -> $option{dest}");

  make_path( dirname( $option{dest} ) ) if ( !-d dirname $option{dest} );

  if ( exists $option{cb}
    && ref $option{cb} eq "CODE"
    && $option{update_file}
    && -f $option{dest} )
  {
    eval {
      $option{cb}->( $option{dest} );
      1;
    } or do {

      # if callback is failing, we need to download the file once again.
      # so just set force to true
      $self->app->logger->debug(
        "_download_binary_file: $option{dest} Setting option force -> 1: update_file is enabled and callback failed."
      );
      $option{force} = 1;
    };
  }

  if ( -f $option{dest} && !$option{force} ) {
    $self->app->logger->debug("_download_binary_file: Skipping $option{dest}. File already exists and is the correct checksum");
    return;
  }

  if ( !-w dirname( $option{dest} ) ) {
    $self->app->logger->log_and_croak( level => 'error', message => "_download_binary_file: Can't write to " . dirname( $option{dest} ) );
  }

  if ( -f $option{dest} && $option{force} ) {
    $self->app->logger->debug("_download_binary_file: $option{dest} force enabled, unlinking");
    unlink $option{dest};
  }

  my ($retry_count, $timeouts) = (0, 0);
  my $max_retries = $self->app->config->{DownloadRetryCount} // 3;
  my $timeout = $self->repo->{download_timeout} // ($self->app->config->{DownloadTimeout} || DEFAULT_DOWNLOAD_TIMEOUT);
  my $success;
  my $progress = $self->mirror_progress;
  my $remote_path = URI->new($option{url})->path;

  while (!$success && $retry_count <= $max_retries ) {
    my $t1 = time();
    $self->_check_mirror_cancel;
    $progress->begin_file($remote_path, _known_file_size($option{expected_size})) if $progress;
    open my $fh, '>', $option{dest} or confess "Cannot open $option{dest}: $!";
    binmode $fh;
    my ($resp, $timed_out) = $self->_get_with_idle_timeout(
      $option{url}, $timeout, sub {
        my ( $data, $response, $protocol ) = @_;
        $self->_check_mirror_cancel;
        print {$fh} $data or die "Cannot write $option{dest}: $!\n";
        $progress->receive(length($data), _known_file_size($response->header('Content-Length'))) if $progress;
      }
    );
    close $fh or confess "Cannot close $option{dest}: $!";
    # LWP catches exceptions raised by the content callback.
    $self->_check_mirror_cancel;
    my $tdiff = time() - $t1;
    $self->app->logger->debug("_download_binary_file: $option{url} took: ${tdiff} seconds");

    if ($timed_out) {
      unlink $option{dest} or confess "Cannot remove incomplete download $option{dest}: $!";
      my $error = Rex::Repositorio::Repository::DownloadTimeout->new($remote_path, $timeout, ++$timeouts);
      die $error if $timeouts >= DOWNLOAD_TIMEOUT_ATTEMPTS;
      $self->app->logger->error($error->message . ' Erneuter Verbindungsaufbau.');
      next;
    }
    if ( !$resp->is_success || $resp->header('Client-Aborted') ) {
      unlink $option{dest};
      return if $option{missing_ok} && $resp->code == 404;
      $self->app->logger->error("_download_binary_file: $option{url} failed with status: " . $resp->status_line);
      $retry_count++;
      if ($retry_count <= $max_retries) {
        $self->app->logger->error("_download_binary_file: $option{url} retrying");
      }
      else {
        if($self->app->config->{DownloadSkip404} && $resp->code == 404) {
          $self->app->logger->error("_download_binary_file: $option{url} failed with status: " . $resp->status_line . ". Ignoring due to config option DownloadSkip404.");
          return;
        }
        else {
          $self->app->logger->log_and_croak(level => 'error', message=> "_download_binary_file: $option{url} failed and exhausted all retries.");
        }
      }
    }
    else {
      $success = 1;
      $self->app->logger->notice("Downloaded new file: $option{url}");
    }
  }
  $option{cb}->( $option{dest} )
    if ( exists $option{cb} && ref $option{cb} eq "CODE" );
}

sub _known_file_size {
  my ($size) = @_;
  return defined $size && $size =~ /\A[0-9]+\z/ ? 0 + $size : undef;
}

sub _mirror_package_downloads {
  my ($self, $repo_dir, $each_package, $download, $force) = @_;
  my $progress = $self->mirror_progress;
  return $each_package->($download) unless $progress;

  $progress->phase('planning');
  # Store the pending transfers on disk so large RPM indexes can still be read as a stream.
  my $plan = File::Temp->new;
  binmode $plan;
  my ($bytes, $unknown) = (0, 0);
  my %scheduled;
  $each_package->(sub {
    my ($path, $entry) = @_;
    $self->_check_mirror_cancel;
    my $signature = join ':', map { $entry->{$_} // '' } qw(size algorithm checksum);
    return if exists $scheduled{$path} && $scheduled{$path} eq $signature;
    return if !$force && !exists($scheduled{$path}) && $self->_mirror_file_matches("$repo_dir/$path", $entry);
    $scheduled{$path} = $signature;
    my $size = _known_file_size($entry->{size});
    defined $size ? ($bytes += $size) : ++$unknown;
    print {$plan} encode_json([$path, $entry, $size]), "\n" or confess "Cannot write mirror download plan: $!";
  });
  seek($plan, 0, 0) or confess "Cannot rewind mirror download plan: $!";
  $progress->plan_packages($bytes, $unknown);
  while (my $line = <$plan>) {
    my ($path, $entry, $size) = @{ decode_json($line) };
    my $available = $download->($path, $entry);
    $progress->package_done($size, $available);
  }
  close $plan or confess "Cannot close mirror download plan: $!";
}

sub _mirror_relative_path {
  my ( $self, $path ) = @_;
  $path =~ s{\A\./}{} if defined $path;
  confess 'Invalid mirror repository path'
    unless defined $path && length $path && $path !~ m{(?:\A|/)(?:\.{0,2})(?:/|\z)|[\x00-\x20\\?#]};
  return $path;
}

sub _fetch_mirror_file {
  my ( $self, $url, $destination, %option ) = @_;
  $self->_check_mirror_cancel;
  my $entry = $option{entry};
  my $format = $option{format} // 'Repository';
  my $replacements = $option{replacements};
  if ( $replacements && exists $replacements->{$destination} ) {
    confess "Conflicting $format checksums for $url"
      unless $self->_mirror_file_matches( "$replacements->{$destination}", $entry );
    return 1;
  }
  return 1 if $option{reuse} && $self->_mirror_file_matches( $destination, $entry );

  my $directory = dirname($destination);
  make_path($directory);
  my $temp = File::Temp->new( TEMPLATE => '.download-XXXXXX', DIR => $directory );
  close $temp or confess "Cannot close $temp: $!";
  $self->_download_binary_file(
    url => $url, dest => "$temp", force => 1, missing_ok => ( $option{missing_ok} // 0 ),
    expected_size => $entry ? $entry->{size} : undef,
  );
  my $progress = $self->mirror_progress;
  unless ( -f "$temp" ) {
    $progress->finish_file if $progress;
    return 0 if $option{missing_ok};
    confess "Required $format file was not downloaded: $url";
  }
  confess "$format checksum or size mismatch for $url" if $entry && !$self->_mirror_file_matches( "$temp", $entry );
  if ( $replacements && -f $destination ) {
    $replacements->{$destination} = $temp;
  }
  else {
    $self->_publish_mirror_file( "$temp", $destination );
  }
  $progress->finish_file if $progress;
  return 1;
}

sub _reuse_mirror_file {
  my ( $self, $source, $destination, $entry ) = @_;
  return 0 unless !-l $source && $self->_mirror_file_matches( $source, $entry );
  make_path( dirname($destination) );
  return link $source, $destination;
}

sub _publish_mirror_file {
  my ( $self, $source, $destination ) = @_;
  make_path( dirname($destination) );
  rename $source, $destination or confess "Cannot publish $destination: $!";
}

sub _mirror_file_matches {
  my ( $self, $file, $entry ) = @_;
  return 0 unless -f $file && ( !defined $entry->{size} || -s $file == $entry->{size} );
  return 1 unless defined $entry->{algorithm};
  my $algorithm = lc $entry->{algorithm};
  $algorithm = 'sha1' if $algorithm eq 'sha';
  my $digest = $algorithm =~ /\Amd5(?:sum)?\z/
    ? Digest::MD5->new : Digest::SHA->new($algorithm);
  confess "Unsupported checksum algorithm $algorithm for $file" unless $digest;
  open my $fh, '<:raw', $file or confess "Cannot read $file: $!";
  return $digest->addfile($fh)->hexdigest eq lc $entry->{checksum};
}

sub add_file_to_repo {
  my $self   = shift;
  my %option = validate(
    @_,
    {
      source => {
        type => SCALAR,
        callbacks => {
          valid_file => sub {
            return -f $_[0] ? 1 : 0;
          },
        },
      },
      dest => {
        type => SCALAR
      }
    }
  );

  if ( !-f $option{source} ) {
    $self->app->logger->log_and_croak(level => 'error', message => "add_file_to_repo: File $option{source} not found.");
  }

  $self->app->logger->debug("add_file_to_repo: Copy $option{source} -> $option{dest}");
  my $ret = copy $option{source}, $option{dest};
  if ( !$ret ) {
    $self->app->logger->log_and_croak(level => 'error', message => "add_file_to_repo: Error copying file $option{source} to $option{dest}");
  }
}

sub remove_file_from_repo {
  my $self   = shift;
  my %option = validate(
    @_,
    {
      file => {
        type => SCALAR
      }
    }
  );

  if ( !-f $option{file} ) {
    $self->app->logger->error("Fild $option{file} not found.");
    confess "Fild $option{file} not found.";
  }

  $self->app->logger->debug("Deleting $option{file}.");
  my $ret = unlink $option{file};
  if ( !$ret ) {
    $self->app->logger->error("Error deleting file $option{file}");
    confess "Error deleting file $option{file}";
  }
}

sub _checksum_md5 {
  my ( $self, $file, $wanted_checksum ) = @_;
  my $md5 = Digest::MD5->new;
  open my $fh, "<", $file;
  binmode $fh;
  $md5->addfile($fh);

  my $file_checksum = $md5->hexdigest;

  close $fh;

  $self->app->logger->debug("_checksum_md5: file: ${file} wanted_checksum: ${wanted_checksum} == ${file_checksum}");

  if ( $wanted_checksum ne $file_checksum ) {
    $self->app->logger->log_and_croak(level => 'error', message => "_checksum_md5: Checksum for ${file} wrong.");
  }
}
sub _checksum_size {
  my ( $self, $file, $wanted_size ) = @_;

  my @stats = stat($file);
  my $file_size = $stats[7];

  $self->app->logger->debug("_checksum_size: file: ${file} wanted_size: ${wanted_size} == ${file_size}");

  if ( $wanted_size ne $file_size ) {
    $self->app->logger->log_and_croak(level => 'error', message => "_checksum_size: File size for ${file} wrong.");
  }
}
sub _checksum_sha {
  my ($self, $c_type, $file, $wanted_checksum) = @_;

  my $sha = Digest::SHA->new($c_type);
  $sha->addfile($file);
  my $file_checksum = $sha->hexdigest;

  $self->app->logger->debug("_checksum: file: ${file} wanted_checksum: ${wanted_checksum} == ${file_checksum}");

  if ( $wanted_checksum ne $file_checksum ) {
    $self->app->logger->log_and_croak(level => 'error', message => "_checksum_sha: Checksum for ${file} wrong.");
  }
}

sub _checksum {
  my ( $self, $file, $type, $wanted_checksum ) = @_;

  my $c_type = 1;
  if ( $type eq "sha256" ) {
    $c_type = "256";
    return $self->_checksum_sha( $c_type, $file, $wanted_checksum );
  }
  elsif ( $type eq "md5" ) {
    return $self->_checksum_md5( $file, $wanted_checksum );
  }
  elsif ( $type eq 'size' ) {
    return $self->_checksum_size( $file, $wanted_checksum );
  }
  else {
    return $self->_checksum_sha( $c_type, $file, $wanted_checksum );
  }
}

sub verify_options {
  my ($self) = @_;

  if ( !exists $self->app->config->{RepositoryRoot}
    || !$self->app->config->{RepositoryRoot} )
  {
    confess "No repository root (RepositoryRoot) given in configuration file.";
  }
}

sub read_password {
  my ( $self, $msg ) = @_;
  $msg ||= "Password: ";

  print $msg;
  my $password = <STDIN>;
  chomp $password;
  print "\n";
  return $password;
}

sub get_errata {
  my ($self, %query) = @_;
  return $self->errata_report(%query)->{updates};
}

sub errata_report {
  my ($self, %query) = @_;
  return Rex::Repositorio::Errata::report($self, %query);
}

sub update_errata {
  my ($self) = @_;
  return Rex::Repositorio::Errata::update($self);
}

1;
