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
use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC LOCK_EX LOCK_NB);
use POSIX qw(_exit);
use JSON::XS qw(encode_json decode_json);
use Rex::Repositorio::Errata;
use Rex::Repositorio::Repository::DownloadTimeout;
use Time::HiRes qw(alarm sleep);
use Mojo::IOLoop;
use Mojo::UserAgent;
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
  my $timeout = $self->_download_idle_timeout;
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
        $progress->receive($remote_path, length($data), _known_file_size($response->header('Content-Length'))) if $progress;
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

sub _download_idle_timeout {
  my ($self) = @_;
  return $self->repo->{download_timeout} // ($self->app->config->{DownloadTimeout} || DEFAULT_DOWNLOAD_TIMEOUT);
}

sub _download_parallelism {
  my ($self) = @_;
  my $value = $self->repo->{download_parallelism} // 1;
  return 1 unless $value =~ /\A[1-9][0-9]*\z/;
  $value = 0 + $value;
  return $value > 16 ? 16 : $value;
}

sub _mirror_package_downloads {
  my ($self, $repo_dir, $each_package, $describe, $force) = @_;
  my $progress = $self->mirror_progress;
  $progress->phase('planning') if $progress;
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
  $progress->plan_packages($bytes, $unknown) if $progress;
  # Unit tests replace the LWP client. Keep that synchronous path so their fixtures still record requests.
  if ($self->ua->isa('LWP::UserAgent')) {
    $self->_download_plan_async($plan, $describe);
  }
  else {
    while (my $line = <$plan>) {
      my ($path, $entry, $size) = @{ decode_json($line) };
      my $available = $self->_perform_package_spec($describe->($path, $entry));
      $progress->package_done($size, $available) if $progress;
    }
  }
  close $plan or confess "Cannot close mirror download plan: $!";
}

sub _perform_package_spec {
  my ($self, $spec) = @_;
  my $available = $self->_fetch_mirror_file(
    $spec->{url}, $spec->{destination},
    entry => $spec->{entry}, format => ($spec->{format} // 'Repository'),
    reuse => $spec->{reuse}, replacements => $spec->{replacements},
    missing_ok => ($spec->{missing_ok} // 0),
  );
  $self->app->logger->warning($spec->{missing_message}) if !$available && $spec->{missing_message};
  return $available;
}

sub _download_plan_async {
  my ($self, $plan, $describe) = @_;
  confess 'Package downloads need a free event loop' if Mojo::IOLoop->is_running;
  my $limit = $self->_download_parallelism;
  my $pool = {
    plan => $plan, describe => $describe, limit => $limit, active => [], eof => 0, failed => undef, starting => 1,
    ua => $self->_package_user_agent($self->_download_idle_timeout),
  };
  $self->_watch_package_streams($pool);
  $pool->{cancel_timer} = Mojo::IOLoop->recurring(0.25 => sub {
    return if $pool->{failed};
    my $error = $self->_caught_cancel;
    $self->_fail_package_pool($pool, $error) if $error;
  });
  $self->_fill_package_pool($pool);
  $pool->{starting} = 0;
  Mojo::IOLoop->start if !$pool->{failed} && !($pool->{eof} && !@{$pool->{active}});
  my $error = $pool->{failed};
  Mojo::IOLoop->remove($pool->{cancel_timer}) if defined $pool->{cancel_timer};
  $pool->{ua}->unsubscribe('start') if $pool->{ua};
  $pool->{ua} = undef;
  die $error if $error;
}

sub _package_user_agent {
  my ($self, $timeout) = @_;
  my $ua = Mojo::UserAgent->new;
  $ua->max_redirects(7);
  $ua->max_connections($self->_download_parallelism);
  $ua->request_timeout(0);
  $ua->connect_timeout($timeout);
  # Body bytes reset our own idle timer. Mojo's timer would also treat headers as activity.
  $ua->inactivity_timeout(0);
  $ua->max_response_size(0);
  $ua->proxy->detect;
  my $family = $self->repo->{ip_family};
  if (defined $family && exists $download_address{$family} && defined $download_address{$family}) {
    $ua->socket_options({LocalAddr => $download_address{$family}});
  }
  if (exists $self->repo->{key} && exists $self->repo->{cert}) {
    $ua->cert($self->repo->{cert});
    $ua->key($self->repo->{key});
    $ua->ca($self->repo->{ca}) if defined $self->repo->{ca};
  }
  return $ua;
}

sub _caught_cancel {
  my ($self) = @_;
  my $error;
  eval { $self->_check_mirror_cancel; 1 } or $error = $@;
  return $error;
}

sub _transaction_slot {
  my ($tx) = @_;
  while ($tx) {
    return $tx->{repositorio_slot} if $tx->{repositorio_slot};
    $tx = $tx->previous;
  }
  return;
}

sub _watch_package_streams {
  my ($self, $pool) = @_;
  $pool->{ua}->on(start => sub {
    my (undef, $tx) = @_;
    my $slot = $tx->{repositorio_slot};
    my $generation = $tx->{repositorio_generation};
    unless ($slot && defined $generation) {
      my $previous = $tx->previous;
      while ($previous) {
        $slot //= $previous->{repositorio_slot};
        $generation //= $previous->{repositorio_generation};
        last if $slot && defined $generation;
        $previous = $previous->previous;
      }
      $tx->{repositorio_slot} = $slot if $slot;
      $tx->{repositorio_generation} = $generation if defined $generation;
    }
    return unless $slot && defined $generation;
    $tx->res->content->unsubscribe('read')->on(read => sub {
      my ($content, $bytes) = @_;
      return unless length $bytes;
      return if $slot->{generation} != $generation || $slot->{settled} || $slot->{failure} || $pool->{failed};
      my $cancel = $self->_caught_cancel;
      if ($cancel) {
        $slot->{failure} = $cancel;
        $self->_schedule_package_stop($pool, $slot, $generation);
        return;
      }
      my $fh = $slot->{fh};
      print {$fh} $bytes or do {
        my $write_error = $!;
        $slot->{failure} = "Cannot write $slot->{prepared}{temp}: $write_error";
        $self->_schedule_package_stop($pool, $slot, $generation);
        return;
      };
      $slot->{received} += length $bytes;
      $self->_arm_idle_timer($pool, $slot);
      my $progress = $self->mirror_progress;
      $progress->receive(
        $slot->{remote_path}, length($bytes), _known_file_size($content->headers->content_length)
      ) if $progress;
    });
  });
}

sub _schedule_package_stop {
  my ($self, $pool, $slot, $generation) = @_;
  return if $slot->{stop_scheduled};
  $slot->{stop_scheduled} = 1;
  Mojo::IOLoop->next_tick(sub {
    return if $slot->{generation} != $generation || $slot->{settled} || $pool->{failed};
    my $closing = _stop_transfer($pool, $slot);
    $self->_finish_package_attempt($pool, $slot, $slot->{tx}) unless $closing;
  });
}

sub _fill_package_pool {
  my ($self, $pool) = @_;
  return if $pool->{failed};
  my $plan = $pool->{plan};
  while (@{$pool->{active}} < $pool->{limit} && !$pool->{eof} && !$pool->{failed}) {
    my $line = <$plan>;
    unless (defined $line) {
      $pool->{eof} = 1;
      last;
    }
    my ($path, $entry, $size) = @{ decode_json($line) };
    my $spec = $pool->{describe}->($path, $entry);
    my $prepared = eval { $self->_prepare_mirror_fetch($spec->{url}, $spec->{destination}, %$spec) };
    if (my $error = $@) {
      $self->_fail_package_pool($pool, $error);
      return;
    }
    if (exists $prepared->{result}) {
      $self->_note_missing_package($spec, $prepared->{result});
      my $progress = $self->mirror_progress;
      $progress->package_done($size, $prepared->{result}) if $progress;
      next;
    }
    my $slot = {
      spec => $spec, prepared => $prepared, plan_size => $size, timeouts => 0, retries => 0,
      received => 0, settled => 0, remote_path => URI->new($spec->{url})->path,
      timeout => $self->_download_idle_timeout,
    };
    push @{$pool->{active}}, $slot;
    $self->_start_package_attempt($pool, $slot);
  }
  $self->_stop_package_pool($pool) if !$pool->{starting} && !$pool->{failed} && $pool->{eof} && !@{$pool->{active}};
}

sub _note_missing_package {
  my ($self, $spec, $available) = @_;
  $self->app->logger->warning($spec->{missing_message}) if !$available && $spec->{missing_message};
}

sub _start_package_attempt {
  my ($self, $pool, $slot) = @_;
  return if $pool->{failed};
  my $cancel = $self->_caught_cancel;
  if ($cancel) {
    $self->_fail_package_pool($pool, $cancel);
    return;
  }
  my $prepared = $slot->{prepared};
  my $progress = $self->mirror_progress;
  my $expected = $prepared->{entry} ? $prepared->{entry}{size} : undef;
  $progress->begin_file($slot->{remote_path}, _known_file_size($expected)) if $progress;
  my $dest = "$prepared->{temp}";
  open my $fh, '>', $dest or do {
    $self->_fail_package_pool($pool, "Cannot open $dest: $!");
    return;
  };
  binmode $fh;
  $slot->{fh} = $fh;
  $slot->{received} = 0;
  $slot->{timed_out} = 0;
  $slot->{failure} = undef;
  $slot->{stop_scheduled} = 0;
  my $generation = ++$slot->{generation};
  my $tx = $pool->{ua}->build_tx(GET => $prepared->{url});
  $tx->{repositorio_slot} = $slot;
  $tx->{repositorio_generation} = $generation;
  $slot->{tx} = $tx;
  $self->_arm_idle_timer($pool, $slot);
  $pool->{ua}->start($tx => sub {
    my (undef, $finished) = @_;
    return if $slot->{generation} != $generation;
    $self->_finish_package_attempt($pool, $slot, $finished);
  });
}

sub _arm_idle_timer {
  my ($self, $pool, $slot) = @_;
  Mojo::IOLoop->remove($slot->{timer}) if defined $slot->{timer};
  my $generation = $slot->{generation};
  $slot->{timer} = Mojo::IOLoop->timer($slot->{timeout} => sub {
    return if $slot->{generation} != $generation || $slot->{settled} || $pool->{failed};
    $slot->{timed_out} = 1;
    my $closing = _stop_transfer($pool, $slot);
    $self->_finish_package_attempt($pool, $slot, $slot->{tx}) unless $closing;
  });
}

sub _stop_transfer {
  my ($pool, $slot) = @_;
  my $ua = $pool->{ua} or return 0;
  my $closing = 0;
  for my $id (keys %{$ua->{connections} // {}}) {
    my $current = $ua->{connections}{$id};
    my $owner = $current ? _transaction_slot($current->{tx}) : undef;
    next unless $owner && "$owner" eq "$slot";
    my $stream = Mojo::IOLoop->stream($id);
    if ($stream) {
      $stream->close;
      $closing = 1;
    }
    else {
      delete $ua->{connections}{$id};
      Mojo::IOLoop->remove($id);
    }
  }
  return $closing;
}

sub _finish_package_attempt {
  my ($self, $pool, $slot, $tx) = @_;
  return if $slot->{settled} || $pool->{failed};
  $slot->{settled} = 1;
  Mojo::IOLoop->remove($slot->{timer}) if defined $slot->{timer};
  close delete $slot->{fh} if $slot->{fh};

  my $prepared = $slot->{prepared};
  my $dest = "$prepared->{temp}";
  if ($slot->{failure}) {
    unlink $dest;
    $self->_fail_package_pool($pool, $slot->{failure});
    return;
  }
  my $idle = $slot->{timed_out} || _idle_timeout_error($tx, $slot->{received});
  if ($idle) {
    unlink $dest or confess "Cannot remove incomplete download $dest: $!";
    my $error = Rex::Repositorio::Repository::DownloadTimeout->new(
      $slot->{remote_path}, $slot->{timeout}, ++$slot->{timeouts}
    );
    if ($slot->{timeouts} >= DOWNLOAD_TIMEOUT_ATTEMPTS) {
      $self->_fail_package_pool($pool, $error);
      return;
    }
    $self->app->logger->error($error->message . ' Erneuter Verbindungsaufbau.');
    $slot->{settled} = 0;
    $self->_start_package_attempt($pool, $slot);
    return;
  }

  my $response = $tx ? $tx->res : undef;
  my $code = $response ? ($response->code // 0) : 0;
  my $length = $response ? $response->headers->content_length : undef;
  my $expected = $prepared->{entry} ? _known_file_size($prepared->{entry}{size}) : undef;
  my $incomplete = (defined $length && $slot->{received} != $length)
    || (defined $expected && $slot->{received} != $expected);
  my $failed = !$response || $tx->error || !$response->is_success || $incomplete;
  if ($failed) {
    unlink $dest;
    if ($prepared->{missing_ok} && $code == 404) {
      $self->_complete_package_slot($pool, $slot, 0);
      return;
    }
    my $status = $code ? "$code " . ($tx->res->message // '') : (($tx && $tx->error && $tx->error->{message}) // 'failed');
    $self->app->logger->error("_download_binary_file: $prepared->{url} failed with status: $status");
    $slot->{retries}++;
    my $max = $self->app->config->{DownloadRetryCount} // 3;
    if ($slot->{retries} <= $max) {
      $self->app->logger->error("_download_binary_file: $prepared->{url} retrying");
      $slot->{settled} = 0;
      $self->_start_package_attempt($pool, $slot);
      return;
    }
    if ($self->app->config->{DownloadSkip404} && $code == 404) {
      $self->app->logger->error(
        "_download_binary_file: $prepared->{url} failed with status: $status. Ignoring due to config option DownloadSkip404."
      );
      $self->_complete_package_slot($pool, $slot, 0);
      return;
    }
    $self->_fail_package_pool($pool, "_download_binary_file: $prepared->{url} failed and exhausted all retries.");
    return;
  }

  $self->app->logger->notice("Downloaded new file: $prepared->{url}");
  my $available = eval { $self->_finish_mirror_fetch($prepared) };
  if (my $error = $@) {
    $self->_fail_package_pool($pool, $error);
    return;
  }
  $self->_complete_package_slot($pool, $slot, $available);
}

sub _idle_timeout_error {
  my ($tx, $received) = @_;
  return 0 if $received;
  return 0 unless $tx && $tx->error;
  return ($tx->error->{message} // '') =~ /timeout/i;
}

sub _complete_package_slot {
  my ($self, $pool, $slot, $available) = @_;
  $self->_note_missing_package($slot->{spec}, $available);
  my $progress = $self->mirror_progress;
  $progress->package_done($slot->{plan_size}, $available) if $progress;
  $pool->{active} = [grep { $_ != $slot } @{$pool->{active}}];
  return if $pool->{starting};
  $self->_fill_package_pool($pool);
  $self->_stop_package_pool($pool) if $pool->{eof} && !@{$pool->{active}};
}

sub _fail_package_pool {
  my ($self, $pool, $error) = @_;
  return if $pool->{failed};
  $pool->{failed} = $error;
  for my $slot (@{$pool->{active}}) {
    next if $slot->{settled};
    $slot->{settled} = 1;
    Mojo::IOLoop->remove($slot->{timer}) if defined $slot->{timer};
    close delete $slot->{fh} if $slot->{fh};
    unlink "$slot->{prepared}{temp}";
    _stop_transfer($pool, $slot);
  }
  $self->_stop_package_pool($pool);
}

sub _stop_package_pool {
  my ($self, $pool) = @_;
  Mojo::IOLoop->stop if Mojo::IOLoop->is_running;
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
  my $prepared = $self->_prepare_mirror_fetch($url, $destination, %option);
  return $prepared->{result} if exists $prepared->{result};
  $self->_download_binary_file(
    url => $url, dest => "$prepared->{temp}", force => 1, missing_ok => $prepared->{missing_ok},
    expected_size => $prepared->{entry} ? $prepared->{entry}{size} : undef,
  );
  return $self->_finish_mirror_fetch($prepared);
}

sub _prepare_mirror_fetch {
  my ($self, $url, $destination, %option) = @_;
  $self->_check_mirror_cancel;
  my $entry = $option{entry};
  my $format = $option{format} // 'Repository';
  my $replacements = $option{replacements};
  if ($replacements && exists $replacements->{$destination}) {
    confess "Conflicting $format checksums for $url"
      unless $self->_mirror_file_matches("$replacements->{$destination}", $entry);
    return {result => 1};
  }
  return {result => 1} if $option{reuse} && $self->_mirror_file_matches($destination, $entry);

  my $directory = dirname($destination);
  make_path($directory);
  my $temp = File::Temp->new(TEMPLATE => '.download-XXXXXX', DIR => $directory);
  close $temp or confess "Cannot close $temp: $!";
  return {
    url => $url, destination => $destination, entry => $entry, format => $format,
    replacements => $replacements, missing_ok => ($option{missing_ok} // 0), temp => $temp,
  };
}

sub _finish_mirror_fetch {
  my ($self, $prepared) = @_;
  my $temp = $prepared->{temp};
  my $progress = $self->mirror_progress;
  my $remote_path = URI->new($prepared->{url})->path;
  unless (-f "$temp") {
    $progress->finish_file($remote_path) if $progress;
    return 0 if $prepared->{missing_ok};
    confess "Required $prepared->{format} file was not downloaded: $prepared->{url}";
  }
  if ($prepared->{entry} && !$self->_mirror_file_matches("$temp", $prepared->{entry})) {
    confess "$prepared->{format} checksum or size mismatch for $prepared->{url}";
  }
  if ($prepared->{replacements} && -f $prepared->{destination}) {
    $prepared->{replacements}{$prepared->{destination}} = $temp;
  }
  else {
    $self->_publish_mirror_file("$temp", $prepared->{destination});
  }
  $progress->finish_file($remote_path) if $progress;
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

sub _run_command_in_dir {
  my ( $self, %opts ) = @_;
  my $cmd = $opts{cmd};
  local $SIG{CHLD} = 'DEFAULT';
  my $pid = fork;
  confess "Cannot fork command: $!" unless defined $pid;
  unless ($pid) {
    chdir $opts{dir} or _exit(126);
    if ( defined $opts{stdout_file} ) {
      open STDOUT, '>', $opts{stdout_file} or _exit(126);
    }
    exec { $cmd->[0] } @{$cmd} or _exit(127);
  }
  waitpid( $pid, 0 );
  return $?;
}

sub _run_gpg_sign {
  my ( $self, %opts ) = @_;
  my $gpg = $ENV{REPOSITORIO_GPG} || 'gpg';
  pipe( my $r, my $w ) or confess "Cannot create GPG passphrase pipe: $!";
  my $flags = fcntl( $r, F_GETFD, 0 );
  confess "Cannot inspect GPG pipe flags: $!" unless defined $flags;
  fcntl( $r, F_SETFD, $flags & ~FD_CLOEXEC )
    or confess "Cannot clear close-on-exec on GPG pipe: $!";

  local $SIG{CHLD} = 'DEFAULT';
  my $pid = fork;
  unless ( defined $pid ) {
    close $r;
    close $w;
    confess "Cannot fork gpg: $!";
  }
  unless ($pid) {
    close $w;
    chdir $opts{dir} or _exit(126);
    exec { $gpg } $gpg, '--batch', '--yes', '--pinentry-mode', 'loopback',
      '--passphrase-fd', fileno($r), @{ $opts{args} }
      or _exit(127);
  }

  close $r;
  binmode $w;
  {
    local $SIG{PIPE} = 'IGNORE';
    my $secret_ref = $opts{passphrase_ref};
    my $secret = ref($secret_ref) eq 'SCALAR' ? $$secret_ref : $opts{passphrase};
    print {$w} $secret if defined $secret;
  }
  close $w;
  waitpid( $pid, 0 );
  croak "Error running gpg sign" if $? != 0;
}

sub _run_gpg_export {
  my ( $self, $dir, $key, $pub_file ) = @_;
  my $gpg = $ENV{REPOSITORIO_GPG} || 'gpg';
  my $rc  = $self->_run_command_in_dir(
    dir => $dir,
    cmd => [ $gpg, '-a', '--yes', '--output', $pub_file, '--export', $key ],
  );
  croak "Error running gpg export" if $rc != 0;
}

sub update_errata {
  my ($self) = @_;
  return Rex::Repositorio::Errata::update($self);
}

1;
