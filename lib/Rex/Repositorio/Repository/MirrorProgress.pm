package Rex::Repositorio::Repository::MirrorProgress;

use strict;
use warnings;
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);

# VERSION

sub new {
  my ($class, $save) = @_;
  my $self = bless {
    save => $save,
    next_update => 0,
    phase => 'metadata',
    transferred_bytes => 0,
    unknown_packages => 0,
  }, $class;
  $self->flush;
  return $self;
}

sub phase {
  my ($self, $phase) = @_;
  return if $self->{phase} eq $phase;
  $self->{phase} = $phase;
  $self->flush;
}

sub plan_packages {
  my ($self, $bytes, $unknown) = @_;
  $self->{remaining_packages} = $bytes;
  $self->{total_packages} = $unknown ? undef : $bytes;
  $self->{unknown_packages} = $unknown;
  $self->phase('packages');
}

sub package_done {
  my ($self, $size, $available) = @_;
  if (defined $size) {
    $self->{remaining_packages} -= $size;
    $self->{total_packages} -= $size if !$available && defined $self->{total_packages};
  }
  else {
    --$self->{unknown_packages};
  }
  $self->_publish;
}

sub begin_file {
  my ($self, $path, $size) = @_;
  my $files = $self->{files} //= {};
  push @{$self->{file_order}}, $path unless $files->{$path};
  $files->{$path} = {
    path => $path, receivedBytes => 0, totalBytes => $size,
    packageBytes => $self->{phase} eq 'packages' ? $size : undef,
  };
  $self->flush;
}

sub receive {
  my ($self, $path, $bytes, $http_length) = @_;
  my $file = $self->{files}{$path} or return;
  $file->{totalBytes} //= $http_length;
  $file->{receivedBytes} += $bytes;
  $self->{transferred_bytes} += $bytes;
  $self->_publish;
}

sub finish_file {
  my ($self, $path) = @_;
  return unless $self->{files} && $self->{files}{$path};
  delete $self->{files}{$path};
  $self->{file_order} = [grep { $_ ne $path } @{$self->{file_order}}];
}

sub flush {
  my ($self) = @_;
  $self->{next_update} = 0;
  $self->_publish;
}

sub _publish {
  my ($self) = @_;
  my $now = clock_gettime(CLOCK_MONOTONIC);
  return if $now < $self->{next_update};
  $self->{next_update} = $now + 1;

  my $remaining = $self->{unknown_packages} ? undef : $self->{remaining_packages};
  my @files = map { $self->{files}{$_} } @{$self->{file_order} // []};
  if (defined $remaining) {
    for my $file (@files) {
      next unless defined $file->{packageBytes};
      my $received = $file->{receivedBytes};
      $remaining -= $received < $file->{packageBytes} ? $received : $file->{packageBytes};
    }
  }
  $self->{save}->({
    phase => $self->{phase},
    transferredBytes => $self->{transferred_bytes},
    remainingPackageBytes => $remaining,
    totalPackageBytes => $self->{total_packages},
    files => [map { {path => $_->{path}, receivedBytes => $_->{receivedBytes}, totalBytes => $_->{totalBytes}} } @files],
  });
}

1;
