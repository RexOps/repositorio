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
  delete $self->{announced_file};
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
  $self->{file} = { path => $path, receivedBytes => 0, totalBytes => $size };
  $self->{package_size} = $self->{phase} eq 'packages' ? $size : undef;
  unless ($self->{announced_file}) {
    $self->{announced_file} = 1;
    return $self->flush;
  }
  $self->_publish;
}

sub receive {
  my ($self, $bytes, $http_length) = @_;
  my $file = $self->{file};
  $file->{totalBytes} //= $http_length;
  $file->{receivedBytes} += $bytes;
  $self->{transferred_bytes} += $bytes;
  $self->_publish;
}

sub finish_file {
  my ($self) = @_;
  delete $self->{file};
  delete $self->{package_size};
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
  if (defined $remaining && defined $self->{package_size} && $self->{file}) {
    my $received = $self->{file}->{receivedBytes};
    $remaining -= $received < $self->{package_size} ? $received : $self->{package_size};
  }
  $self->{save}->({
    phase => $self->{phase},
    transferredBytes => $self->{transferred_bytes},
    remainingPackageBytes => $remaining,
    totalPackageBytes => $self->{total_packages},
    file => $self->{file},
  });
}

1;
