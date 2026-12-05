package Rex::Repositorio::Errata::Version;

use strict;
use warnings;
use Exporter 'import';

# VERSION

our @EXPORT_OK = qw(compare_versions valid_version);

sub valid_version {
  my ($version) = @_;
  return defined $version && !ref $version && length($version) <= 256
    && $version =~ /\A(?:[0-9]+:[A-Za-z0-9+._~^][A-Za-z0-9+._~^:-]*|[A-Za-z0-9+._~^][A-Za-z0-9+._~^-]*)\z/;
}

sub compare_versions {
  my ($type, $left, $right) = @_;
  return 0 if $left eq $right;
  my ($left_epoch, $left_version, $left_release) = _parts($left);
  my ($right_epoch, $right_version, $right_release) = _parts($right);
  my $epoch_order = _numeric($left_epoch, $right_epoch);
  return $epoch_order if $epoch_order;

  if ($type eq 'Apt') {
    return _deb_part($left_version, $right_version)
      || _deb_part($left_release || '0', $right_release || '0');
  }
  return _rpm_part($left_version, $right_version) || _rpm_part($left_release, $right_release);
}

sub _parts {
  my ($version) = @_;
  my $epoch = $version =~ s/\A([0-9]+):// ? $1 : '0';
  my $release = $version =~ s/-([^-]*)\z// ? $1 : '';
  return ($epoch, $version, $release);
}

sub _numeric {
  my ($left, $right) = @_;
  $left =~ s/\A0+//;
  $right =~ s/\A0+//;
  return (length($left) <=> length($right)) || ($left cmp $right);
}

sub _deb_order {
  my ($char) = @_;
  return -1 if $char eq '~';
  return 0 if $char eq '' || $char =~ /[0-9]/;
  return ord($char) if $char =~ /[A-Za-z]/;
  return ord($char) + 256;
}

sub _deb_part {
  my ($left, $right) = @_;
  while (length $left || length $right) {
    # Dpkg alternates between its non-digit ordering and numeric runs.
    while ($left =~ /\A[^0-9]/ || $right =~ /\A[^0-9]/) {
      my $order = _deb_order(substr($left, 0, 1)) <=> _deb_order(substr($right, 0, 1));
      return $order if $order;
      substr($left, 0, 1, '');
      substr($right, 0, 1, '');
    }
    $left =~ s/\A([0-9]*)//;
    my $left_digits = $1;
    $right =~ s/\A([0-9]*)//;
    my $order = _numeric($left_digits, $1);
    return $order if $order;
  }
  return 0;
}

sub _rpm_part {
  my ($left, $right) = @_;
  my @left = $left =~ /([0-9]+|[A-Za-z]+|[~^])/g;
  my @right = $right =~ /([0-9]+|[A-Za-z]+|[~^])/g;
  while (@left || @right) {
    my $a = shift(@left) // '';
    my $b = shift(@right) // '';
    next if $a eq $b;
    # A tilde precedes everything. A caret follows the base version,
    # and precedes its next ordinary version segment.
    return $a eq '~' ? -1 : 1 if $a eq '~' || $b eq '~';
    return length($a) <=> length($b) unless length($a) && length($b);
    return $a eq '^' ? -1 : 1 if $a eq '^' || $b eq '^';
    my $a_numeric = $a =~ /\A[0-9]/;
    my $b_numeric = $b =~ /\A[0-9]/;
    return $a_numeric ? 1 : -1 if $a_numeric != $b_numeric;
    my $order = $a_numeric ? _numeric($a, $b) : $a cmp $b;
    return $order if $order;
  }
  return 0;
}

1;
