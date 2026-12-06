package Rex::Repositorio::Repository::DownloadTimeout;

use strict;
use warnings;
use overload '""' => sub { $_[0]->message . "\n" }, fallback => 1;

# VERSION

sub new {
  my ($class, $path, $seconds, $attempts) = @_;
  return bless {path => $path, seconds => $seconds, attempts => $attempts}, $class;
}

sub message {
  my ($self) = @_;
  my $duration = $self->{seconds} == 1 ? 'eine Sekunde' : "$self->{seconds} Sekunden";
  my $attempts = $self->{attempts} == 1 ? 'beim ersten Versuch' : "bei $self->{attempts} Versuchen jeweils";
  return "Download-Timeout bei $self->{path}. Der Mirror hat $attempts $duration lang keine Daten gesendet.";
}

1;
