#
# (c) Jan Gehring <jan.gehring@gmail.com>
#
# vim: set ts=2 sw=2 tw=0:
# vim: set expandtab:

package Rex::Repositorio::Server::Helper::Common;

use strict;
use warnings;

# VERSION

use Mojo::Base 'Mojolicious::Plugin';
use Mojo::Parameters;
use Mojo::URL;
use Params::Validate qw(:all);
use File::Spec;
use JSON::XS;

sub redact_url {
  my ($raw) = @_;
  return '' unless defined $raw && length $raw;
  my $url = ref($raw) && eval { $raw->isa('Mojo::URL') } ? $raw->clone : Mojo::URL->new($raw);
  $url->userinfo(undef);
  $url->query(Mojo::Parameters->new);
  $url->fragment(undef);
  return $url->to_string;
}

sub register {
  my ( $self, $app ) = @_;

  $app->helper(
    redact_url => sub {
      my ( $c, $raw ) = @_;
      return redact_url($raw);
    },
  );

  $app->helper(
    config => sub {
      my $config = decode_json( $ENV{REPO_CONFIG} // '{}' );
      return $config;
    },
  );

  $app->helper(
    repo => sub {
      my $self = shift;
      return {} unless defined $ENV{REPO_NAME};
      return {
        %{ $self->config->{Repository}->{ $ENV{REPO_NAME} } },
        name => $ENV{REPO_NAME}
      };
    },
  );

  $app->helper(
    get_repo_dir => sub {
      my $self   = shift;
      my %option = validate(
        @_,
        {
          repo => {
            type => SCALAR
          }
        }
      );

      return File::Spec->rel2abs( $self->config->{RepositoryRoot}
          . "/head/"
          . $self->config->{Repository}->{ $option{repo} }->{local} );
    },
  );
}

1;
