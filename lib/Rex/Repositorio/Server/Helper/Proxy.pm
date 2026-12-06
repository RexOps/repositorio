use strict;

package Rex::Repositorio::Server::Helper::Proxy;

use base 'Mojolicious::Plugin';

# VERSION

sub register {
  my ( $self, $app ) = @_;

  $app->helper(
    proxy_to => sub {
      my $c       = shift;
      my $url     = Mojo::URL->new(shift);
      my $cb      = shift || sub { };
      my $filter  = shift;
      my $headers = shift || {};
      my %args    = @_;
      my $repo    = delete $args{repo} || $c->repo;

      if ( lc( $repo->{proxy} // 'false' ) !~ /\A(?:true|on)\z/ ) {
        $c->app->log->debug("No proxy support for this repository.");
        $c->render( text => 'no proxy support', status => 500 );
        return;
      }

      $c->inactivity_timeout(900);

      my $ua = $c->ua;
      $ua->max_redirects(5);
      $ua->proxy->detect;

      if ( $repo->{ca} ) {
        $ua->ca( $repo->{ca} );
      }
      if ( $repo->{key} ) {
        $ua->key( $repo->{key} );
      }
      if ( $repo->{cert} ) {
        $ua->cert( $repo->{cert} );
      }

      $url->query( $c->req->params ) if ( $args{with_query_params} );

      if ( Mojo::IOLoop->is_running ) {
        $c->render_later;
        $ua->get(
          $url, $headers,
          sub {
            my ( $self, $tx ) = @_;
            _proxy_tx( $c, $tx, $cb, $filter );
          }
        );
      }
      else {
        my $tx = $ua->get( $url, $headers );
        _proxy_tx( $c, $tx, $cb, $filter );
      }
    }
  );
}

sub _proxy_tx {
  my ( $self, $tx, $cb, $filter ) = @_;
  if ( !$tx->error ) {
    if ( ref $filter eq "CODE" ) {
      $filter->( $self, $tx );
    }

    $self->tx->res( $tx->res );
    $self->rendered;
    $cb->( $self, $tx );
  }
  else {
    my $error = $tx->error;
    $self->tx->res->headers->add( 'X-Remote-Status',
      $error->{code} . ': ' . $error->{message} );
    $self->app->log->error( "Error during proxy request: ("
        . $error->{code} . ") "
        . $error->{message}
        . " [url: "
        . $self->redact_url( $tx->req->url )
        . "]" );
    $self->render( status => 500, text => 'Failed to fetch data from backend' );
  }
}

1;
