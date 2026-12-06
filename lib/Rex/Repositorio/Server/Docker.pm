#
# (c) Jan Gehring <jan.gehring@gmail.com>
#
# vim: set ts=2 sw=2 tw=0:
# vim: set expandtab:
#

package Rex::Repositorio::Server::Docker;

use Mojo::Base 'Mojolicious';
use Mojo::Asset::File;
use Mojo::Util qw(b64_decode secure_compare);
use Rex::Repositorio;
use Rex::Repositorio::Server::Docker::Store;

# VERSION

sub _positive_int {
  my ( $value, $default ) = @_;
  return $default unless defined $value && !ref($value) && $value =~ /\A[1-9][0-9]*\z/;
  return 0 + $value;
}

sub _authorized {
  my ( $req, $credentials ) = @_;
  return 1 unless defined $credentials;
  my $auth = $req->headers->authorization // '';
  return $auth =~ /\ABasic ([A-Za-z0-9+\/=]+)\z/i && secure_compare( b64_decode($1), $credentials );
}

sub startup {
  my ($self) = @_;
  $self->plugin('Rex::Repositorio::Server::Helper::Common');

  my $controller = $self->build_controller;
  my %config = ( TagStyle => 'TopDir', %{ $controller->config } );
  my $repo = $controller->repo;
  my $dir = Rex::Repositorio->new( config => \%config )->get_repo_dir( repo => $repo->{name} );
  my $store = Rex::Repositorio::Server::Docker::Store->new( root => "$dir/oci" );
  $self->helper( registry_store => sub { $store } );

  my ( $user, $password_file ) = @{$repo}{qw(auth_user auth_password_file)};
  my $credentials;
  if ( defined $user || defined $password_file ) {
    die "Set both auth_user and auth_password_file for $repo->{name}\n"
      unless defined $user && length $user && $user !~ /[:\r\n]/
      && defined $password_file && length $password_file;
    open my $secret, '<:raw', $password_file or die "Cannot read registry password file: $!\n";
    my $password = <$secret>;
    die "Registry password file must contain one non-empty line\n"
      unless defined $password && !defined <$secret>;
    $password =~ s/\r?\n\z//;
    die "Registry password file must contain one non-empty line\n" unless length $password;
    $credentials = "$user:$password";
  }

  my $manifest_limit = 4 * 1024 * 1024;
  my $unauth_limit   = 64 * 1024;
  my $blob_limit     = _positive_int(
    $ENV{REPOSITORIO_REGISTRY_MAX_UPLOAD_SIZE} // $config{RegistryMaxUploadSize},
    10 * 1024 * 1024 * 1024,
  );
  $self->max_request_size($manifest_limit);

  $self->hook(after_build_tx => sub {
    my ($tx) = @_;
    $tx->req->max_message_size($manifest_limit);
    $tx->req->content->on(body => sub {
      my ($content) = @_;
      my $req = $tx->req;
      my $is_blob = $req->method =~ /\A(?:POST|PATCH|PUT)\z/
        && $req->url->path->to_string =~ m{\A/v2/.+/blobs/uploads(?:/[^/]+)?/?\z};
      my $limit = !$is_blob
        ? $manifest_limit
        : _authorized( $req, $credentials ) ? $blob_limit : $unauth_limit;
      if ( $is_blob && $limit > $manifest_limit ) {
        $content->asset( Mojo::Asset::File->new( cleanup => 1 ) );
      }
      $req->max_message_size($limit);
      my $cl = $req->headers->content_length;
      if ( defined $cl && $cl =~ /\A\d+\z/ && $cl > $limit ) {
        $content->skip_body(1);
        $req->error({ message => 'Maximum message size exceeded', code => 413 });
        return;
      }
      my $received = 0;
      $content->on(read => sub {
        my ($c, $chunk) = @_;
        $received += length($chunk);
        if ( $received > $limit ) {
          $c->skip_body(1);
          $req->error({ message => 'Maximum message size exceeded', code => 413 });
        }
      });
    });
  });

  $self->hook(before_dispatch => sub {
    my ($c) = @_;
    my $req = $c->req;
    if ( my $err = $req->error ) {
      my $headers = $c->res->headers;
      if ( $req->url->path->to_string =~ m{\A/v2(?:/|\z)} ) {
        $headers->header( 'Docker-Distribution-Api-Version' => 'registry/2.0' );
        if ( defined $credentials && !_authorized( $req, $credentials ) ) {
          $headers->www_authenticate('Basic realm="Repositorio Registry"');
          return $c->render( status => 401, json => { errors => [
            { code => 'UNAUTHORIZED', message => 'Authentication required' },
          ] } );
        }
      }
      my $status = $req->is_limit_exceeded || ( $err->{code} // 0 ) == 413 ? 413 : 400;
      return $c->render( status => $status, json => { errors => [
        { code => $status == 413 ? 'SIZE_INVALID' : 'UNKNOWN', message => $err->{message} // 'Bad request' },
      ] } );
    }
  });

  my $routes = $self->routes;
  $routes->get('/')->to( cb => sub { shift->render( json => { ok => 1 } ) } );
  my $v2 = $routes->under('/v2')->to( cb => sub {
    my ($c) = @_;
    my $headers = $c->res->headers;
    $headers->header( 'Docker-Distribution-Api-Version' => 'registry/2.0' );
    return 1 if _authorized( $c->req, $credentials );
    $headers->www_authenticate('Basic realm="Repositorio Registry"');
    $c->render( status => 401, json => { errors => [
      { code => 'UNAUTHORIZED', message => 'Authentication required' },
    ] } );
    return 0;
  } );
  $v2->get('/')->to( cb => sub { shift->render( json => {} ) } );
  $v2->any('/*resource')->to('registry#dispatch');
}

1;
