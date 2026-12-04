#
# (c) Jan Gehring <jan.gehring@gmail.com>
#
# vim: set ts=2 sw=2 tw=0:
# vim: set expandtab:
#

package Rex::Repositorio::Server::Docker;

use Mojo::Base 'Mojolicious';
use Mojo::Util qw(b64_decode secure_compare);
use Rex::Repositorio;
use Rex::Repositorio::Server::Docker::Store;

# VERSION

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

  my $routes = $self->routes;
  $routes->get('/')->to( cb => sub { shift->render( json => { ok => 1 } ) } );
  my $v2 = $routes->under('/v2')->to( cb => sub {
    my ($c) = @_;
    my $headers = $c->res->headers;
    $headers->header( 'Docker-Distribution-Api-Version' => 'registry/2.0' );
    return 1 unless defined $credentials;
    my $auth = $c->req->headers->authorization // '';
    return 1 if $auth =~ /\ABasic ([A-Za-z0-9+\/=]+)\z/i && secure_compare( b64_decode($1), $credentials );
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
