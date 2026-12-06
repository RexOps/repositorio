#
# (c) Jan Gehring <jan.gehring@gmail.com>
#
# vim: set ts=2 sw=2 tw=0:
# vim: set expandtab:

package Rex::Repositorio::Server::Yum;

use Mojo::Base 'Mojolicious';
use Data::Dumper;
use JSON::XS;
use File::Spec;
use Params::Validate qw(:all);
use File::Basename 'dirname';
use File::Spec::Functions 'catdir';
use Mojo::Home;
use Rex::Repositorio::Database;

# VERSION

# This method will run once at server start
sub startup {
  my $self = shift;

  $self->plugin("Rex::Repositorio::Server::Helper::Common");
  $self->plugin("Rex::Repositorio::Server::Helper::Proxy");

  $self->log(
    Mojo::Log->new(
      level => 'debug',
    )
  );

  $self->plugin("Rex::Repositorio::Server::Helper::RenderFile");

  my $r = $self->routes;
  my $database = defined Rex::Repositorio::Database->connection_dsn($self->config);
  if ($database || length($ENV{REPOSITORIO_ADMIN_TOKEN} // '')) {
    my $admin = $r->under('/_repositorio/admin')->to(cb => sub {
      shift->res->headers->cache_control('no-store');
      return 1;
    });
    $admin->get('/repositories')->to('admin#repositories');
    if ($database) {
      $admin->post('/session')->to('admin#login');
      $admin->delete('/session')->to('admin#logout');
      $admin->get('/tokens')->to('admin#list_tokens');
      $admin->post('/tokens')->to('admin#create_token');
      $admin->delete('/tokens/:id')->to('admin#revoke_token');
      $admin->post('/mirrors')->to('manage#add_mirror');
      $admin->put('/mirrors/download')->to('manage#update_mirror_download');
      $admin->get('/operations')->to('manage#operations');
      $admin->get('/operations/:id')->to('manage#operation_details');
      $admin->post('/operations')->to('manage#start_operation');
      $admin->post('/operations/control')->to('manage#control_operation');
      $admin->get('/registry')->to('manage#registry');
      $admin->delete('/registry/tag')->to('manage#delete_registry_tag');
      $admin->get('/security')->to('manage#security');
      $admin->get('/security/catalog')->to('manage#security_catalog');
      $admin->post('/security/catalog')->to('manage#refresh_security_catalog');
      $admin->put('/security/source')->to('manage#update_security_source');
      $admin->get('/infrastructure')->to('infrastructure#overview');
      $admin->post('/infrastructure/nodes')->to('infrastructure#save_node');
      $admin->put('/infrastructure/nodes/:id')->to('infrastructure#save_node');
      $admin->delete('/infrastructure/nodes/:id')->to('infrastructure#delete_node');
      $admin->put('/infrastructure/nodes/:id/position')->to('infrastructure#save_position');
      $admin->post('/infrastructure/links')->to('infrastructure#save_link');
      $admin->put('/infrastructure/links/:id')->to('infrastructure#save_link');
      $admin->delete('/infrastructure/links/:id')->to('infrastructure#delete_link');
      $admin->post('/infrastructure/imports')->to('infrastructure#upload');
      $admin->get('/infrastructure/imports/:id')->to('infrastructure#import_details');
      $admin->post('/infrastructure/imports/:id/rescan')->to('infrastructure#rescan');
    }
  }
  $r->get('/')->to('file#index');
  $r->get('/:tag')->to('file#index');
  $r->get('/:tag/:repo/errata')->to('errata#query');
  $r->get('/*repository_path')->to('file#serve');

  # Switch to installable home directory
  $self->home( Mojo::Home->new( catdir( dirname(__FILE__), 'Yum' ) ) );

  # Switch to installable "public" directory
  $self->static->paths->[0] = $self->home->child('public')->to_string;

  # Switch to installable "templates" directory
  $self->renderer->paths->[0] = $self->home->child('templates')->to_string;
}

1;
