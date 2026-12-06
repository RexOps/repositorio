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
use Rex::Repositorio::SBOM;

# VERSION

sub _positive_int {
  my ($value, $default) = @_;
  return $default unless defined $value && !ref($value) && $value =~ /\A[1-9][0-9]*\z/;
  return 0 + $value;
}

# This method will run once at server start
sub startup {
  my $self = shift;

  $self->plugin("Rex::Repositorio::Server::Helper::Common");
  $self->plugin("Rex::Repositorio::Server::Helper::Proxy");

  $self->log(
    Mojo::Log->new(
      level => $ENV{MOJO_LOG_LEVEL} || 'info',
    )
  );

  $self->plugin("Rex::Repositorio::Server::Helper::RenderFile");

  my $default_limit = _positive_int(
    $ENV{REPOSITORIO_MAX_REQUEST_SIZE} // $self->config->{MaxRequestSize},
    1024 * 1024,
  );
  my $sbom_limit = _positive_int(
    $ENV{REPOSITORIO_MAX_SBOM_UPLOAD_SIZE} // $self->config->{MaxSbomUploadSize},
    Rex::Repositorio::SBOM::MAX_UPLOAD,
  );
  $self->max_request_size($default_limit);

  $self->hook(after_build_tx => sub {
    my ($tx) = @_;
    $tx->req->max_message_size($default_limit);
    $tx->req->content->on(body => sub {
      my ($content) = @_;
      my $req = $tx->req;
      my $limit = ($req->method eq 'POST' && $req->url->path->to_string eq '/_repositorio/admin/infrastructure/imports')
        ? $sbom_limit : $default_limit;
      $req->max_message_size($limit);
      my $cl = $req->headers->content_length;
      if (defined $cl && $cl =~ /\A\d+\z/ && $cl > $limit) {
        $content->skip_body(1);
        $req->error({message => 'Maximum message size exceeded', code => 413});
        return;
      }
      my $received = 0;
      $content->on(read => sub {
        my ($c, $chunk) = @_;
        $received += length($chunk);
        if ($received > $limit) {
          $c->skip_body(1);
          $req->error({message => 'Maximum message size exceeded', code => 413});
        }
      });
    });
  });

  $self->hook(before_dispatch => sub {
    my ($c) = @_;
    my $req = $c->req;
    if (my $err = $req->error) {
      my $status = $req->is_limit_exceeded || ($err->{code} // 0) == 413 ? 413 : 400;
      my $message = $status == 413 ? 'Request entity too large' : ($err->{message} // 'Bad request');
      if ($req->url->path->to_string =~ m{\A/_repositorio/admin(?:/|\z)}) {
        $c->res->headers->cache_control('no-store');
        $c->render(status => $status, json => {error => $message});
      }
      else {
        $c->render(status => $status, text => $message);
      }
    }
  });

  my $r = $self->routes;
  my $database = defined Rex::Repositorio::Database->connection_dsn($self->config);
  if ($database || length($ENV{REPOSITORIO_ADMIN_TOKEN} // '')) {
    my $admin = $r->under('/_repositorio/admin')->to(cb => sub {
      shift->res->headers->cache_control('no-store');
      return 1;
    });
    if ($database) {
      # Session endpoints: login is public (rate-limited); logout revokes any matching opaque session.
      $admin->post('/session')->to('admin#login');
      $admin->delete('/session')->to('admin#logout');
    }

    my $inventory_auth = $admin->under('/repositories')->to(
      'admin#require_auth',
      required_scope               => 'admin',
      allow_legacy_inventory_token => 1,
    );
    $inventory_auth->get('/')->to('admin#repositories');

    if ($database) {
      my $infra_auth = $admin->under('/infrastructure')->to(
        'admin#require_auth',
        required_scope => 'infrastructure',
      );
      $infra_auth->get('/')->to('infrastructure#overview');
      $infra_auth->get('/findings')->to('infrastructure#findings');
      $infra_auth->post('/nodes')->to('infrastructure#save_node');
      $infra_auth->put('/nodes/:id')->to('infrastructure#save_node');
      $infra_auth->delete('/nodes/:id')->to('infrastructure#delete_node');
      $infra_auth->put('/nodes/:id/position')->to('infrastructure#save_position');
      $infra_auth->post('/links')->to('infrastructure#save_link');
      $infra_auth->put('/links/:id')->to('infrastructure#save_link');
      $infra_auth->delete('/links/:id')->to('infrastructure#delete_link');
      $infra_auth->post('/imports')->to('infrastructure#upload');
      $infra_auth->get('/imports/:id')->to('infrastructure#import_details');
      $infra_auth->post('/imports/:id/rescan')->to('infrastructure#rescan');

      my $admin_auth = $admin->under('/')->to(
        'admin#require_auth',
        required_scope => 'admin',
      );
      $admin_auth->get('/tokens')->to('admin#list_tokens');
      $admin_auth->post('/tokens')->to('admin#create_token');
      $admin_auth->delete('/tokens/:id')->to('admin#revoke_token');
      $admin_auth->post('/mirrors')->to('manage#add_mirror');
      $admin_auth->put('/mirrors/download')->to('manage#update_mirror_download');
      $admin_auth->get('/operations')->to('manage#operations');
      $admin_auth->get('/operations/:id')->to('manage#operation_details');
      $admin_auth->post('/operations')->to('manage#start_operation');
      $admin_auth->post('/operations/control')->to('manage#control_operation');
      $admin_auth->get('/registry')->to('manage#registry');
      $admin_auth->delete('/registry/tag')->to('manage#delete_registry_tag');
      $admin_auth->get('/security')->to('manage#security');
      $admin_auth->get('/security/catalog')->to('manage#security_catalog');
      $admin_auth->post('/security/catalog')->to('manage#refresh_security_catalog');
      $admin_auth->put('/security/source')->to('manage#update_security_source');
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
