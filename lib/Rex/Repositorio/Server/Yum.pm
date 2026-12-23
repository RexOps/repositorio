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
      # Session endpoints: login is public (rate-limited); session info resolves user or anonymous; logout revokes opaque session.
      $admin->get('/session')->to('admin#session_info');
      $admin->post('/session')->to('admin#login');
      $admin->delete('/session')->to('admin#logout');
    }

    my $inventory_auth = $admin->under('/repositories')->to(
      'admin#require_auth',
      required_permission          => 'repositories_read',
      allow_legacy_inventory_token => 1,
    );
    $inventory_auth->get('/')->to('admin#repositories');

    if ($database) {
      my $require = sub {
        my ($path, $permission) = @_;
        return $admin->under($path)->to(
          'admin#require_auth',
          required_permission => $permission,
        );
      };

      my $infra_read = $require->('/infrastructure', 'infrastructure_read');
      $infra_read->get('/')->to('infrastructure#overview');
      $infra_read->get('/findings')->to('infrastructure#findings');
      $infra_read->get('/imports/:id')->to('infrastructure#import_details');

      my $infra_manage = $require->('/infrastructure', 'infrastructure_manage');
      $infra_manage->post('/nodes')->to('infrastructure#save_node');
      $infra_manage->put('/nodes/:id')->to('infrastructure#save_node');
      $infra_manage->delete('/nodes/:id')->to('infrastructure#delete_node');
      $infra_manage->put('/nodes/:id/position')->to('infrastructure#save_position');
      $infra_manage->post('/links')->to('infrastructure#save_link');
      $infra_manage->put('/links/:id')->to('infrastructure#save_link');
      $infra_manage->delete('/links/:id')->to('infrastructure#delete_link');
      $infra_manage->post('/imports')->to('infrastructure#upload');
      $infra_manage->post('/imports/:id/rescan')->to('infrastructure#rescan');

      my $tokens_auth = $require->('/tokens', 'tokens_access');
      $tokens_auth->get('/')->to('admin#list_tokens');
      $tokens_auth->post('/')->to('admin#create_token');
      $tokens_auth->delete('/:id')->to('admin#revoke_token');

      my $repos_read = $require->('/', 'repositories_read');
      $repos_read->get('/operations')->to('manage#operations');
      $repos_read->get('/operations/:id')->to('manage#operation_details');

      my $repos_manage = $require->('/', 'repositories_manage');
      $repos_manage->post('/mirrors')->to('manage#add_mirror');
      $repos_manage->put('/mirrors/download')->to('manage#update_mirror_download');
      $repos_manage->post('/operations')->to('manage#start_operation');
      $repos_manage->post('/operations/control')->to('manage#control_operation');

      my $registry_read = $require->('/', 'registry_read');
      $registry_read->get('/registry')->to('manage#registry');

      my $registry_manage = $require->('/', 'registry_manage');
      $registry_manage->delete('/registry/tag')->to('manage#delete_registry_tag');

      my $security_read = $require->('/', 'security_read');
      $security_read->get('/security')->to('manage#security');
      $security_read->get('/security/catalog')->to('manage#security_catalog');

      my $security_manage = $require->('/', 'security_manage');
      $security_manage->put('/security/source')->to('manage#update_security_source');
      $security_manage->post('/security/catalog')->to('manage#refresh_security_catalog');

      my $users_auth = $require->('/users', 'users_manage');
      $users_auth->get('/')->to('admin#list_users');
      $users_auth->post('/')->to('admin#create_user');
      $users_auth->put('/anonymous')->to('admin#update_anonymous');
      $users_auth->put('/#username')->to('admin#update_user');
      $users_auth->delete('/#username')->to('admin#delete_user');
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
