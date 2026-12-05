#
# (c) Jan Gehring <jan.gehring@gmail.com>
# vim: set ts=2 sw=2 tw=0:
#

package Rex::Repositorio::Server::Yum::Errata;

use Mojo::Base 'Mojolicious::Controller';
use Rex::Repositorio;
use Rex::Repositorio::Errata;

# VERSION

sub query {
  my ($self) = @_;
  my $name = $self->stash('repo');
  my %query = (
    tag     => scalar $self->stash('tag'),
    package => scalar $self->param('package'),
    arch    => scalar $self->param('arch'),
    version => scalar $self->param('version'),
  );
  return $self->render(status => 400, json => {error => 'Invalid repository, tag, package, architecture or version'})
    unless Rex::Repositorio::Errata::valid_component($name) && Rex::Repositorio::Errata::valid_query(%query);

  my $config = $self->config;
  return $self->render(status => 404, json => {error => 'Unknown repository'})
    unless exists $config->{Repository}->{$name};
  $config->{TagStyle} //= 'TopDir';
  my $app = Rex::Repositorio->new(config => $config, logger => $self->app->log);
  if ($query{tag} ne 'head' && !-d $app->get_repo_dir(repo => $name, tag => $query{tag})
    && !-d $app->get_errata_dir(repo => $name, tag => $query{tag})) {
    return $self->render(status => 404, json => {error => 'Unknown tag'});
  }
  my $report = $app->errata_report(repo => $name, %query);
  return $self->render(json => ($self->param('format') // '') eq 'details' ? $report : $report->{updates});
}

1;
