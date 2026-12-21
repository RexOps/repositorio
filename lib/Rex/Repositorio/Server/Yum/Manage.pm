package Rex::Repositorio::Server::Yum::Manage;

use Mojo::Base 'Rex::Repositorio::Server::Yum::Admin';
use File::Spec;
use Mojo::IOLoop::Subprocess;
use JSON::XS ();
use Mojo::JSON qw(decode_json true false);
use Mojo::URL;
use Rex::Repositorio::Errata;
use Rex::Repositorio::Errata::Catalog;
use Rex::Repositorio::Errata::OSV;
use Rex::Repositorio::Server::Docker::Store;
use Rex::Repositorio::Server::Yum::Admin::Work;

# VERSION

sub add_mirror {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db) = @_;
    my $data = $self->_json_body;
    my ($name, $type, $upstream) = @{$data}{qw(name type url)};
    return $self->_error(400, 'Ungültiger Mirror-Name oder Pakettyp.')
      unless defined $name && $name =~ /\A[a-z0-9][a-z0-9_.-]{0,99}\z/ && $name ne 'all'
      && defined $type && $type =~ /\A(?:Apt|Yum|OpenSuSE)\z/;
    my $url = Mojo::URL->new($upstream // '');
    return $self->_error(400, 'Gib eine HTTP- oder HTTPS-Quelladresse ohne Zugangsdaten ein.')
      unless defined $upstream && length($upstream) <= 2048 && $upstream !~ /\s/
      && ($url->scheme // '') =~ /\Ahttps?\z/ && length($url->host // '')
      && !defined($url->userinfo) && !defined($url->fragment) && !length($url->query->to_string);

    my $download = $self->_mirror_download_settings($data);
    return unless defined $download;
    my %settings = (type => $type, local => $name, url => $url->to_string, %$download);
    my ($arch, $dist, $component, $ecosystem) = @{$data}{qw(arch dist component ecosystem)};
    if ($type eq 'Apt') {
      return $self->_error(400, 'APT benötigt Distribution, Komponente und Architektur.')
        unless Rex::Repositorio::Errata::valid_component($dist)
        && Rex::Repositorio::Errata::valid_component($component)
        && Rex::Repositorio::Errata::valid_component($arch);
      @settings{qw(arch dist component)} = ($arch, $dist, $component);
    }
    if (length($ecosystem // '')) {
      my $osv_url = eval { Rex::Repositorio::Errata::OSV::download_url($ecosystem) };
      return $self->_error(400, 'Ungültiges OSV-Ökosystem für diesen Pakettyp.') unless $osv_url;
      @settings{qw(errata errata_ecosystem)} = ('osv', $ecosystem);
    }

    for my $repo (values %{ $db->repositories }) {
      my $local = File::Spec->canonpath($repo->{local} // '');
      return $self->_error(409, 'Dieser lokale Repository-Pfad wird bereits verwendet.')
        if $local eq $name || index($local, "$name/") == 0;
    }
    my $sync = ($data->{sync} // '') eq '1';
    my $created = $db->create_repository($name, \%settings, $sync);
    return $self->_error(409, 'Dieses Repository existiert bereits.') unless defined $created;
    if ($sync) {
      my $config = $self->_database_config($db);
      $self->_launch_operation($created, Rex::Repositorio::Server::Yum::Admin::Work->app($config), {
        repository => $name, kind => 'mirror',
      });
      return $self->render(status => 201, json => {repository => $name, id => $created});
    }
    return $self->render(status => 201, json => {repository => $name});
  });
}

sub update_mirror_download {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db) = @_;
    my $data = $self->_json_body;
    my $settings = $self->_mirror_download_settings($data);
    return unless defined $settings;
    my $name = $db->set_mirror_download_settings($data->{repository}, $settings);
    return $self->_error(404, 'Mirror nicht gefunden.') unless defined $name;
    return $self->render(json => {repository => $name});
  });
}

sub _mirror_download_settings {
  my ($self, $data) = @_;
  my ($family, $timeout, $parallel) = map { $data->{$_} // '' } qw(ipFamily downloadTimeout downloadParallelism);
  if ($family !~ /\A(?:default|both|ipv4|ipv6)?\z/) {
    $self->_error(400, 'Wähle IPv4, IPv6, beide IP-Versionen oder den Serverstandard.');
    return;
  }
  if ($timeout ne '' && ($timeout !~ /\A[1-9][0-9]{0,4}\z/ || $timeout > 86400)) {
    $self->_error(400, 'Gib für das Timeout ganze Sekunden von 1 bis 86400 ein.');
    return;
  }
  if ($parallel ne '' && $parallel !~ /\A(?:[1-9]|1[0-6])\z/) {
    $self->_error(400, 'Gib für gleichzeitige Downloads eine ganze Zahl von 1 bis 16 ein.');
    return;
  }
  my %settings;
  $settings{ip_family} = $family if $family ne '' && $family ne 'default';
  $settings{download_timeout} = 0 + $timeout if $timeout ne '';
  $settings{download_parallelism} = 0 + $parallel if $parallel ne '';
  return \%settings;
}

sub operations {
  my ($self) = @_;
  return $self->_with_auth(sub { $self->render(json => shift->operations) });
}

sub operation_details {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db) = @_;
    my $id = $self->param('id');
    return $self->_error(400, 'Ungültige Auftragsnummer.') unless _valid_operation_id($id);
    my $job = $db->mirror_operation_details($id);
    return $self->_error(404, 'Synchronisierung nicht gefunden.') unless $job;
    $job->{latest} = $job->{latest} ? true : false;
    return $self->render(json => $job);
  });
}

sub start_operation {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db, undef, $auth) = @_;
    my $data = $self->_json_body;
    my ($name, $kind, $tag, $source) = @{$data}{qw(repository kind tag source)};
    my $config = $self->_database_config($db);
    my $repo = $config->{Repository}->{$name // ''};
    return $self->_error(404, 'Paket-Repository nicht gefunden.')
      unless $repo && ($repo->{type} // '') ne 'Docker' && length($repo->{local} // '');
    return $self->_error(400, 'Unbekannter Auftrag.')
      unless defined $kind && $kind =~ /\A(?:mirror|snapshot|delete_snapshot|delete_mirror|storage|osv)\z/;
    return $self->_forbidden
      if $kind eq 'storage' && !$auth->{permissions}->{statistics_manage};
    return $self->_error(400, 'Für dieses Repository ist keine Quelladresse konfiguriert.')
      if $kind eq 'mirror' && !length($repo->{url} // '');
    return $self->_error(400, 'Dieser Pakettyp wird für die Synchronisierung im Admin-Bereich nicht unterstützt.')
      if $kind eq 'mirror' && ($repo->{type} // '') !~ /\A(?:Apt|Yum|OpenSuSE)\z/;
    return $self->_error(400, 'Für dieses Repository ist keine OSV-Quelle konfiguriert.')
      if $kind eq 'osv' && ($repo->{errata} // '') ne 'osv';

    $source //= 'head';
    my $app = Rex::Repositorio::Server::Yum::Admin::Work->app($config);
    if ($kind eq 'snapshot' || $kind eq 'delete_snapshot') {
      return $self->_error(400, 'Ungültiger Snapshot-Tag.')
        unless Rex::Repositorio::Errata::valid_component($tag) && $tag ne 'head';
      my $target = $app->get_repo_dir(repo => $name, tag => $tag);
      if ($kind eq 'snapshot') {
        return $self->_error(400, 'Der ausgewählte Quellstand ist nicht vorhanden.')
          unless Rex::Repositorio::Errata::valid_component($source) && -d $app->get_repo_dir(repo => $name, tag => $source);
        return $self->_error(409, 'Dieser Snapshot existiert bereits.') if -e $target || -l $target;
      }
      elsif (!-d $target || -l $target) {
        return $self->_error(404, 'Snapshot nicht gefunden.');
      }
    }
    if ($kind eq 'delete_mirror') {
      return $self->_error(400, 'Nur ein Mirror mit Quelladresse kann entfernt werden.')
        unless length($repo->{url} // '');
      my ($status, $removal_error) = Rex::Repositorio::Server::Yum::Admin::Work->mirror_removal_error($app, $name);
      return $self->_error($status, $removal_error) if defined $status;
    }

    my $id = $db->queue_operation($name, $kind);
    return $self->_error(409, $kind eq 'delete_mirror'
      ? 'Für dieses Repository läuft bereits ein Auftrag.'
      : 'Für diesen Mirror läuft bereits eine Synchronisierung.') unless defined $id;
    $self->_launch_operation($id, $app, {repository => $name, kind => $kind, tag => $tag, source => $source});
    return $self->render(status => 202, json => {id => $id});
  });
}

sub control_operation {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db) = @_;
    my ($id, $command) = @{$self->_json_body}{qw(id command)};
    return $self->_error(400, 'Ungültige Auftragsaktion.')
      unless _valid_operation_id($id) && defined $command && $command =~ /\A(?:cancel|resume)\z/;
    my $name = $db->mirror_operation_repository($id);
    return $self->_error(404, 'Synchronisierung nicht gefunden.') unless defined $name;
    if ($command eq 'cancel') {
      my $state = $db->cancel_mirror_operation($id);
      return $self->_error(409, 'Die Synchronisierung wurde bereits angehalten oder ist abgeschlossen.') unless defined $state;
      return $self->render(status => 202, json => {id => $id, state => $state});
    }

    my $config = $self->_database_config($db);
    my $repo = $config->{Repository}->{$name};
    return $self->_error(409, 'Dieser Mirror kann nicht mehr synchronisiert werden.')
      unless $repo && length($repo->{local} // '') && length($repo->{url} // '')
      && ($repo->{type} // '') =~ /\A(?:Apt|Yum|OpenSuSE)\z/;
    my $next_id = $db->queue_operation($name, 'mirror', $id);
    return $self->_error(409, 'Diese Synchronisierung kann nicht mehr fortgesetzt werden.') unless defined $next_id;
    $self->_launch_operation($next_id, Rex::Repositorio::Server::Yum::Admin::Work->app($config), {
      repository => $name, kind => 'mirror',
    });
    return $self->render(status => 202, json => {id => $next_id});
  });
}

sub _valid_operation_id {
  my ($id) = @_;
  return defined $id && $id =~ /\A[1-9][0-9]{0,18}\z/ && (length($id) < 19 || $id le '9223372036854775807');
}

sub _launch_operation {
  my ($self, $id, $app, $work) = @_;
  my $log = $self->app->log;
  my $config = $self->config;
  Mojo::IOLoop::Subprocess->new->run(sub {
    my $worker_db = Rex::Repositorio::Database->connect($config);
    $worker_db->run_operation($id, $work->{repository}, sub {
      my ($check_cancel) = @_;
      return Rex::Repositorio::Errata::Catalog::update($app, $worker_db, $work->{ecosystem})
        if $work->{kind} eq 'osv_catalog';
      my $result = Rex::Repositorio::Server::Yum::Admin::Work->execute($app, $work, $check_cancel, sub {
        $worker_db->save_operation_progress($id, @_);
      });
      $worker_db->delete_repository($work->{repository}) if ($work->{kind} // '') eq 'delete_mirror';
      return $result;
    });
    return 1;
  }, sub {
    my (undef, $error) = @_;
    if ($error) {
      $error =~ s{(https?://)[^\s/@]+@}{$1 . '[redacted]@'}ge;
      $log->error("Admin operation $id failed: $error");
      eval { Rex::Repositorio::Database->connect($config)->fail_operation($id, 'Auftrag konnte nicht abgeschlossen werden.') };
      return;
    }
    _forget_repository($work->{repository}) if ($work->{kind} // '') eq 'delete_mirror';
  });
}

sub _forget_repository {
  my ($name) = @_;
  my $config = eval { JSON::XS::decode_json($ENV{REPO_CONFIG} // '') };
  return unless ref($config) eq 'HASH' && ref($config->{Repository}) eq 'HASH';
  return unless exists $config->{Repository}->{$name};
  delete $config->{Repository}->{$name};
  $ENV{REPO_CONFIG} = JSON::XS::encode_json($config);
}

sub registry {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db) = @_;
    my $config = $self->_database_config($db);
    my @registries = sort grep { ($config->{Repository}->{$_}->{type} // '') eq 'Docker' } keys %{ $config->{Repository} };
    my $registry = $self->param('registry') // $registries[0];
    my %result = (registries => \@registries, registry => $registry, images => [], image => undef, tags => []);
    return $self->render(json => \%result) unless defined $registry;
    my $store = _registry_store($config, $registry);
    return $self->_error(404, 'Container-Registry nicht gefunden.') unless $store;
    return $self->render(json => \%result) unless -d $store->root;

    my $lock = $store->lock(1);
    $result{images} = [sort @{ $store->repositories }];
    my $image = $self->param('image') // $result{images}->[0];
    if (defined $image) {
      return $self->_error(404, 'Container-Repository nicht gefunden.')
        unless $store->valid_name($image) && -d $store->repository($image);
      $result{image} = $image;
      my $dir = $store->repository($image);
      $result{tags} = [map { {tag => $_, digest => $store->manifest_digest($dir, $_)} } sort @{ $store->tags($dir) }];
      my $tag = $self->param('tag');
      if (defined $tag) {
        return $self->_error(400, 'Ungültiger Container-Tag.') unless $store->valid_tag($tag);
        my $digest = $store->manifest_digest($dir, $tag);
        my ($body, $type) = $store->valid_digest($digest) ? $store->manifest($dir, $digest) : ();
        if (defined $body) {
          my $json = length($body) <= 128 * 1024 ? eval { decode_json($body) } : undef;
          $result{manifest} = {tag => $tag, digest => $digest, mediaType => $type, bytes => length($body), content => $json};
        }
        else {
          $result{manifestError} = 'Manifest für diesen Tag ist nicht mehr verfügbar.';
        }
      }
    }
    return $self->render(json => \%result);
  });
}

sub delete_registry_tag {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db) = @_;
    my $data = $self->_json_body;
    my ($registry, $image, $tag, $digest) = @{$data}{qw(registry image tag digest)};
    my $store = _registry_store($self->_database_config($db), $registry);
    return $self->_error(404, 'Container-Registry nicht gefunden.') unless $store && -d $store->root;
    return $self->_error(400, 'Ungültiges Image, Tag oder Digest.')
      unless $store->valid_name($image) && $store->valid_tag($tag) && $store->valid_digest($digest);
    my $lock = $store->lock(0);
    my $dir = $store->repository($image);
    my $current = $store->manifest_digest($dir, $tag);
    return $self->_error(404, 'Tag nicht gefunden.') unless defined $current;
    return $self->_error(409, 'Der Tag wurde inzwischen geändert. Lade die Liste neu.') unless $current eq $digest;
    $store->remove_manifest($dir, $tag);
    return $self->rendered(204);
  });
}

sub security {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db) = @_;
    my $config = $self->_database_config($db);
    my $app = Rex::Repositorio::Server::Yum::Admin::Work->app($config);
    my @sources;
    for my $name (sort keys %{ $config->{Repository} }) {
      my $repo = $config->{Repository}->{$name};
      next unless ($repo->{type} // '') =~ /\A(?:Apt|Yum|OpenSuSE)\z/;
      my $mode = $repo->{errata} // '';
      my $ecosystem = $repo->{errata_ecosystem};
      my $metadata;
      if ($mode eq 'osv' && length($ecosystem // '')) {
        my $file = $app->get_errata_dir(repo => $name, tag => 'head') . '/osv.db';
        ($metadata) = Rex::Repositorio::Errata::OSV::read_packages($file, $ecosystem);
      }
      push @sources, {repository => $name, format => $repo->{type}, mode => $mode, ecosystem => $ecosystem,
        importedAt => $metadata ? $metadata->{imported_at} : undef};
    }

    my $name = $self->param('repository');
    return $self->render(json => {sources => \@sources}) unless defined $name;
    return $self->_error(404, 'Paket-Repository nicht gefunden.') unless grep { $_->{repository} eq $name } @sources;
    my %query = map { $_ => scalar $self->param($_) } qw(package version arch tag);
    return $self->_error(400, 'Ungültiges Paket, Architektur, Version oder Snapshot.')
      unless Rex::Repositorio::Errata::valid_query(%query);
    return $self->_error(404, 'Snapshot nicht gefunden.')
      if $query{tag} ne 'head' && !-d $app->get_repo_dir(repo => $name, tag => $query{tag});
    return $self->render(json => {sources => \@sources, report => $app->errata_report(repo => $name, %query)});
  });
}

sub security_catalog {
  use utf8;
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db) = @_;
    my $ecosystem = $self->param('ecosystem') // '';
    my $package = $self->param('package') // '';
    my $release = $self->param('release') // '';
    my $page = $self->param('page') // 1;
    return $self->_error(400, 'Ungültiges Ökosystem, Paket, Release oder Seite.')
      if (length($ecosystem) && !Rex::Repositorio::Errata::Catalog::supported($ecosystem))
      || (length($package) && !length($ecosystem)) || length($package) > 512 || length($release) > 128
      || "$package$release" =~ /[\x00-\x1f\x7f]/ || $page !~ /\A[1-9][0-9]{0,3}\z/;
    $package =~ s/\A +| +\z//g;
    my $catalogs = $db->osv_catalogs;
    my ($catalog) = grep { $_->{ecosystem} eq $ecosystem } @$catalogs;
    my %result = (
      catalogs => $catalogs, ecosystems => Rex::Repositorio::Errata::Catalog::ecosystems(),
      jobs => [map { +{%$_, ecosystem => substr($_->{repository}, length('.osv-catalog/'))} } @{ $db->osv_catalog_jobs }],
    );
    if (length $package && $catalog) {
      my $limit = 30;
      my $entries = $db->osv_catalog_entries($ecosystem, $package, $release, $limit + 1, ($page - 1) * $limit);
      my $more = @$entries > $limit;
      pop @$entries if $more;
      $result{report} = {package => $package, entries => $entries, page => 0 + $page, hasMore => $more ? true : false};
    }
    return $self->render(json => \%result);
  });
}

sub refresh_security_catalog {
  use utf8;
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db) = @_;
    my $ecosystem = $self->_json_body->{ecosystem};
    return $self->_error(400, 'Wähle ein verfügbares OSV-Ökosystem.')
      unless Rex::Repositorio::Errata::Catalog::supported($ecosystem);
    my $scope = ".osv-catalog/$ecosystem";
    my $id = $db->queue_osv_catalog($scope);
    return $self->_error(409, 'Für dieses Ökosystem läuft bereits ein Download.') unless defined $id;
    my $config = $self->_database_config($db);
    $self->_launch_operation($id, Rex::Repositorio::Server::Yum::Admin::Work->app($config), {
      repository => $scope, kind => 'osv_catalog', ecosystem => $ecosystem,
    });
    return $self->render(status => 202, json => {id => $id});
  });
}

sub update_security_source {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db) = @_;
    my $data = $self->_json_body;
    my ($name, $mode, $ecosystem) = @{$data}{qw(repository mode ecosystem)};
    my $repo = $db->repositories->{$name // ''};
    return $self->_error(404, 'Paket-Repository nicht gefunden.')
      unless $repo && ($repo->{type} // '') =~ /\A(?:Apt|Yum|OpenSuSE)\z/;
    return $self->_error(400, 'Ungültige Sicherheitsquelle für diesen Pakettyp.')
      unless defined $mode && ($mode eq '' || $mode eq 'osv'
        || ($mode eq 'updateinfo' && $repo->{type} ne 'Apt'));
    if ($mode eq 'osv') {
      my $url = eval { Rex::Repositorio::Errata::OSV::download_url($ecosystem) };
      return $self->_error(400, 'Ungültiges OSV-Ökosystem.') unless $url;
    }

    return $self->_error(404, 'Paket-Repository nicht gefunden.') unless $db->set_errata_source($name, $mode, $ecosystem);
    return $self->rendered(204);
  });
}

sub _registry_store {
  my ($config, $name) = @_;
  return unless defined $name;
  my $repo = $config->{Repository}->{$name};
  return unless $repo && ($repo->{type} // '') eq 'Docker' && length($repo->{local} // '');
  my $app = Rex::Repositorio->new(config => $config);
  return Rex::Repositorio::Server::Docker::Store->new(root => $app->get_repo_dir(repo => $name) . '/oci');
}

sub _json_body {
  my ($self) = @_;
  my $input = $self->req->json;
  return {} unless ref($input) eq 'HASH';
  return {map { $_ => $input->{$_} } grep { defined $input->{$_} && !ref($input->{$_}) } keys %$input};
}

sub _error {
  my ($self, $status, $message) = @_;
  return $self->render(status => $status, json => {error => $message});
}

1;
