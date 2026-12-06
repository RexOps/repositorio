package Rex::Repositorio::Server::Yum::Infrastructure;

use Mojo::Base 'Rex::Repositorio::Server::Yum::Admin';
use Mojo::IOLoop::Subprocess;
use Rex::Repositorio::SBOM;
use Rex::Repositorio::SBOM::Trivy;
use utf8;

# VERSION

my %parent_kind = (system => 'group', service => 'system', project => 'group');

sub overview {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db, $username) = @_;
    return $self->render(json => { %{ $db->infrastructure->overview }, username => $username });
  });
}

sub findings {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my $store = shift->infrastructure;
    my $node_id = $self->param('node');
    if (defined($node_id) && length($node_id)) {
      return $self->_error(400, 'Ungültiger Eintrag.') unless _id($node_id);
    } else {
      $node_id = undef;
    }
    my $result = $store->scope_findings($node_id);
    return $self->_error(404, 'Eintrag nicht gefunden.') unless defined $result;
    return $self->render(json => $result);
  });
}

sub save_node {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my $store = shift->infrastructure;
    my $data = $self->req->json;
    return $self->_error(400, 'Ungültige Eingabedaten.') unless ref($data) eq 'HASH';
    my $id = $self->stash('id');
    my $existing;
    if (defined $id) {
      return $self->_error(400, 'Ungültiger Eintrag.') unless _id($id);
      $existing = $store->node($id);
      return $self->_error(404, 'Eintrag nicht gefunden.') unless $existing;
    }
    my $kind = $existing ? $existing->{kind} : $data->{kind};
    my $name = _label($data->{name}, 120);
    return $self->_error(400, 'Gib einen Namen und einen gültigen Typ an.')
      unless defined $kind && !ref($kind) && ($kind eq 'group' || exists $parent_kind{$kind}) && defined $name;
    my ($parent, $environment);
    if (exists $parent_kind{$kind}) {
      $parent = $data->{parentId};
      $parent = undef if defined($parent) && !ref($parent) && $parent eq '';
      if (defined($parent) || $kind ne 'service') {
        my $node = _id($parent) ? $store->node($parent) : undef;
        return $self->_error(400, 'Wähle die passende Gruppe oder das passende System.')
          unless $node && $node->{kind} eq $parent_kind{$kind};
      }
    }
    if ($kind eq 'system') {
      $environment = _label($data->{environment} // 'Produktion', 60);
      return $self->_error(400, 'Gib eine gültige Umgebung an.') unless defined $environment;
    }
    my $external_id;
    if (exists $data->{externalId}) {
      if (!defined($data->{externalId}) || (!ref($data->{externalId}) && $data->{externalId} eq '')) {
        $external_id = undef;
      } else {
        $external_id = _label($data->{externalId}, 255);
        return $self->_error(400, 'Gib eine gültige externe Kennung an.') unless defined $external_id;
      }
    } elsif ($existing) {
      $external_id = $existing->{externalId};
    }
    my $node = $store->save_node($id, $kind, $parent, $name, $environment, $external_id);
    return $self->_error(409, 'Dieser Name oder diese externe Kennung wird bereits verwendet.') unless $node;
    return $self->render(status => (defined($id) ? 200 : 201), json => $node);
  });
}

sub delete_node {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my $store = shift->infrastructure;
    my $id = $self->stash('id');
    return $self->_error(400, 'Ungültiger Eintrag.') unless _id($id);
    my $cascade_param = $self->param('cascade') // '';
    my $cascade = $cascade_param =~ /\A(?:1|true)\z/i ? 1 : 0;
    my $result = $store->delete_node($id, $cascade);
    return $self->_error(404, 'Eintrag nicht gefunden.') if $result eq 'not_found';
    return $self->_error(409, 'Der Eintrag enthält noch untergeordnete Einträge.') if $result eq 'has_children';
    return $self->rendered(204);
  });
}

sub save_position {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my $store = shift->infrastructure;
    my $id = $self->stash('id');
    my $data = $self->req->json;
    return $self->_error(400, 'Ungültige Kartenposition.')
      unless _id($id) && ref($data) eq 'HASH' && exists($data->{parentId})
      && (!defined($data->{parentId}) || _id($data->{parentId}))
      && _coordinate($data->{x}) && _coordinate($data->{y});
    return $self->_error(409, 'Der Eintrag liegt inzwischen auf einer anderen Ebene.')
      unless $store->save_position($id, @{$data}{qw(parentId x y)});
    return $self->rendered(204);
  });
}

sub _coordinate {
  my ($value) = @_;
  return defined($value) && !ref($value) && $value =~ /\A-?[0-9]{1,7}\z/ && abs($value) <= 1_000_000;
}

sub save_link {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my $store = shift->infrastructure;
    my $id = $self->stash('id');
    return $self->_error(400, 'Ungültige Verbindung.') if defined($id) && !_id($id);
    my $data = $self->req->json;
    return $self->_error(400, 'Ungültige Eingabedaten.') unless ref($data) eq 'HASH';
    my ($source, $target, $relationship, $impact) = @{$data}{qw(sourceId targetId relationship impact)};
    return $self->_error(400, 'Wähle zwei verschiedene Endpunkte, Beziehung und Ausfallwirkung.')
      unless _id($source) && _id($target) && $source ne $target
      && defined($relationship) && !ref($relationship) && $relationship =~ /\A(?:forwards_to|calls|depends_on)\z/
      && defined($impact) && !ref($impact) && $impact =~ /\A(?:required|redundant|unknown)\z/;
    for my $id ($source, $target) {
      my $node = $store->node($id);
      return $self->_error(400, 'Verbindungen benötigen Systeme oder Dienste als Endpunkte.')
        unless $node && $node->{kind} =~ /\A(?:system|service)\z/;
    }
    my $link;
    if (defined $id) {
      $link = $store->update_link($id, $source, $target, $relationship, $impact);
      return $self->_error(404, 'Verbindung nicht gefunden.') unless defined $link;
    } else {
      $link = $store->save_link($source, $target, $relationship, $impact, ($data->{createOnly} // '') eq '1');
    }
    return $self->_error(409, 'Diese Verbindung existiert bereits.') unless $link;
    return $self->render(json => $link);
  });
}

sub delete_link {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my $store = shift->infrastructure;
    my $id = $self->stash('id');
    return $self->_error(400, 'Ungültige Verbindung.') unless _id($id);
    return $self->_error(404, 'Verbindung nicht gefunden.') unless $store->delete_link($id);
    return $self->rendered(204);
  });
}

sub upload {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my $store = shift->infrastructure;
    my $target = $self->param('target');
    my $node = _id($target) ? $store->node($target) : undef;
    return $self->_error(400, 'Wähle ein System, einen Dienst oder ein Softwareprojekt als Importziel.')
      unless $node && $node->{kind} ne 'group';
    my $filename = _label($self->param('filename'), 255);
    return $self->_error(400, 'Gib einen gültigen Dateinamen an.') unless defined $filename;
    return $self->_error(413, 'Die SBOM-Datei darf höchstens 10 MiB groß sein.')
      if $self->req->content->asset->size > Rex::Repositorio::SBOM::MAX_UPLOAD;
    my $bytes = $self->req->body;
    return $self->_error(413, 'Die SBOM-Datei darf höchstens 10 MiB groß sein.')
      if length($bytes) > Rex::Repositorio::SBOM::MAX_UPLOAD;
    my $inventory = eval { Rex::Repositorio::SBOM->parse($bytes) };
    return $self->_error(422, 'Die Datei konnte nicht gelesen werden. Unterstützt werden CycloneDX-JSON und SPDX 2.x.')
      unless $inventory;
    my $job = $store->create_import($target, $filename, $bytes, $inventory);
    $self->_pump_scans;
    return $self->render(status => 202, json => {id => $job->{id}});
  });
}

sub import_details {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my $store = shift->infrastructure;
    my $id = $self->stash('id');
    return $self->_error(400, 'Ungültiger Import.') unless _id($id);
    my $details = $store->import_details($id);
    return $self->_error(404, 'Import nicht gefunden.') unless $details;
    return $self->render(json => $details);
  });
}

sub rescan {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my $store = shift->infrastructure;
    my $id = $self->stash('id');
    return $self->_error(400, 'Ungültiger Import.') unless _id($id);
    my $job = $store->retry_import($id);
    return $self->_error(409, 'Der Import fehlt oder wird bereits gescannt.') unless $job;
    $self->_pump_scans;
    return $self->render(status => 202, json => {id => $job->{id}});
  });
}

sub _max_concurrent_scans {
  my ($self) = @_;
  my $raw = $ENV{REPOSITORIO_MAX_SBOM_SCANS};
  $raw = $self->config->{MaxConcurrentSbomScans} unless defined $raw && length $raw;
  return 2 unless defined $raw && !ref($raw) && $raw =~ /\A[1-9][0-9]*\z/;
  my $limit = 0 + $raw;
  return $limit > 64 ? 64 : $limit;
}

sub _pump_scans {
  my ($self) = @_;
  return _pump_scans_with($self->config, $self->app->log, $self->_max_concurrent_scans);
}

sub _pump_scans_with {
  my ($config, $logger, $limit) = @_;
  my $store = eval { Rex::Repositorio::Database->connect($config)->infrastructure };
  unless ($store) {
    $logger->error('Repositorio SBOM scan queue failed while connecting to PostgreSQL');
    return;
  }
  while (1) {
    my $job = eval { $store->claim_next_scan($limit) };
    unless ($job) {
      $logger->error('Repositorio SBOM scan queue failed while claiming next job') if $@;
      last;
    }
    _launch_scan($config, $logger, $limit, $job);
  }
}

sub _launch_scan {
  my ($config, $logger, $limit, $job) = @_;
  my ($id, $attempt) = @{$job}{qw(id attempt)};
  Mojo::IOLoop::Subprocess->new->run(sub {
    my $store = Rex::Repositorio::Database->connect($config)->infrastructure;
    my ($bytes, $inventory) = $store->scan_input($id, $attempt);
    return unless defined $bytes;
    my ($findings, $cves, $error) = Rex::Repositorio::SBOM::Trivy->scan($bytes, $inventory);
    $store->finish_scan($id, $attempt, $findings, $cves, $error);
  }, sub {
    my (undef, $error) = @_;
    if ($error) {
      $logger->error("Repositorio SBOM scan worker failed for import $id");
      eval {
        Rex::Repositorio::Database->connect($config)->infrastructure
          ->finish_scan($id, $attempt, [], [], 'Der Scan wurde unterbrochen. Versuche ihn erneut.');
      };
    }
    _pump_scans_with($config, $logger, $limit);
  });
}

sub _label {
  my ($value, $limit) = @_;
  return if !defined($value) || ref($value) || $value =~ /[\x00-\x1f\x7f]/;
  $value =~ s/\A\s+|\s+\z//g;
  return length($value) && length($value) <= $limit ? $value : undef;
}

sub _id {
  my ($value) = @_;
  return defined($value) && !ref($value) && $value =~ /\A[1-9][0-9]{0,18}\z/
    && (length($value) < 19 || $value le '9223372036854775807');
}

sub _error {
  my ($self, $status, $message) = @_;
  return $self->render(status => $status, json => {error => $message});
}

1;
