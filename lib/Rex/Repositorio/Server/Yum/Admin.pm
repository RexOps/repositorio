package Rex::Repositorio::Server::Yum::Admin;

use Mojo::Base 'Mojolicious::Controller';
use Fcntl qw(LOCK_EX LOCK_NB O_CREAT O_RDWR);
use File::Spec;
use Mojo::JSON qw(true false);
use Mojo::URL;
use Mojo::Util 'secure_compare';
use POSIX qw(ceil);
use Rex::Repositorio;
use Rex::Repositorio::Database;
use Rex::Repositorio::Repository::Base;
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);
use Try::Tiny;

# VERSION

sub _positive_int {
  my ($value, $default) = @_;
  return $default unless defined $value && !ref($value) && $value =~ /\A[1-9][0-9]*\z/;
  return 0 + $value;
}

sub login {
  my ($self) = @_;
  if (my $retry_after = $self->_consume_login_rate_limit) {
    $self->res->headers->header('Retry-After' => $retry_after);
    return $self->render(status => 429, json => {error => 'Zu viele Anmeldeversuche. Bitte warte kurz.'});
  }

  my $credentials = $self->req->json;
  return $self->_unauthorized unless ref($credentials) eq 'HASH'
    && !ref($credentials->{username}) && !ref($credentials->{password});

  my $slot = $self->_acquire_login_slot;
  unless ($slot) {
    $self->res->headers->header('Retry-After' => 1);
    return $self->render(status => 429, json => {error => 'Zu viele gleichzeitige Anmeldeversuche. Bitte warte kurz.'});
  }

  return $self->_with_database(sub {
    my ($db) = @_;
    my $session = $db->login($credentials->{username}, $credentials->{password});
    return $self->_unauthorized unless $session;
    return $self->render(status => 201, json => $session);
  });
}

sub logout {
  my ($self) = @_;
  my ($candidate) = ($self->req->headers->authorization // '') =~ /\ABearer (\S+)\z/i;
  return $self->_unauthorized unless defined $candidate;

  return $self->_with_database(sub {
    shift->revoke_session($candidate);
    return $self->rendered(204);
  });
}

sub repositories {
  my ($self) = @_;
  my $auth = $self->stash('auth');
  return $self->_unauthorized unless ref($auth) eq 'HASH';
  if (($auth->{authType} // '') eq 'legacy_inventory_token') {
    return $self->_render_repositories({TagStyle => 'TopDir', %{ $self->config }});
  }
  return $self->_with_auth(sub {
    my ($db, $username) = @_;
    return $self->_render_repositories($self->_database_config($db), $username);
  });
}

sub list_tokens {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db, $username) = @_;
    return $self->render(json => {tokens => $db->list_api_tokens, username => $username});
  });
}

sub create_token {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db, $username) = @_;
    my $data = $self->req->json;
    return $self->_token_error(400, 'Ungültige Eingabedaten.') unless ref($data) eq 'HASH';

    my $name = Rex::Repositorio::Database->validate_token_name($data->{name});
    my $scope = $data->{scope} // 'infrastructure';
    my $days = $data->{expiresInDays};
    $days = Rex::Repositorio::Database->DEFAULT_TOKEN_DAYS if !defined($days) || $days eq '';

    return $self->_token_error(400, 'Gib einen Token-Namen mit 1 bis 120 Zeichen ein.')
      unless defined $name;
    return $self->_token_error(400, 'Wähle als Scope „infrastructure“ oder „admin“.')
      unless !ref($scope) && ($scope eq 'infrastructure' || $scope eq 'admin');
    return $self->_token_error(400, 'Die Gültigkeit muss zwischen 1 und 365 Tagen liegen.')
      unless !ref($days) && $days =~ /\A[1-9][0-9]{0,2}\z/
      && $days >= Rex::Repositorio::Database->MIN_TOKEN_DAYS
      && $days <= Rex::Repositorio::Database->MAX_TOKEN_DAYS;

    my ($created, $error);
    try {
      $created = $db->create_api_token(
        $username,
        $name,
        scope           => $scope,
        expires_in_days => 0 + $days,
        config          => $self->config,
      );
    } catch {
      $error = $_;
    };
    if (defined $error || !$created) {
      $self->app->log->error('Repositorio API token creation failed');
      return $self->_token_error(500, 'Der API-Token konnte nicht erstellt werden.');
    }
    return $self->render(status => 201, json => $created);
  });
}

sub revoke_token {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db) = @_;
    my $id = $self->stash('id');
    return $self->_token_error(400, 'Ungültige Token-ID.')
      unless defined($id) && !ref($id) && $id =~ /\A[1-9][0-9]{0,18}\z/;
    return $self->_token_error(404, 'API-Token nicht gefunden.') unless $db->revoke_api_token($id);
    return $self->rendered(204);
  });
}

sub _token_error {
  my ($self, $status, $message) = @_;
  return $self->render(status => $status, json => {error => $message});
}

sub _render_repositories {
  my ($self, $config, $username) = @_;
  my %config = %$config;
  my $repos = $config{Repository} // {};
  my $app = Rex::Repositorio->new(config => \%config, logger => $self->app->log);
  my $top_dir = $config{TagStyle} eq 'TopDir';
  my @top_tags = $top_dir ? _tag_candidates($config{RepositoryRoot}) : ();
  my @rows;

  for my $name (sort keys %$repos) {
    my $repo = $repos->{$name};
    next if ($repo->{type} // '') eq 'Docker';

    my $local = $repo->{local} // '';
    my @tags;
    my $ready = false;
    if (length $local) {
      my $root = $app->get_repo_dir(repo => $name);
      $ready = true if defined $username ? _repository_ready($root, $repo) : -d $root;
      my @candidates = $top_dir
        ? @top_tags
        : _tag_candidates(File::Spec->catdir($config{RepositoryRoot}, $local));
      @tags = grep { -d $app->get_repo_dir(repo => $name, tag => $_) } @candidates;
    }

    my $source_host = length($repo->{url} // '') ? Mojo::URL->new($repo->{url})->host : undef;
    my %mirror_download;
    if (defined $username && defined $source_host && ($repo->{type} // '') =~ /\A(?:Apt|Yum|OpenSuSE)\z/) {
      $mirror_download{download} = {
        ipFamily => $repo->{ip_family} // 'default',
        timeout => defined $repo->{download_timeout} ? 0 + $repo->{download_timeout} : undef,
        defaultTimeout => 0 + ($config{DownloadTimeout} || Rex::Repositorio::Repository::Base::DEFAULT_DOWNLOAD_TIMEOUT),
        parallelism => 0 + ($repo->{download_parallelism} // 1),
      };
    }
    push @rows, {
      name         => $name,
      format       => $repo->{type} // '',
      kind         => length($repo->{url} // '') ? 'mirror' : 'local',
      ready        => $ready,
      architecture => $repo->{arch},
      distribution => $repo->{dist},
      component    => $repo->{component},
      sourceHost   => $source_host,
      snapshots    => \@tags,
      %mirror_download,
    };
  }

  my %payload = (repositories => \@rows);
  $payload{username} = $username if defined $username;
  return $self->render(json => \%payload);
}

sub _repository_ready {
  my ($root, $repo) = @_;
  if (length($repo->{url} // '')) {
    my $type = $repo->{type} // '';
    if ($type eq 'Apt') {
      my $suite = File::Spec->catdir($root, 'dists', $repo->{dist} // '');
      return -f "$suite/InRelease" || -f "$suite/Release";
    }
    return -f "$root/repodata/repomd.xml" if $type eq 'Yum';
    return -f "$root/repodata/repomd.xml" || -f "$root/content" if $type eq 'OpenSuSE';
  }
  return -d $root;
}

sub _database_config {
  my ($self, $db) = @_;
  return {TagStyle => 'TopDir', %{ $self->config }, Repository => $db->repositories};
}

sub require_auth {
  my ($self) = @_;
  my ($token) = ($self->req->headers->authorization // '') =~ /\ABearer (\S+)\z/i;
  unless (defined $token) {
    $self->_unauthorized;
    return 0;
  }

  my $has_db = defined Rex::Repositorio::Database->connection_dsn($self->config);
  unless ($has_db) {
    if ($self->stash('allow_legacy_inventory_token')) {
      my $expected = $ENV{REPOSITORIO_ADMIN_TOKEN} // '';
      if (length($expected) && secure_compare($token, $expected)) {
        $self->stash(auth => {scope => 'admin', authType => 'legacy_inventory_token'});
        return 1;
      }
    }
    $self->_unauthorized;
    return 0;
  }

  unless ($token =~ /\A[A-Za-z0-9._-]+\z/aa) {
    $self->_unauthorized;
    return 0;
  }

  my $db = try {
    Rex::Repositorio::Database->connect($self->config);
  } catch {
    $self->app->log->error('Repositorio admin request failed while using PostgreSQL');
    $self->render(status => 503, json => {error => 'Administration unavailable'});
    return undef;
  };
  return 0 unless $db;

  my $auth = try {
    $db->authenticate_bearer($token, $self->config);
  } catch {
    $self->app->log->error('Repositorio admin request failed while using PostgreSQL');
    $self->render(status => 503, json => {error => 'Administration unavailable'});
    return 0;
  };
  return 0 if defined($auth) && !ref($auth);
  unless ($auth) {
    $self->_unauthorized;
    return 0;
  }

  my $required_scope = $self->stash('required_scope') // 'admin';
  unless ($auth->{scope} eq 'admin' || $auth->{scope} eq $required_scope) {
    $self->_forbidden;
    return 0;
  }

  $self->stash(auth => $auth, auth_db => $db);
  return 1;
}

sub _with_auth {
  my ($self, $callback) = @_;
  my $auth = $self->stash('auth');
  return $self->_unauthorized unless ref($auth) eq 'HASH';
  my $db = $self->stash('auth_db');
  return try {
    $db ||= Rex::Repositorio::Database->connect($self->config);
    $callback->($db, $auth->{username}, $auth);
  } catch {
    $self->app->log->error('Repositorio admin request failed while using PostgreSQL');
    $self->render(status => 503, json => {error => 'Administration unavailable'});
  };
}

sub _consume_login_rate_limit {
  my ($self) = @_;
  my $limit = _positive_int($ENV{REPOSITORIO_LOGIN_RATE_LIMIT} // $self->config->{LoginRateLimit}, 20);
  my $global_limit = _positive_int($ENV{REPOSITORIO_LOGIN_GLOBAL_RATE_LIMIT} // $self->config->{LoginGlobalRateLimit}, 100);
  my $window = _positive_int($ENV{REPOSITORIO_LOGIN_RATE_WINDOW} // $self->config->{LoginRateWindow}, 60);

  my $state = $self->app->defaults->{_login_rate_state} ||= {buckets => {}, global => []};
  my $now = clock_gettime(CLOCK_MONOTONIC);
  my $cutoff = $now - $window;

  my $global = $state->{global};
  @$global = grep { $_ > $cutoff } @$global;

  my $ip = $self->tx->remote_address // 'unknown';
  my $buckets = $state->{buckets};
  my $bucket = $buckets->{$ip} ||= [];
  @$bucket = grep { $_ > $cutoff } @$bucket;

  if (@$bucket >= $limit || @$global >= $global_limit) {
    my $oldest = @$bucket >= $limit ? $bucket->[0] : $global->[0];
    my $retry = ceil(($oldest + $window) - $now);
    return $retry > 0 ? $retry : 1;
  }

  if (keys(%$buckets) > 4096) {
    for my $key (keys %$buckets) {
      next if $key eq $ip;
      $buckets->{$key} = [grep { $_ > $cutoff } @{ $buckets->{$key} }];
      delete $buckets->{$key} unless @{ $buckets->{$key} };
    }
  }

  push @$bucket, $now;
  push @$global, $now;
  return 0;
}

sub _acquire_login_slot {
  my ($self) = @_;
  my $max_slots = _positive_int(
    $ENV{REPOSITORIO_MAX_CONCURRENT_LOGINS} // $self->config->{MaxConcurrentLogins},
    4,
  );
  my $lock_dir = $ENV{REPOSITORIO_LOGIN_LOCK_DIR};
  $lock_dir = File::Spec->tmpdir unless defined $lock_dir && length $lock_dir;

  for my $slot (1 .. $max_slots) {
    my $path = File::Spec->catfile($lock_dir, "repositorio-login-$<-slot-$slot.lock");
    sysopen(my $fh, $path, O_CREAT | O_RDWR, 0600) or next;
    return $fh if flock($fh, LOCK_EX | LOCK_NB);
    close $fh;
  }
  return;
}

sub _unauthorized {
  my ($self) = @_;
  $self->res->headers->www_authenticate('Bearer realm="Repositorio Admin"');
  return $self->render(status => 401, json => {error => 'Authentication required'});
}

sub _forbidden {
  my ($self) = @_;
  return $self->render(status => 403, json => {error => 'Insufficient token scope'});
}

sub _with_database {
  my ($self, $callback) = @_;
  return try {
    $callback->(Rex::Repositorio::Database->connect($self->config));
  } catch {
    $self->app->log->error('Repositorio admin request failed while using PostgreSQL');
    $self->render(status => 503, json => {error => 'Administration unavailable'});
  };
}

sub _tag_candidates {
  my ($dir) = @_;
  opendir my $dh, $dir or return ();
  my @tags = sort grep { !/^\./ && $_ ne 'head' } readdir $dh;
  closedir $dh;
  return @tags;
}

1;
