package Rex::Repositorio::Server::Yum::Admin;

use Mojo::Base 'Mojolicious::Controller';
use Fcntl qw(LOCK_EX LOCK_NB O_CREAT O_RDWR);
use File::Spec;
use JSON::XS ();
use Mojo::JSON qw(true false);
use Mojo::URL;
use Mojo::Util 'secure_compare';
use POSIX qw(ceil);
use Rex::Repositorio;
use Rex::Repositorio::Database;
use Rex::Repositorio::Repository::Base;
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);
use Try::Tiny;
use utf8;

# VERSION

sub _positive_int {
  my ($value, $default) = @_;
  return $default unless defined $value && !ref($value) && $value =~ /\A[1-9][0-9]*\z/;
  return 0 + $value;
}

sub session_info {
  my ($self) = @_;
  return $self->_with_database(sub {
    my ($db) = @_;
    my $anon = $db->get_anonymous_config;
    my $anon_enabled = $anon->{enabled} ? true : false;
    my $auth_header = $self->req->headers->authorization // '';

    if (length $auth_header) {
      my ($token) = $auth_header =~ /\ABearer (\S+)\z/i;
      unless (defined $token && $token =~ /\A[A-Za-z0-9._-]+\z/aa) {
        $self->res->headers->www_authenticate('Bearer realm="Repositorio Admin"');
        return $self->render(status => 401, json => {
          error            => 'Authentication required',
          anonymousEnabled => $anon_enabled,
        });
      }
      my $auth = $db->authenticate_bearer($token, $self->config);
      unless ($auth) {
        $self->res->headers->www_authenticate('Bearer realm="Repositorio Admin"');
        return $self->render(status => 401, json => {
          error            => 'Authentication required',
          anonymousEnabled => $anon_enabled,
        });
      }
      my $is_session = ($auth->{authType} // '') eq 'session';
      return $self->render(json => {
        authenticated      => true,
        isAnonymous        => false,
        username           => $auth->{username},
        roles              => $auth->{roles},
        permissions        => _format_permissions($auth->{permissions}),
        allowedTokenScopes => $is_session ? $db->allowed_token_scopes_for_roles($auth->{roles}, 0) : [],
        anonymousEnabled   => $anon_enabled,
      });
    }

    if ($anon->{enabled}) {
      my $perms = $db->permissions_for_roles($anon->{roles}, 1);
      return $self->render(json => {
        authenticated      => false,
        isAnonymous        => true,
        username           => Rex::Repositorio::Database::ANONYMOUS_USERNAME,
        roles              => $anon->{roles},
        permissions        => _format_permissions($perms),
        allowedTokenScopes => [],
        anonymousEnabled   => true,
      });
    }

    $self->res->headers->www_authenticate('Bearer realm="Repositorio Admin"');
    return $self->render(status => 401, json => {
      error            => 'Authentication required',
      anonymousEnabled => false,
    });
  });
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
    my ($db, $username, $auth) = @_;
    my $tokens = $auth->{permissions}->{tokens_manage_all}
      ? $db->list_api_tokens
      : $db->list_api_tokens(username => $username);
    return $self->render(json => {
      tokens        => $tokens,
      username      => $username,
      allowedScopes => $db->allowed_token_scopes_for_roles($auth->{roles}, $auth->{isAnonymous}),
    });
  });
}

sub create_token {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db, $username, $auth) = @_;
    return $self->_forbidden if $auth->{isAnonymous};

    my $data = $self->req->json;
    return $self->_token_error(400, 'Ungültige Eingabedaten.') unless ref($data) eq 'HASH';

    my $name = Rex::Repositorio::Database->validate_token_name($data->{name});
    my $scope = $data->{scope} // 'infrastructure';
    my $days = $data->{expiresInDays};
    $days = Rex::Repositorio::Database->DEFAULT_TOKEN_DAYS if !defined($days) || $days eq '';

    return $self->_token_error(400, 'Gib einen Token-Namen mit 1 bis 120 Zeichen ein.')
      unless defined $name;
    return $self->_token_error(400, 'Wähle als Scope „infrastructure“, „repository“ oder „admin“.')
      unless !ref($scope) && ($scope eq 'infrastructure' || $scope eq 'repository' || $scope eq 'admin');
    my $allowed = $db->allowed_token_scopes_for_roles($auth->{roles}, $auth->{isAnonymous});
    return $self->_forbidden unless grep { $_ eq $scope } @$allowed;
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
    my ($db, $username, $auth) = @_;
    my $id = $self->stash('id');
    return $self->_token_error(400, 'Ungültige Token-ID.')
      unless defined($id) && !ref($id) && $id =~ /\A[1-9][0-9]{0,18}\z/;
    my $revoked = $auth->{permissions}->{tokens_manage_all}
      ? $db->revoke_api_token($id)
      : $db->revoke_api_token($id, username => $username);
    return $self->_token_error(404, 'API-Token nicht gefunden.') unless $revoked;
    return $self->rendered(204);
  });
}

sub list_users {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db, $username) = @_;
    my $users = $db->list_users;
    my $anon = $db->get_anonymous_config;
    return $self->render(json => {
      users     => [map { _format_user($_) } @$users],
      anonymous => {
        enabled => $anon->{enabled} ? true : false,
        roles   => $anon->{roles},
      },
      username => $username,
    });
  });
}

sub create_user {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db) = @_;
    my $data = $self->req->json;
    return $self->_token_error(400, 'Ungültige Eingabedaten.') unless ref($data) eq 'HASH';

    my $raw_username = $data->{username};
    return $self->_token_error(400, 'Gib einen Benutzernamen mit 3 bis 64 Zeichen ein (Buchstaben, Ziffern, ., _, -).')
      if !defined($raw_username) || ref($raw_username);
    my $target = Rex::Repositorio::Database->validate_username($raw_username);
    return $self->_token_error(400, 'Gib einen Benutzernamen mit 3 bis 64 Zeichen ein (Buchstaben, Ziffern, ., _, -).')
      unless defined $target;
    return $self->_token_error(400, 'Der Benutzername „anonymous“ ist für das Systemkonto reserviert.')
      if $target eq Rex::Repositorio::Database::ANONYMOUS_USERNAME;

    my $password = $data->{password};
    return $self->_token_error(400, 'Das Passwort muss zwischen 12 und 256 Zeichen lang sein.')
      unless defined($password) && !ref($password) && length($password) >= 12 && length($password) <= 256;

    my $roles = Rex::Repositorio::Database->valid_user_roles($data->{roles});
    return $self->_token_error(400, 'Wähle mindestens eine gültige Rolle aus.') unless $roles;

    my $disabled = 0;
    if (exists $data->{disabled}) {
      return $self->_token_error(400, 'Ungültiger Kontostatus.') unless _is_json_bool($data->{disabled});
      $disabled = $data->{disabled} ? 1 : 0;
    }

    my ($created, $error);
    try {
      $created = $db->create_user($target, $password, roles => $roles, disabled => $disabled);
    } catch {
      $error = $_;
    };
    if (defined $error) {
      return $self->_token_error(409, 'Dieser Benutzername existiert bereits.') if $error =~ /already exists/i;
      return $self->_token_error(400, 'Der Benutzername „anonymous“ ist für das Systemkonto reserviert.') if $error =~ /reserved/i;
      $self->app->log->error('Repositorio user creation failed');
      return $self->_token_error(500, 'Das Benutzerkonto konnte nicht angelegt werden.');
    }
    return $self->render(status => 201, json => _format_user($created));
  });
}

sub update_user {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db, $actor, $auth) = @_;
    my $target = Rex::Repositorio::Database->validate_username($self->stash('username'));
    return $self->_token_error(400, 'Ungültiger Benutzername.') unless defined $target;
    return $self->_token_error(400, 'Konfiguriere „anonymous“ über das Systemkonto.')
      if $target eq Rex::Repositorio::Database::ANONYMOUS_USERNAME;

    my $data = $self->req->json;
    return $self->_token_error(400, 'Ungültige Eingabedaten.') unless ref($data) eq 'HASH';

    my %opts;
    if (exists $data->{roles}) {
      my $roles = Rex::Repositorio::Database->valid_user_roles($data->{roles});
      return $self->_token_error(400, 'Wähle mindestens eine gültige Rolle aus.') unless $roles;
      if (!$auth->{isAnonymous} && $target eq $actor && !(grep { $_ eq 'admin' } @$roles)) {
        return $self->_token_error(400, 'Du kannst dir die Admin-Rolle nicht selbst entziehen.');
      }
      $opts{roles} = $roles;
    }
    if (exists $data->{disabled}) {
      return $self->_token_error(400, 'Ungültiger Kontostatus.') unless _is_json_bool($data->{disabled});
      my $disabled = $data->{disabled} ? 1 : 0;
      if (!$auth->{isAnonymous} && $target eq $actor && $disabled) {
        return $self->_token_error(400, 'Du kannst dein eigenes Konto nicht sperren.');
      }
      $opts{disabled} = $disabled;
    }
    if (exists $data->{password} && defined($data->{password}) && $data->{password} ne '') {
      my $pw = $data->{password};
      return $self->_token_error(400, 'Das Passwort muss zwischen 12 und 256 Zeichen lang sein.')
        unless !ref($pw) && length($pw) >= 12 && length($pw) <= 256;
      $opts{password} = $pw;
    }
    if (exists $data->{revokeSessions}) {
      return $self->_token_error(400, 'Ungültige Sitzungsoption.') unless _is_json_bool($data->{revokeSessions});
      $opts{revoke_sessions} = $data->{revokeSessions} ? 1 : 0;
    }

    my ($updated, $error);
    try {
      $updated = $db->update_user($target, %opts);
    } catch {
      $error = $_;
    };
    if (defined $error) {
      return $self->_token_error(409, 'Der letzte aktive Administrator kann weder gesperrt noch herabgestuft werden.')
        if $error =~ /last active administrator/i;
      $self->app->log->error('Repositorio user update failed');
      return $self->_token_error(500, 'Das Benutzerkonto konnte nicht aktualisiert werden.');
    }
    return $self->_token_error(404, 'Benutzer nicht gefunden.') unless $updated;
    return $self->render(json => _format_user($updated));
  });
}

sub delete_user {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db, $actor, $auth) = @_;
    my $target = Rex::Repositorio::Database->validate_username($self->stash('username'));
    return $self->_token_error(400, 'Ungültiger Benutzername.') unless defined $target;
    return $self->_token_error(400, 'Das Systemkonto „anonymous“ kann nicht gelöscht werden.')
      if $target eq Rex::Repositorio::Database::ANONYMOUS_USERNAME;
    return $self->_token_error(400, 'Du kannst dein eigenes Konto nicht löschen.')
      if !$auth->{isAnonymous} && $target eq $actor;

    my ($deleted, $error);
    try {
      $deleted = $db->delete_user($target);
    } catch {
      $error = $_;
    };
    if (defined $error) {
      return $self->_token_error(409, 'Der letzte aktive Administrator kann nicht gelöscht werden.')
        if $error =~ /last active administrator/i;
      $self->app->log->error('Repositorio user deletion failed');
      return $self->_token_error(500, 'Das Benutzerkonto konnte nicht gelöscht werden.');
    }
    return $self->_token_error(404, 'Benutzer nicht gefunden.') unless defined $deleted;
    return $self->rendered(204);
  });
}

sub update_anonymous {
  my ($self) = @_;
  return $self->_with_auth(sub {
    my ($db) = @_;
    my $data = $self->req->json;
    return $self->_token_error(400, 'Ungültige Eingabedaten.') unless ref($data) eq 'HASH';
    return $self->_token_error(400, 'Ungültiger Status für anonymous.')
      unless exists $data->{enabled} && _is_json_bool($data->{enabled});

    my $enabled = $data->{enabled} ? 1 : 0;
    my $roles = Rex::Repositorio::Database->valid_anonymous_roles($data->{roles});
    return $self->_token_error(400, 'Wähle gültige Rollen für das Systemkonto anonymous aus.') unless defined $roles;
    return $self->_token_error(400, 'Wähle mindestens eine Rolle, solange der anonyme Zugriff aktiv ist.')
      if $enabled && !@$roles;

    my $saved = $db->set_anonymous_config($enabled, $roles);
    return $self->render(json => {
      enabled => $saved->{enabled} ? true : false,
      roles   => $saved->{roles},
    });
  });
}

sub _is_json_bool {
  my ($value) = @_;
  return JSON::XS::is_bool($value) || (!ref($value) && defined($value) && ($value eq '0' || $value eq '1'));
}

sub _format_user {
  my ($user) = @_;
  return {
    username      => $user->{username},
    roles         => $user->{roles},
    status        => $user->{status},
    locked        => $user->{locked} ? true : false,
    apiTokenCount => 0 + ($user->{apiTokenCount} // 0),
    lastLoginAt   => $user->{lastLoginAt},
    createdAt     => $user->{createdAt},
  };
}

sub _format_permissions {
  my ($perms) = @_;
  return {
    repositoriesRead     => $perms->{repositories_read} ? true : false,
    repositoriesManage   => $perms->{repositories_manage} ? true : false,
    statisticsRead       => $perms->{statistics_read} ? true : false,
    statisticsManage     => $perms->{statistics_manage} ? true : false,
    registryRead         => $perms->{registry_read} ? true : false,
    registryManage       => $perms->{registry_manage} ? true : false,
    securityRead         => $perms->{security_read} ? true : false,
    securityManage       => $perms->{security_manage} ? true : false,
    infrastructureRead   => $perms->{infrastructure_read} ? true : false,
    infrastructureManage => $perms->{infrastructure_manage} ? true : false,
    tokensAccess         => $perms->{tokens_access} ? true : false,
    tokensManageAll      => $perms->{tokens_manage_all} ? true : false,
    usersManage          => $perms->{users_manage} ? true : false,
  };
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
  my $auth_header = $self->req->headers->authorization // '';
  my $has_header = length($auth_header) > 0;
  my ($token) = $auth_header =~ /\ABearer (\S+)\z/i;
  if ($has_header && !defined $token) {
    $self->_unauthorized;
    return 0;
  }

  my $has_db = defined Rex::Repositorio::Database->connection_dsn($self->config);
  unless ($has_db) {
    if ($has_header && $self->stash('allow_legacy_inventory_token')) {
      my $expected = $ENV{REPOSITORIO_ADMIN_TOKEN} // '';
      if (length($expected) && secure_compare($token, $expected)) {
        $self->stash(auth => {
          authType    => 'legacy_inventory_token',
          isAnonymous => 0,
          permissions => Rex::Repositorio::Database->permissions_for_jwt_scope('admin'),
        });
        return 1;
      }
    }
    $self->_unauthorized;
    return 0;
  }

  if ($has_header && $token !~ /\A[A-Za-z0-9._-]+\z/aa) {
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

  my $auth;
  if ($has_header) {
    $auth = try {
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
  }
  else {
    my $anon = try {
      $db->get_anonymous_config;
    } catch {
      $self->app->log->error('Repositorio admin request failed while using PostgreSQL');
      $self->render(status => 503, json => {error => 'Administration unavailable'});
      return undef;
    };
    return 0 unless ref($anon) eq 'HASH';
    unless ($anon->{enabled}) {
      $self->_unauthorized;
      return 0;
    }
    $auth = {
      username    => Rex::Repositorio::Database::ANONYMOUS_USERNAME,
      roles       => $anon->{roles},
      authType    => 'anonymous',
      isAnonymous => 1,
      permissions => $db->permissions_for_roles($anon->{roles}, 1),
    };
  }

  my $required_permission = $self->stash('required_permission') // 'users_manage';
  unless ($auth->{permissions}->{$required_permission}) {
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
  return $self->render(status => 403, json => {error => 'Insufficient permissions'});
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
