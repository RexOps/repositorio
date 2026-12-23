package Rex::Repositorio::Database;

use strict;
use warnings;
use Digest::SHA 'sha256_hex';
use Encode 'encode_utf8';
use JSON::XS ();
use Rex::Repositorio::Errata::Catalog;
use Rex::Repositorio::Errata::OSV;
use Rex::Repositorio::Infrastructure;
use Rex::Repositorio::JWT;
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);
use Try::Tiny;

# VERSION

use constant {
  SESSION_SECONDS         => 8 * 60 * 60,
  DEFAULT_TOKEN_DAYS      => 90,
  MIN_TOKEN_DAYS          => 1,
  MAX_TOKEN_DAYS          => 365,
  MAX_TOKEN_NAME_LENGTH   => 120,
  LAST_USED_TOUCH_SECONDS => 60,
  ANONYMOUS_USERNAME      => 'anonymous',
};

my @USER_ROLES      = qw(admin repository_manager service_tree_manager);
my @ANONYMOUS_ROLES = qw(read_only admin repository_manager service_tree_manager);
my @TOKEN_SCOPES    = qw(admin repository infrastructure);
my %USER_ROLE_SET   = map { $_ => 1 } @USER_ROLES;
my %ANON_ROLE_SET   = map { $_ => 1 } @ANONYMOUS_ROLES;
my %TOKEN_SCOPE_SET = map { $_ => 1 } @TOKEN_SCOPES;

my $USER_FIELDS = q{
  a.username,
  a.roles,
  a.disabled_at,
  CASE WHEN a.locked_until > CURRENT_TIMESTAMP THEN 1 ELSE 0 END AS locked,
  to_char(a.last_login_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS "lastLoginAt",
  to_char(a.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS "createdAt"
};

my $DUMMY_PASSWORD_HASH =
  '$argon2id$v=19$m=65536,t=3,p=1$5unDrKDpR7I48Y0lnf9rEg$psq6wdltUVeVh+0Vq9fXxBVND1EXnfB88CyPgcr076U';

my $operation_state = q{
  CASE WHEN (state = 'queued' AND created_at < CURRENT_TIMESTAMP - INTERVAL '2 minutes')
    OR (state IN ('running', 'cancelling') AND NOT EXISTS (
      SELECT 1 FROM pg_stat_activity WHERE pid = worker_pid AND backend_start = worker_start
    )) THEN 'interrupted' ELSE state END
};
my $operation_fields = qq{id::text, repository, kind, $operation_state AS state, message,
  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS "createdAt"};

sub connection_dsn {
  my ($class, $config) = @_;
  return $ENV{REPOSITORIO_DB_DSN} if length($ENV{REPOSITORIO_DB_DSN} // '');
  return unless $config && exists $config->{DatabaseName};

  my $name = $config->{DatabaseName};
  my $host = $config->{DatabaseHost} // '127.0.0.1';
  my $port = $config->{DatabasePort} // 5432;
  my $sslmode = $config->{DatabaseSSLMode};
  die "DatabaseName must contain only letters, digits, dots, underscores or hyphens\n"
    unless defined $name && !ref($name) && $name =~ /\A[A-Za-z0-9._-]+\z/;
  die "DatabaseHost must be a hostname or IP address\n"
    unless !ref($host) && $host =~ /\A[A-Za-z0-9._:-]+\z/;
  die "DatabasePort must be an integer between 1 and 65535\n"
    unless !ref($port) && $port =~ /\A[1-9][0-9]{0,4}\z/ && $port <= 65535;
  die "Invalid DatabaseSSLMode\n"
    if defined $sslmode && (ref($sslmode) || $sslmode !~ /\A(?:disable|allow|prefer|require|verify-ca|verify-full)\z/);

  my $dsn = "dbi:Pg:dbname=$name;host=$host;port=$port";
  return defined $sslmode ? "$dsn;sslmode=$sslmode" : $dsn;
}

sub connect {
  my ($class, $config) = @_;
  my $dsn = $class->connection_dsn($config);
  die "Configure DatabaseName in repositorio.conf or set REPOSITORIO_DB_DSN to a dbi:Pg: connection string\n"
    unless defined $dsn && $dsn =~ /\Adbi:Pg:/i;
  my $user = $ENV{REPOSITORIO_DB_USER};
  $user //= $config->{DatabaseUser} if $config && !length($ENV{REPOSITORIO_DB_DSN} // '');

  require DBI;
  my $dbh = DBI->connect($dsn, $user, $ENV{REPOSITORIO_DB_PASSWORD}, {
    RaiseError => 1,
    PrintError => 0,
    AutoCommit => 1,
    AutoInactiveDestroy => 1,
    pg_enable_utf8 => 1,
  });
  return bless {dbh => $dbh}, $class;
}

sub connect_from_env { return shift->connect }

sub initialize {
  my ($self) = @_;
  $self->_transaction(sub {
    my ($dbh) = @_;
    $dbh->selectrow_array('SELECT pg_advisory_xact_lock(735979, 1)');
    $dbh->do(q{
      CREATE TABLE IF NOT EXISTS repositorio_repositories (
        name text PRIMARY KEY,
        settings jsonb NOT NULL CHECK (jsonb_typeof(settings) = 'object')
      )
    });
    $dbh->do(q{
      CREATE TABLE IF NOT EXISTS repositorio_admins (
        username text PRIMARY KEY,
        password_hash text NOT NULL,
        failed_logins integer NOT NULL DEFAULT 0,
        locked_until timestamptz,
        roles jsonb NOT NULL DEFAULT '["admin"]'::jsonb,
        disabled_at timestamptz,
        last_login_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
      )
    });
    $dbh->do(q{ALTER TABLE repositorio_admins ADD COLUMN IF NOT EXISTS roles jsonb NOT NULL DEFAULT '["admin"]'::jsonb});
    $dbh->do(q{ALTER TABLE repositorio_admins ADD COLUMN IF NOT EXISTS disabled_at timestamptz});
    $dbh->do(q{ALTER TABLE repositorio_admins ADD COLUMN IF NOT EXISTS last_login_at timestamptz});
    $dbh->do(q{ALTER TABLE repositorio_admins ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP});
    $dbh->do(q{
      CREATE TABLE IF NOT EXISTS repositorio_sessions (
        token_hash text PRIMARY KEY,
        username text NOT NULL REFERENCES repositorio_admins (username) ON DELETE CASCADE,
        expires_at timestamptz NOT NULL
      )
    });
    $dbh->do(q{
      CREATE INDEX IF NOT EXISTS repositorio_sessions_expiry
        ON repositorio_sessions (expires_at)
    });
    $dbh->do(q{
      CREATE TABLE IF NOT EXISTS repositorio_settings (
        key text PRIMARY KEY,
        value text NOT NULL
      )
    });
    $dbh->do(q{
      INSERT INTO repositorio_settings (key, value)
      VALUES ('anonymous_access', '{"enabled":false,"roles":["read_only"]}')
      ON CONFLICT (key) DO NOTHING
    });
    $dbh->do(q{
      CREATE TABLE IF NOT EXISTS repositorio_api_tokens (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        jti text NOT NULL UNIQUE,
        name text NOT NULL,
        username text NOT NULL REFERENCES repositorio_admins (username) ON DELETE CASCADE,
        scope text NOT NULL CHECK (scope IN ('admin', 'repository', 'infrastructure')),
        created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
        expires_at timestamptz NOT NULL,
        last_used_at timestamptz,
        revoked_at timestamptz
      )
    });
    $dbh->do(q{ALTER TABLE repositorio_api_tokens DROP CONSTRAINT IF EXISTS repositorio_api_tokens_scope_check});
    $dbh->do(q{
      ALTER TABLE repositorio_api_tokens
        ADD CONSTRAINT repositorio_api_tokens_scope_check
        CHECK (scope IN ('admin', 'repository', 'infrastructure'))
    });
    $dbh->do(q{
      CREATE INDEX IF NOT EXISTS repositorio_api_tokens_username
        ON repositorio_api_tokens (username, id DESC)
    });
    $dbh->do(q{
      CREATE INDEX IF NOT EXISTS repositorio_api_tokens_expiry
        ON repositorio_api_tokens (expires_at)
    });
    $dbh->do(q{
      CREATE TABLE IF NOT EXISTS repositorio_operations (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        repository text NOT NULL,
        kind text NOT NULL,
        state text NOT NULL DEFAULT 'queued',
        message text,
        bytes bigint,
        created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
        finished_at timestamptz,
        worker_pid integer,
        worker_start timestamptz
      )
    });
    $dbh->do(q{
      CREATE INDEX IF NOT EXISTS repositorio_operations_repository
        ON repositorio_operations (repository, id DESC)
    });
    $dbh->do(q{ALTER TABLE repositorio_operations ADD COLUMN IF NOT EXISTS progress jsonb});
    $dbh->do(q{
      CREATE TABLE IF NOT EXISTS repositorio_osv_catalogs (
        ecosystem text PRIMARY KEY,
        releases jsonb NOT NULL DEFAULT '[]',
        package_count integer NOT NULL DEFAULT 0,
        imported_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
      )
    });
    $dbh->do(q{
      CREATE TABLE IF NOT EXISTS repositorio_osv_catalog_entries (
        ecosystem text NOT NULL REFERENCES repositorio_osv_catalogs (ecosystem) ON DELETE CASCADE,
        package_key text NOT NULL,
        release text NOT NULL,
        advisory_id text NOT NULL,
        entry_number integer NOT NULL,
        advisory jsonb NOT NULL,
        PRIMARY KEY (ecosystem, package_key, release, advisory_id, entry_number)
      )
    });
    Rex::Repositorio::Infrastructure->initialize($dbh);
    return 1;
  });
}

sub infrastructure {
  my ($self) = @_;
  return Rex::Repositorio::Infrastructure->new($self->{dbh});
}

sub replace_osv_catalog {
  my ($self, $ecosystem, $archive) = @_;
  my $json = JSON::XS->new;
  return $self->_transaction(sub {
    my ($dbh) = @_;
    $dbh->do(q{
      INSERT INTO repositorio_osv_catalogs (ecosystem) VALUES (?) ON CONFLICT DO NOTHING
    }, undef, $ecosystem);
    $dbh->selectrow_array('SELECT ecosystem FROM repositorio_osv_catalogs WHERE ecosystem = ? FOR UPDATE', undef, $ecosystem);
    $dbh->do('DELETE FROM repositorio_osv_catalog_entries WHERE ecosystem = ?', undef, $ecosystem);

    my $insert = $dbh->prepare(q{
      INSERT INTO repositorio_osv_catalog_entries (ecosystem, package_key, release, advisory_id, entry_number, advisory)
      SELECT ?, package_key, release, advisory_id, entry_number, advisory
      FROM jsonb_to_recordset(CAST(? AS jsonb)) AS entry(
        package_key text, release text, advisory_id text, entry_number integer, advisory jsonb
      )
      ON CONFLICT DO NOTHING
    });
    my (@batch, %packages, %releases);
    my $flush = sub {
      return unless @batch;
      $insert->execute($ecosystem, $json->encode(\@batch));
      @batch = ();
    };
    Rex::Repositorio::Errata::OSV::each_advisory($archive, $ecosystem, sub {
      my ($name, $release, $advisory, $position) = @_;
      my $key = Rex::Repositorio::Errata::Catalog::package_key($ecosystem, $name);
      $packages{$key} = $releases{$release} = 1;
      $advisory->{package} = $name;
      push @batch, {
        package_key => $key, release => $release, advisory_id => $advisory->{id},
        entry_number => $position, advisory => $advisory,
      };
      $flush->() if @batch >= 100;
    }, include_releases => 1);
    die "OSV archive does not contain package data for $ecosystem\n" unless %packages;
    $flush->();
    $dbh->do(q{
      UPDATE repositorio_osv_catalogs SET releases = CAST(? AS jsonb), package_count = ?, imported_at = clock_timestamp()
      WHERE ecosystem = ?
    }, undef, $json->encode([sort keys %releases]), scalar(keys %packages), $ecosystem);
    return scalar keys %packages;
  });
}

sub osv_catalogs {
  my ($self) = @_;
  my $rows = $self->{dbh}->selectall_arrayref(q{
    SELECT ecosystem, releases, package_count AS "packageCount",
      to_char(imported_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS "importedAt"
    FROM repositorio_osv_catalogs ORDER BY ecosystem
  }, {Slice => {}});
  $_->{releases} = JSON::XS->new->decode($_->{releases}) for @$rows;
  return $rows;
}

sub osv_catalog_entries {
  my ($self, $ecosystem, $package, $release, $limit, $offset) = @_;
  my $query = 'SELECT advisory, release FROM repositorio_osv_catalog_entries WHERE ecosystem = ? AND package_key = ?';
  my @parameters = ($ecosystem, Rex::Repositorio::Errata::Catalog::package_key($ecosystem, $package));
  if (length $release) {
    $query .= ' AND release = ?';
    push @parameters, $release;
  }
  $query .= ' ORDER BY release, advisory_id, entry_number LIMIT ? OFFSET ?';
  my $rows = $self->{dbh}->selectall_arrayref($query, {Slice => {}}, @parameters, $limit, $offset);
  return [map { {%{ JSON::XS->new->decode($_->{advisory}) }, release => $_->{release}} } @$rows];
}

sub queue_osv_catalog {
  my ($self, $scope) = @_;
  return $self->_transaction(sub {
    my ($dbh) = @_;
    $dbh->selectrow_array('SELECT pg_advisory_xact_lock(735981, hashtext(?))', undef, $scope);
    my ($active) = $dbh->selectrow_array(qq{
      SELECT 1 FROM repositorio_operations
      WHERE repository = ? AND kind = 'osv_catalog' AND ($operation_state) IN ('queued', 'running') LIMIT 1
    }, undef, $scope);
    return if $active;
    return $self->_insert_operation($scope, 'osv_catalog');
  });
}

sub osv_catalog_jobs {
  my ($self) = @_;
  return $self->{dbh}->selectall_arrayref(qq{
    SELECT DISTINCT ON (repository) $operation_fields
    FROM repositorio_operations WHERE kind = 'osv_catalog' ORDER BY repository, repositorio_operations.id DESC
  }, {Slice => {}});
}

sub repositories {
  my ($self) = @_;
  my $json = JSON::XS->new;
  my $rows = $self->{dbh}->selectall_arrayref('SELECT name, settings FROM repositorio_repositories');
  return {map { $_->[0] => $json->decode($_->[1]) } @$rows};
}

sub import_repositories {
  my ($self, $repositories) = @_;
  my $json = JSON::XS->new->canonical;
  return $self->_transaction(sub {
    my ($dbh) = @_;
    my $upsert = $dbh->prepare(q{
      INSERT INTO repositorio_repositories (name, settings) VALUES (?, CAST(? AS jsonb))
      ON CONFLICT (name) DO UPDATE SET settings = EXCLUDED.settings
    });
    for my $name (sort keys %$repositories) {
      my $settings = $repositories->{$name};
      die "Invalid repository definition for '$name'\n"
        unless length($name) && $name ne 'all' && ref($settings) eq 'HASH'
        && length($settings->{type} // '') && length($settings->{local} // '');
      $upsert->execute($name, $json->encode($settings));
    }
    return scalar keys %$repositories;
  });
}

sub create_repository {
  my ($self, $name, $settings, $sync) = @_;
  return $self->_transaction(sub {
    my ($dbh) = @_;
    my ($created) = $dbh->selectrow_array(q{
      INSERT INTO repositorio_repositories (name, settings) VALUES (?, CAST(? AS jsonb))
      ON CONFLICT (name) DO NOTHING RETURNING name
    }, undef, $name, JSON::XS->new->encode($settings));
    return unless defined $created;
    return $sync ? $self->_insert_operation($name, 'mirror') : $created;
  });
}

sub set_errata_source {
  my ($self, $name, $mode, $ecosystem) = @_;
  my %source;
  $source{errata} = $mode if length $mode;
  $source{errata_ecosystem} = $ecosystem if $mode eq 'osv';
  return scalar $self->{dbh}->selectrow_array(q{
    UPDATE repositorio_repositories SET settings = (
      CASE WHEN settings->>'errata_ecosystem' IS DISTINCT FROM CAST(? AS text)
           THEN settings - 'errata_archive' ELSE settings END
      ) - 'errata' - 'errata_ecosystem' || CAST(? AS jsonb)
     WHERE name = ? RETURNING name
  }, undef, $mode eq 'osv' ? $ecosystem : undef, JSON::XS->new->encode(\%source), $name);
}

sub set_mirror_download_settings {
  my ($self, $name, $settings) = @_;
  return scalar $self->{dbh}->selectrow_array(q{
    UPDATE repositorio_repositories
       SET settings = settings - 'ip_family' - 'download_timeout' - 'download_parallelism' || CAST(? AS jsonb)
     WHERE name = ? AND settings->>'type' IN ('Apt', 'Yum', 'OpenSuSE')
       AND coalesce(settings->>'url', '') <> ''
     RETURNING name
  }, undef, JSON::XS->new->encode($settings), $name);
}

sub queue_operation {
  my ($self, $name, $kind, $resume_id) = @_;
  return $self->_transaction(sub {
    my ($dbh) = @_;
    # Serialize operation starts for this repository across web workers and hosts.
    my ($registered) = $dbh->selectrow_array(q{
      SELECT name FROM repositorio_repositories WHERE name = ? FOR UPDATE
    }, undef, $name);
    return unless defined $registered;

    my ($deleting) = $dbh->selectrow_array(qq{
      SELECT 1 FROM repositorio_operations
       WHERE repository = ? AND kind = 'delete_mirror'
         AND ($operation_state) IN ('queued', 'running', 'cancelling')
       LIMIT 1
    }, undef, $name);
    return if $deleting;

    if ($kind eq 'delete_mirror') {
      my ($active) = $dbh->selectrow_array(qq{
        SELECT 1 FROM repositorio_operations
         WHERE repository = ? AND ($operation_state) IN ('queued', 'running', 'cancelling')
         LIMIT 1
      }, undef, $name);
      return if $active;
      return $self->_insert_operation($name, $kind);
    }

    if ($kind eq 'mirror') {
      my $latest = $dbh->selectrow_hashref(qq{
        SELECT id::text, $operation_state AS state FROM repositorio_operations
         WHERE repository = ? AND kind = 'mirror' ORDER BY repositorio_operations.id DESC LIMIT 1
      }, undef, $name);
      return if $latest && $latest->{state} =~ /\A(?:queued|running|cancelling)\z/;
      return if defined $resume_id && (!$latest || $latest->{id} ne $resume_id
        || $latest->{state} !~ /\A(?:cancelled|failed|interrupted)\z/);
    }

    return $self->_insert_operation($name, $kind);
  });
}

sub delete_repository {
  my ($self, $name) = @_;
  return scalar $self->{dbh}->selectrow_array(q{
    DELETE FROM repositorio_repositories WHERE name = ? RETURNING name
  }, undef, $name);
}

sub _insert_operation {
  my ($self, $name, $kind) = @_;
  return scalar $self->{dbh}->selectrow_array(q{
    INSERT INTO repositorio_operations (repository, kind) VALUES (?, ?) RETURNING id::text
  }, undef, $name, $kind);
}

sub mirror_operation_repository {
  my ($self, $id) = @_;
  return scalar $self->{dbh}->selectrow_array(q{
    SELECT repository FROM repositorio_operations WHERE id = ? AND kind = 'mirror'
  }, undef, $id);
}

sub cancel_mirror_operation {
  my ($self, $id) = @_;
  return scalar $self->{dbh}->selectrow_array(q{
    UPDATE repositorio_operations
       SET state = CASE WHEN state = 'queued' THEN 'cancelled' ELSE 'cancelling' END,
           finished_at = CASE WHEN state = 'queued' THEN CURRENT_TIMESTAMP END
     WHERE id = ? AND kind = 'mirror' AND state IN ('queued', 'running') RETURNING state
  }, undef, $id);
}

sub fail_operation {
  my ($self, $id, $message) = @_;
  $self->{dbh}->do(q{
    UPDATE repositorio_operations SET state = 'failed', message = ?, finished_at = CURRENT_TIMESTAMP
     WHERE id = ? AND state IN ('queued', 'running', 'cancelling')
  }, undef, $message, $id);
}

sub run_operation {
  my ($self, $id, $name, $work) = @_;
  my $dbh = $self->{dbh};
  my ($locked) = $dbh->selectrow_array(q{
    SELECT CASE WHEN pg_try_advisory_lock(735980, hashtext(?)) THEN 1 ELSE 0 END
  }, undef, $name);
  return $self->fail_operation($id, 'Für dieses Repository läuft bereits ein Auftrag.') unless $locked;

  my ($cancelled, $state, $message, $bytes, $error);
  try {
    my ($claimed) = $dbh->selectrow_array(q{
      UPDATE repositorio_operations SET state = 'running', worker_pid = pg_backend_pid(),
        worker_start = (SELECT backend_start FROM pg_stat_activity WHERE pid = pg_backend_pid())
       WHERE id = ? AND state = 'queued' AND created_at >= CURRENT_TIMESTAMP - INTERVAL '2 minutes'
       RETURNING id
    }, undef, $id);
    return unless defined $claimed;
    $dbh->do(q{
      UPDATE repositorio_operations
         SET state = 'failed', message = 'Auftrag unterbrochen.', finished_at = CURRENT_TIMESTAMP
       WHERE repository = ? AND id <> ? AND state IN ('running', 'cancelling')
    }, undef, $name, $id);

    my $next_check = 0;
    $bytes = $work->(sub {
      my ($force) = @_;
      die "Mirror sync cancelled\n" if $cancelled;
      my $now = clock_gettime(CLOCK_MONOTONIC);
      return if !$force && $now < $next_check;
      $next_check = $now + 1;
      my ($state) = $dbh->selectrow_array('SELECT state FROM repositorio_operations WHERE id = ?', undef, $id);
      if (($state // '') eq 'cancelling') {
        $cancelled = 1;
        die "Mirror sync cancelled\n";
      }
    });
    $state = 'succeeded';
  } catch {
    $error = $_;
    $state = $cancelled ? 'cancelled' : 'failed';
    $message = 'Der Auftrag ist fehlgeschlagen. Details stehen im Serverprotokoll.' unless $cancelled;
    if (ref($error) eq 'Rex::Repositorio::Repository::DownloadTimeout') {
      $message = $error->message unless $cancelled;
      $error = "$error";
    }
  } finally {
    $self->_transaction(sub {
      $dbh->do(q{
        UPDATE repositorio_operations SET state = ?, message = ?, bytes = ?, finished_at = CURRENT_TIMESTAMP
         WHERE id = ? AND state IN ('queued', 'running', 'cancelling')
      }, undef, $state, $message, $bytes, $id) if defined $state;
      # A resumable state becomes visible only after the repository lock is released.
      $dbh->selectrow_array('SELECT pg_advisory_unlock(735980, hashtext(?))', undef, $name);
    });
  };
  die $error if defined $error && !$cancelled;
}

sub operations {
  my ($self) = @_;
  my $dbh = $self->{dbh};
  my $recent = $dbh->selectall_arrayref(
    "SELECT $operation_fields FROM repositorio_operations WHERE kind <> 'osv_catalog' ORDER BY repositorio_operations.id DESC LIMIT 50", {Slice => {}});
  my $mirrors = $dbh->selectall_arrayref(qq{
    SELECT DISTINCT ON (repository) $operation_fields FROM repositorio_operations
    WHERE kind = 'mirror' ORDER BY repository, repositorio_operations.id DESC
  }, {Slice => {}});
  my $daily = $dbh->selectall_arrayref(q{
    SELECT (created_at AT TIME ZONE 'UTC')::date::text AS day,
      count(*) FILTER (WHERE state = 'succeeded')::int AS succeeded,
      count(*) FILTER (WHERE state = 'failed')::int AS failed
    FROM repositorio_operations
    WHERE kind = 'mirror' AND state IN ('succeeded', 'failed')
      AND created_at >= CURRENT_TIMESTAMP - INTERVAL '30 days'
    GROUP BY 1 ORDER BY 1
  }, {Slice => {}});
  my $storage = $dbh->selectall_arrayref(q{
    SELECT DISTINCT ON (repository) repository, bytes::text,
      to_char(finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS "measuredAt"
    FROM repositorio_operations WHERE kind = 'storage' AND state = 'succeeded'
    ORDER BY repository, id DESC
  }, {Slice => {}});
  return {recent => $recent, mirrors => $mirrors, daily => $daily, storage => $storage};
}

sub mirror_operation_details {
  my ($self, $id) = @_;
  my $operation = $self->{dbh}->selectrow_hashref(qq{
    SELECT $operation_fields, progress, NOT EXISTS (
      SELECT 1 FROM repositorio_operations newer
       WHERE newer.repository = repositorio_operations.repository
         AND newer.kind = 'mirror' AND newer.id > repositorio_operations.id
    ) AS latest
    FROM repositorio_operations WHERE id = ? AND kind = 'mirror'
  }, undef, $id);
  return unless $operation;
  $operation->{progress} = JSON::XS->new->decode($operation->{progress}) if defined $operation->{progress};
  return $operation;
}

sub save_operation_progress {
  my ($self, $id, $progress) = @_;
  $self->{dbh}->do(q{
    UPDATE repositorio_operations SET progress = CAST(? AS jsonb) WHERE id = ? AND state IN ('running', 'cancelling')
  }, undef, JSON::XS->new->encode($progress), $id);
}

sub valid_user_roles {
  my (undef, $roles) = @_;
  return unless ref($roles) eq 'ARRAY';
  my %seen;
  for my $role (@$roles) {
    return unless defined($role) && !ref($role) && $USER_ROLE_SET{$role};
    $seen{$role} = 1;
  }
  my @normalized = grep { $seen{$_} } @USER_ROLES;
  return unless @normalized;
  return \@normalized;
}

sub valid_anonymous_roles {
  my (undef, $roles) = @_;
  return unless ref($roles) eq 'ARRAY';
  my %seen;
  for my $role (@$roles) {
    return unless defined($role) && !ref($role) && $ANON_ROLE_SET{$role};
    $seen{$role} = 1;
  }
  my @normalized = grep { $seen{$_} } @ANONYMOUS_ROLES;
  return \@normalized;
}

sub permissions_for_roles {
  my (undef, $roles, $is_anonymous) = @_;
  my %has = map { $_ => 1 } @{ ref($roles) eq 'ARRAY' ? $roles : [] };
  my $any = %has ? 1 : 0;
  my $is_admin = $has{admin} ? 1 : 0;
  my $is_repo  = $has{repository_manager} ? 1 : 0;
  my $is_infra = $has{service_tree_manager} ? 1 : 0;
  return {
    repositories_read     => $any,
    repositories_manage   => ($is_admin || $is_repo) ? 1 : 0,
    statistics_read       => $any,
    statistics_manage     => $is_admin,
    registry_read         => $any,
    registry_manage       => ($is_admin || $is_repo) ? 1 : 0,
    security_read         => $any,
    security_manage       => ($is_admin || $is_repo) ? 1 : 0,
    infrastructure_read   => $any,
    infrastructure_manage => ($is_admin || $is_infra) ? 1 : 0,
    tokens_access         => (!$is_anonymous && ($is_admin || $is_repo || $is_infra)) ? 1 : 0,
    tokens_manage_all     => (!$is_anonymous && $is_admin) ? 1 : 0,
    users_manage          => $is_admin,
  };
}

sub allowed_token_scopes_for_roles {
  my (undef, $roles, $is_anonymous) = @_;
  return [] if $is_anonymous;
  my %has = map { $_ => 1 } @{ ref($roles) eq 'ARRAY' ? $roles : [] };
  return ['infrastructure', 'repository', 'admin'] if $has{admin};
  my @scopes;
  push @scopes, 'infrastructure' if $has{service_tree_manager};
  push @scopes, 'repository'     if $has{repository_manager};
  return \@scopes;
}

sub permissions_for_jwt_scope {
  my (undef, $scope) = @_;
  $scope //= '';
  if ($scope eq 'admin') {
    return {
      repositories_read     => 1,
      repositories_manage   => 1,
      statistics_read       => 1,
      statistics_manage     => 1,
      registry_read         => 1,
      registry_manage       => 1,
      security_read         => 1,
      security_manage       => 1,
      infrastructure_read   => 1,
      infrastructure_manage => 1,
      tokens_access         => 1,
      tokens_manage_all     => 1,
      users_manage          => 1,
    };
  }
  if ($scope eq 'infrastructure') {
    return {
      repositories_read     => 0,
      repositories_manage   => 0,
      statistics_read       => 0,
      statistics_manage     => 0,
      registry_read         => 0,
      registry_manage       => 0,
      security_read         => 0,
      security_manage       => 0,
      infrastructure_read   => 1,
      infrastructure_manage => 1,
      tokens_access         => 0,
      tokens_manage_all     => 0,
      users_manage          => 0,
    };
  }
  if ($scope eq 'repository') {
    return {
      repositories_read     => 1,
      repositories_manage   => 1,
      statistics_read       => 1,
      statistics_manage     => 0,
      registry_read         => 1,
      registry_manage       => 1,
      security_read         => 1,
      security_manage       => 1,
      infrastructure_read   => 0,
      infrastructure_manage => 0,
      tokens_access         => 0,
      tokens_manage_all     => 0,
      users_manage          => 0,
    };
  }
  return {
    repositories_read     => 0,
    repositories_manage   => 0,
    statistics_read       => 0,
    statistics_manage     => 0,
    registry_read         => 0,
    registry_manage       => 0,
    security_read         => 0,
    security_manage       => 0,
    infrastructure_read   => 0,
    infrastructure_manage => 0,
    tokens_access         => 0,
    tokens_manage_all     => 0,
    users_manage          => 0,
  };
}

sub _decode_roles {
  my ($raw) = @_;
  return [] unless defined $raw;
  return $raw if ref($raw) eq 'ARRAY';
  my $decoded = try { JSON::XS->new->decode($raw) };
  return ref($decoded) eq 'ARRAY' ? $decoded : [];
}

sub _format_user_row {
  my ($row) = @_;
  return unless $row;
  return {
    username      => $row->{username},
    roles         => _decode_roles($row->{roles}),
    status        => defined($row->{disabled_at}) ? 'disabled' : 'active',
    locked        => $row->{locked} ? 1 : 0,
    apiTokenCount => 0 + ($row->{apiTokenCount} // 0),
    lastLoginAt   => $row->{lastLoginAt},
    createdAt     => $row->{createdAt},
  };
}

sub create_admin {
  my ($self, $username, $password) = @_;
  $username = _username($username);
  die "Use a username with 3-64 letters, digits, dots, underscores or hyphens\n" unless defined $username;
  die "Username 'anonymous' is reserved\n" if $username eq ANONYMOUS_USERNAME;
  die "Use a password with 12-256 characters\n" unless defined $password && length($password) >= 12 && length($password) <= 256;

  my ($created) = $self->{dbh}->selectrow_array(q{
    INSERT INTO repositorio_admins (username, password_hash, roles) VALUES (?, ?, '["admin"]'::jsonb)
    ON CONFLICT (username) DO NOTHING RETURNING username
  }, undef, $username, _password_hash($password));
  die "Administrator '$username' already exists\n" unless defined $created;
  return $created;
}

sub create_user {
  my ($self, $username, $password, %opts) = @_;
  $username = _username($username);
  die "Use a username with 3-64 letters, digits, dots, underscores or hyphens\n" unless defined $username;
  die "Username 'anonymous' is reserved\n" if $username eq ANONYMOUS_USERNAME;
  die "Use a password with 12-256 characters\n" unless defined $password && length($password) >= 12 && length($password) <= 256;
  my $roles = $self->valid_user_roles($opts{roles});
  die "Select at least one valid role\n" unless $roles;

  my $disabled = $opts{disabled} ? 1 : 0;
  my $roles_json = JSON::XS->new->encode($roles);
  my ($created) = $self->{dbh}->selectrow_array(q{
    INSERT INTO repositorio_admins (username, password_hash, roles, disabled_at)
    VALUES (?, ?, CAST(? AS jsonb), CASE WHEN ?::boolean THEN CURRENT_TIMESTAMP ELSE NULL END)
    ON CONFLICT (username) DO NOTHING RETURNING username
  }, undef, $username, _password_hash($password), $roles_json, $disabled);
  die "User '$username' already exists\n" unless defined $created;
  return $self->get_user($created);
}

sub list_users {
  my ($self) = @_;
  my $rows = $self->{dbh}->selectall_arrayref(qq{
    SELECT $USER_FIELDS,
      COALESCE(tok.active_count, 0) AS "apiTokenCount"
      FROM repositorio_admins a
      LEFT JOIN (
        SELECT username, COUNT(*)::integer AS active_count
          FROM repositorio_api_tokens
         WHERE revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP
         GROUP BY username
      ) tok ON tok.username = a.username
     ORDER BY a.username ASC
  }, {Slice => {}});
  return [map { _format_user_row($_) } @$rows];
}

sub get_user {
  my ($self, $username) = @_;
  $username = _username($username);
  return unless defined $username;
  my $row = $self->{dbh}->selectrow_hashref(qq{
    SELECT $USER_FIELDS,
      (SELECT COUNT(*)::integer
         FROM repositorio_api_tokens t
        WHERE t.username = a.username
          AND t.revoked_at IS NULL
          AND t.expires_at > CURRENT_TIMESTAMP) AS "apiTokenCount"
      FROM repositorio_admins a
     WHERE a.username = ?
  }, undef, $username);
  return _format_user_row($row);
}

sub update_user {
  my ($self, $username, %opts) = @_;
  $username = _username($username);
  return unless defined $username;
  die "Use /users/anonymous to configure the anonymous system account\n" if $username eq ANONYMOUS_USERNAME;

  my $new_roles;
  if (exists $opts{roles}) {
    $new_roles = $self->valid_user_roles($opts{roles});
    die "Select at least one valid role\n" unless $new_roles;
  }

  my $new_password;
  if (exists $opts{password} && defined $opts{password} && length $opts{password}) {
    die "Use a password with 12-256 characters\n"
      unless !ref($opts{password}) && length($opts{password}) >= 12 && length($opts{password}) <= 256;
    $new_password = $opts{password};
  }

  my $password_hash = defined($new_password) ? _password_hash($new_password) : undef;

  my $updated_name = $self->_transaction(sub {
    my ($tx_dbh) = @_;
    $tx_dbh->selectrow_array('SELECT pg_advisory_xact_lock(735979, 2)');
    my $current = $tx_dbh->selectrow_hashref(q{
      SELECT username, roles, disabled_at FROM repositorio_admins WHERE username = ? FOR UPDATE
    }, undef, $username);
    return unless $current;

    my $current_roles = _decode_roles($current->{roles});
    my $was_active_admin = !defined($current->{disabled_at}) && (grep { $_ eq 'admin' } @$current_roles);

    my $target_roles = defined($new_roles) ? $new_roles : $current_roles;
    my $target_disabled = exists $opts{disabled}
      ? ($opts{disabled} ? 1 : 0)
      : (defined($current->{disabled_at}) ? 1 : 0);
    my $will_be_active_admin = !$target_disabled && (grep { $_ eq 'admin' } @$target_roles);

    if ($was_active_admin && !$will_be_active_admin) {
      my ($other_admins) = $tx_dbh->selectrow_array(q{
        SELECT COUNT(*) FROM repositorio_admins
         WHERE username <> ? AND disabled_at IS NULL AND roles ? 'admin'
      }, undef, $username);
      die "Cannot remove or disable the last active administrator\n" unless $other_admins;
    }

    my (@sets, @bind);
    if (defined $new_roles) {
      push @sets, 'roles = CAST(? AS jsonb)';
      push @bind, JSON::XS->new->encode($new_roles);
    }
    if (exists $opts{disabled}) {
      if ($target_disabled) {
        push @sets, 'disabled_at = COALESCE(disabled_at, CURRENT_TIMESTAMP)';
      } else {
        push @sets, 'disabled_at = NULL', 'failed_logins = 0', 'locked_until = NULL';
      }
    }
    if (defined $password_hash) {
      push @sets, 'password_hash = ?', 'failed_logins = 0', 'locked_until = NULL';
      push @bind, $password_hash;
    }

    if (@sets) {
      my $sql = 'UPDATE repositorio_admins SET ' . join(', ', @sets) . ' WHERE username = ?';
      $tx_dbh->do($sql, undef, @bind, $username);
    }

    if ($target_disabled || $opts{revoke_sessions}) {
      $tx_dbh->do('DELETE FROM repositorio_sessions WHERE username = ?', undef, $username);
    }
    return $username;
  });

  return unless defined $updated_name;
  return $self->get_user($updated_name);
}

sub delete_user {
  my ($self, $username) = @_;
  $username = _username($username);
  return unless defined $username;
  die "Cannot delete the anonymous system account\n" if $username eq ANONYMOUS_USERNAME;

  return $self->_transaction(sub {
    my ($tx_dbh) = @_;
    $tx_dbh->selectrow_array('SELECT pg_advisory_xact_lock(735979, 2)');
    my $current = $tx_dbh->selectrow_hashref(q{
      SELECT username, roles, disabled_at FROM repositorio_admins WHERE username = ? FOR UPDATE
    }, undef, $username);
    return unless $current;

    my $current_roles = _decode_roles($current->{roles});
    my $was_active_admin = !defined($current->{disabled_at}) && (grep { $_ eq 'admin' } @$current_roles);
    if ($was_active_admin) {
      my ($other_admins) = $tx_dbh->selectrow_array(q{
        SELECT COUNT(*) FROM repositorio_admins
         WHERE username <> ? AND disabled_at IS NULL AND roles ? 'admin'
      }, undef, $username);
      die "Cannot delete the last active administrator\n" unless $other_admins;
    }

    $tx_dbh->do('DELETE FROM repositorio_admins WHERE username = ?', undef, $username);
    return $username;
  });
}

sub get_anonymous_config {
  my ($self) = @_;
  my ($raw) = $self->{dbh}->selectrow_array("SELECT value FROM repositorio_settings WHERE key = 'anonymous_access'");
  if (defined $raw && length $raw) {
    my $decoded = try { JSON::XS->new->decode($raw) };
    if (ref($decoded) eq 'HASH') {
      my $roles = $self->valid_anonymous_roles($decoded->{roles});
      return {
        enabled => $decoded->{enabled} ? 1 : 0,
        roles   => $roles // ['read_only'],
      };
    }
  }
  return {enabled => 0, roles => ['read_only']};
}

sub set_anonymous_config {
  my ($self, $enabled, $roles) = @_;
  $enabled = $enabled ? 1 : 0;
  my $valid_roles = $self->valid_anonymous_roles($roles);
  die "Select valid roles for anonymous access\n" unless defined $valid_roles;
  die "Select at least one role for anonymous access\n" if $enabled && !@$valid_roles;

  my $payload = JSON::XS->new->encode({
    enabled => $enabled ? JSON::XS::true : JSON::XS::false,
    roles   => $valid_roles,
  });
  $self->{dbh}->do(q{
    INSERT INTO repositorio_settings (key, value) VALUES ('anonymous_access', ?)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
  }, undef, $payload);
  return {enabled => $enabled, roles => $valid_roles};
}

sub login {
  my ($self, $username, $password) = @_;
  $username = _username($username);
  return unless defined $username && defined $password && length($password) && length($password) <= 256;

  require Crypt::Argon2;
  if ($username eq ANONYMOUS_USERNAME) {
    Crypt::Argon2::argon2id_verify($DUMMY_PASSWORD_HASH, encode_utf8($password));
    return;
  }

  my $dbh = $self->{dbh};
  my $account = $dbh->selectrow_hashref(q{
    SELECT password_hash, roles, disabled_at,
      CASE WHEN locked_until > CURRENT_TIMESTAMP THEN 1 ELSE 0 END AS locked
      FROM repositorio_admins WHERE username = ?
  }, undef, $username);
  return if $account && ($account->{locked} || defined $account->{disabled_at});

  unless ($account) {
    Crypt::Argon2::argon2id_verify($DUMMY_PASSWORD_HASH, encode_utf8($password));
    return;
  }

  my $valid = Crypt::Argon2::argon2id_verify($account->{password_hash}, encode_utf8($password));

  return $self->_transaction(sub {
    my ($tx_dbh) = @_;
    my $current = $tx_dbh->selectrow_hashref(q{
      SELECT password_hash, roles, disabled_at,
        CASE WHEN locked_until > CURRENT_TIMESTAMP THEN 1 ELSE 0 END AS locked
        FROM repositorio_admins WHERE username = ? FOR UPDATE
    }, undef, $username);
    return unless $current && !$current->{locked} && !defined($current->{disabled_at})
      && $current->{password_hash} eq $account->{password_hash};

    unless ($valid) {
      $tx_dbh->do(q{
        UPDATE repositorio_admins
           SET failed_logins = CASE WHEN failed_logins >= 4 THEN 0 ELSE failed_logins + 1 END,
               locked_until = CASE WHEN failed_logins >= 4 THEN CURRENT_TIMESTAMP + INTERVAL '15 minutes' END
         WHERE username = ?
      }, undef, $username);
      return;
    }

    require Crypt::URandom;
    my $token = unpack 'H*', Crypt::URandom::urandom(32);
    $tx_dbh->do(q{
      UPDATE repositorio_admins
         SET failed_logins = 0, locked_until = NULL, last_login_at = CURRENT_TIMESTAMP
       WHERE username = ?
    }, undef, $username);
    $tx_dbh->do('DELETE FROM repositorio_sessions WHERE expires_at <= CURRENT_TIMESTAMP');
    $tx_dbh->do(q{
      INSERT INTO repositorio_sessions (token_hash, username, expires_at)
      VALUES (?, ?, CURRENT_TIMESTAMP + CAST(? AS integer) * INTERVAL '1 second')
    }, undef, sha256_hex($token), $username, SESSION_SECONDS);
    return {
      token     => $token,
      expiresIn => SESSION_SECONDS,
      username  => $username,
      roles     => _decode_roles($current->{roles}),
    };
  });
}

sub _normalize_session_token {
  my ($token) = @_;
  return unless defined $token && !ref($token) && $token =~ /\A[0-9a-f]{64}\z/i;
  return lc $token;
}

sub session_account {
  my ($self, $token) = @_;
  $token = _normalize_session_token($token);
  return unless defined $token;
  my $row = $self->{dbh}->selectrow_hashref(q{
    SELECT a.username, a.roles
      FROM repositorio_sessions s
      JOIN repositorio_admins a ON a.username = s.username
     WHERE s.token_hash = ?
       AND s.expires_at > CURRENT_TIMESTAMP
       AND a.disabled_at IS NULL
  }, undef, sha256_hex($token));
  return unless $row;
  return {
    username => $row->{username},
    roles    => _decode_roles($row->{roles}),
  };
}

sub session_user {
  my ($self, $token) = @_;
  my $account = $self->session_account($token);
  return $account ? $account->{username} : undef;
}

sub revoke_session {
  my ($self, $token) = @_;
  $token = _normalize_session_token($token);
  return unless defined $token;
  $self->{dbh}->do('DELETE FROM repositorio_sessions WHERE token_hash = ?', undef, sha256_hex($token));
}

sub jwt_secret {
  my ($self, $config) = @_;
  my $env_secret = $ENV{REPOSITORIO_JWT_SECRET};
  if (defined $env_secret && length $env_secret) {
    die 'REPOSITORIO_JWT_SECRET must be at least ' . Rex::Repositorio::JWT->MIN_SECRET_BYTES . " bytes\n"
      if length($env_secret) < Rex::Repositorio::JWT->MIN_SECRET_BYTES;
    return $env_secret;
  }

  my $conf_secret = ref($config) eq 'HASH' ? $config->{JwtSecret} : undef;
  if (defined $conf_secret && !ref($conf_secret) && length $conf_secret) {
    die 'JwtSecret must be at least ' . Rex::Repositorio::JWT->MIN_SECRET_BYTES . " bytes\n"
      if length($conf_secret) < Rex::Repositorio::JWT->MIN_SECRET_BYTES;
    return $conf_secret;
  }

  my ($secret) = $self->{dbh}->selectrow_array("SELECT value FROM repositorio_settings WHERE key = 'jwt_secret'");
  return $secret if defined $secret && length($secret) >= Rex::Repositorio::JWT->MIN_SECRET_BYTES;

  require Crypt::URandom;
  my $generated = unpack 'H*', Crypt::URandom::urandom(32);
  $self->{dbh}->do(q{
    INSERT INTO repositorio_settings (key, value) VALUES ('jwt_secret', ?)
    ON CONFLICT (key) DO NOTHING
  }, undef, $generated);
  ($secret) = $self->{dbh}->selectrow_array("SELECT value FROM repositorio_settings WHERE key = 'jwt_secret'");
  return $secret;
}

sub create_api_token {
  my ($self, $username, $name, %opts) = @_;
  $username = _username($username);
  die "Use a valid administrator username\n" unless defined $username;

  $name = _token_name($name);
  die "Use a token name with 1-120 characters\n" unless defined $name;

  my $scope = $opts{scope} // 'infrastructure';
  die "Token scope must be 'infrastructure', 'repository', or 'admin'\n"
    unless !ref($scope) && $TOKEN_SCOPE_SET{$scope};

  my $days = $opts{expires_in_days} // DEFAULT_TOKEN_DAYS;
  die 'Token expiration must be an integer between ' . MIN_TOKEN_DAYS . ' and ' . MAX_TOKEN_DAYS . " days\n"
    unless defined($days) && !ref($days) && $days =~ /\A[0-9]+\z/
    && $days >= MIN_TOKEN_DAYS && $days <= MAX_TOKEN_DAYS;

  my ($exists) = $self->{dbh}->selectrow_array(
    'SELECT 1 FROM repositorio_admins WHERE username = ? AND disabled_at IS NULL',
    undef, $username,
  );
  die "Active user '$username' does not exist\n" unless $exists;

  require Crypt::URandom;
  my $jti = unpack 'H*', Crypt::URandom::urandom(16);
  my $now = time;
  my $exp = $now + ($days * 86400);
  my $secret = $self->jwt_secret($opts{config});
  my $jwt = Rex::Repositorio::JWT->encode({
    iss   => Rex::Repositorio::JWT->ISSUER,
    sub   => $username,
    jti   => $jti,
    scope => $scope,
    iat   => $now,
    exp   => $exp,
  }, $secret);

  my $row = $self->{dbh}->selectrow_hashref(q{
    INSERT INTO repositorio_api_tokens (jti, name, username, scope, expires_at)
    VALUES (?, ?, ?, ?, to_timestamp(?))
    RETURNING id::text, name, username, scope,
      to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS "createdAt",
      to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS "expiresAt"
  }, undef, $jti, $name, $username, $scope, $exp);

  $row->{status} = 'active';
  $row->{lastUsedAt} = undef;
  $row->{revokedAt} = undef;
  $row->{token} = $jwt;
  return $row;
}

sub list_api_tokens {
  my ($self, %opts) = @_;
  my ($where, @bind) = ('');
  if (defined $opts{username}) {
    $where = 'WHERE username = ?';
    @bind = (_username($opts{username}) // '');
  }
  return $self->{dbh}->selectall_arrayref(qq{
    SELECT id::text, name, username, scope,
      CASE
        WHEN revoked_at IS NOT NULL THEN 'revoked'
        WHEN expires_at <= CURRENT_TIMESTAMP THEN 'expired'
        ELSE 'active'
      END AS status,
      to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS "createdAt",
      to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS "expiresAt",
      to_char(last_used_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS "lastUsedAt",
      to_char(revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS "revokedAt"
      FROM repositorio_api_tokens
     $where
     ORDER BY id DESC
  }, {Slice => {}}, @bind);
}

sub revoke_api_token {
  my ($self, $id, %opts) = @_;
  return unless defined($id) && !ref($id) && $id =~ /\A[1-9][0-9]{0,18}\z/;
  my ($where, @bind) = ('WHERE id = ?', $id);
  if (defined $opts{username}) {
    $where .= ' AND username = ?';
    push @bind, (_username($opts{username}) // '');
  }
  my ($revoked) = $self->{dbh}->selectrow_array(qq{
    UPDATE repositorio_api_tokens
       SET revoked_at = COALESCE(revoked_at, CURRENT_TIMESTAMP)
     $where
    RETURNING id::text
  }, undef, @bind);
  return $revoked;
}

sub authenticate_bearer {
  my ($self, $token, $config) = @_;
  return unless defined $token && !ref($token) && length($token);

  if (defined(my $normalized = _normalize_session_token($token))) {
    my $account = $self->session_account($normalized);
    return unless $account;
    return {
      username    => $account->{username},
      roles       => $account->{roles},
      authType    => 'session',
      isAnonymous => 0,
      permissions => $self->permissions_for_roles($account->{roles}, 0),
    };
  }

  return unless $token =~ /\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/;
  my $secret = try { $self->jwt_secret($config) };
  return unless defined $secret;

  my $claims = Rex::Repositorio::JWT->decode($token, $secret);
  return unless $claims;

  my $row = $self->{dbh}->selectrow_hashref(q{
    SELECT t.id::text, t.username, t.scope, a.roles
      FROM repositorio_api_tokens t
      JOIN repositorio_admins a ON a.username = t.username
     WHERE t.jti = ? AND t.username = ? AND t.scope = ?
       AND t.revoked_at IS NULL AND t.expires_at > CURRENT_TIMESTAMP
       AND a.disabled_at IS NULL
  }, undef, $claims->{jti}, $claims->{sub}, $claims->{scope});
  return unless $row;

  my $user_roles = _decode_roles($row->{roles});
  my $allowed_scopes = $self->allowed_token_scopes_for_roles($user_roles, 0);
  return unless grep { $_ eq $row->{scope} } @$allowed_scopes;

  $self->{dbh}->do(q{
    UPDATE repositorio_api_tokens
       SET last_used_at = CURRENT_TIMESTAMP
     WHERE id = ?
       AND (last_used_at IS NULL OR last_used_at < CURRENT_TIMESTAMP - CAST(? AS integer) * INTERVAL '1 second')
  }, undef, $row->{id}, LAST_USED_TOUCH_SECONDS);

  return {
    username    => $row->{username},
    scope       => $row->{scope},
    roles       => $user_roles,
    authType    => 'jwt',
    tokenId     => $row->{id},
    isAnonymous => 0,
    permissions => $self->permissions_for_jwt_scope($row->{scope}),
  };
}

sub validate_username {
  my (undef, $value) = @_;
  return _username($value);
}

sub validate_token_name {
  my (undef, $value) = @_;
  return _token_name($value);
}

sub _token_name {
  my ($value) = @_;
  return if !defined($value) || ref($value) || $value =~ /[\x00-\x1f\x7f]/;
  $value =~ s/\A\s+|\s+\z//g;
  return length($value) && length($value) <= MAX_TOKEN_NAME_LENGTH ? $value : undef;
}

sub _username {
  my ($value) = @_;
  return unless defined $value && $value =~ /\A[a-z0-9][a-z0-9_.-]{2,63}\z/iaa;
  return lc $value;
}

sub _password_hash {
  my ($password) = @_;
  require Crypt::Argon2;
  require Crypt::URandom;
  return Crypt::Argon2::argon2id_pass(encode_utf8($password), Crypt::URandom::urandom(16), 3, '64M', 1, 32);
}

sub _transaction {
  my ($self, $callback) = @_;
  my $dbh = $self->{dbh};
  $dbh->begin_work;
  return try {
    my $result = $callback->($dbh);
    $dbh->commit;
    return $result;
  } catch {
    my $error = $_;
    try { $dbh->rollback };
    die $error;
  };
}

1;
