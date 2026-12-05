package Rex::Repositorio::Database;

use strict;
use warnings;
use Digest::SHA 'sha256_hex';
use Encode 'encode_utf8';
use JSON::XS ();
use Try::Tiny;

# VERSION

use constant SESSION_SECONDS => 8 * 60 * 60;

sub connect_from_env {
  my ($class) = @_;
  my $dsn = $ENV{REPOSITORIO_DB_DSN} // '';
  die "Set REPOSITORIO_DB_DSN to a dbi:Pg: connection string\n" unless $dsn =~ /\Adbi:Pg:/i;

  require DBI;
  my $dbh = DBI->connect($dsn, $ENV{REPOSITORIO_DB_USER}, $ENV{REPOSITORIO_DB_PASSWORD}, {
    RaiseError => 1,
    PrintError => 0,
    AutoCommit => 1,
    pg_enable_utf8 => 1,
  });
  return bless {dbh => $dbh}, $class;
}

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
        locked_until timestamptz
      )
    });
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
    return 1;
  });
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

sub create_admin {
  my ($self, $username, $password) = @_;
  $username = _username($username);
  die "Use a username with 3-64 letters, digits, dots, underscores or hyphens\n" unless defined $username;
  die "Use a password with 12-256 characters\n" unless defined $password && length($password) >= 12 && length($password) <= 256;

  my ($created) = $self->{dbh}->selectrow_array(q{
    INSERT INTO repositorio_admins (username, password_hash) VALUES (?, ?)
    ON CONFLICT (username) DO NOTHING RETURNING username
  }, undef, $username, _password_hash($password));
  die "Administrator '$username' already exists\n" unless defined $created;
  return $created;
}

sub login {
  my ($self, $username, $password) = @_;
  $username = _username($username);
  return unless defined $username && defined $password && length($password) && length($password) <= 256;

  return $self->_transaction(sub {
    my ($dbh) = @_;
    my $account = $dbh->selectrow_hashref(q{
      SELECT password_hash, CASE WHEN locked_until > CURRENT_TIMESTAMP THEN 1 ELSE 0 END AS locked
        FROM repositorio_admins WHERE username = ? FOR UPDATE
    }, undef, $username);
    unless ($account) {
      _password_hash($password);
      return;
    }
    return if $account->{locked};

    require Crypt::Argon2;
    unless (Crypt::Argon2::argon2id_verify($account->{password_hash}, encode_utf8($password))) {
      $dbh->do(q{
        UPDATE repositorio_admins
           SET failed_logins = CASE WHEN failed_logins >= 4 THEN 0 ELSE failed_logins + 1 END,
               locked_until = CASE WHEN failed_logins >= 4 THEN CURRENT_TIMESTAMP + INTERVAL '15 minutes' END
         WHERE username = ?
      }, undef, $username);
      return;
    }

    require Crypt::URandom;
    my $token = unpack 'H*', Crypt::URandom::urandom(32);
    $dbh->do('UPDATE repositorio_admins SET failed_logins = 0, locked_until = NULL WHERE username = ?', undef, $username);
    $dbh->do('DELETE FROM repositorio_sessions WHERE expires_at <= CURRENT_TIMESTAMP');
    $dbh->do(q{
      INSERT INTO repositorio_sessions (token_hash, username, expires_at)
      VALUES (?, ?, CURRENT_TIMESTAMP + CAST(? AS integer) * INTERVAL '1 second')
    }, undef, sha256_hex($token), $username, SESSION_SECONDS);
    return {token => $token, expiresIn => SESSION_SECONDS};
  });
}

sub session_user {
  my ($self, $token) = @_;
  return unless defined $token && $token =~ /\A[0-9a-f]{64}\z/;
  return scalar $self->{dbh}->selectrow_array(q{
    SELECT username FROM repositorio_sessions
     WHERE token_hash = ? AND expires_at > CURRENT_TIMESTAMP
  }, undef, sha256_hex($token));
}

sub revoke_session {
  my ($self, $token) = @_;
  return unless defined $token && $token =~ /\A[0-9a-f]{64}\z/;
  $self->{dbh}->do('DELETE FROM repositorio_sessions WHERE token_hash = ?', undef, sha256_hex($token));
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
