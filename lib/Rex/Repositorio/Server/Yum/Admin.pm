package Rex::Repositorio::Server::Yum::Admin;

use Mojo::Base 'Mojolicious::Controller';
use File::Spec;
use Mojo::JSON qw(true false);
use Mojo::URL;
use Mojo::Util 'secure_compare';
use Rex::Repositorio;
use Rex::Repositorio::Database;
use Rex::Repositorio::Repository::Base;
use Try::Tiny;

# VERSION

sub login {
  my ($self) = @_;
  my $credentials = $self->req->json;
  return $self->_unauthorized unless ref($credentials) eq 'HASH'
    && !ref($credentials->{username}) && !ref($credentials->{password});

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
  my ($candidate) = ($self->req->headers->authorization // '') =~ /\ABearer (\S+)\z/i;
  return $self->_unauthorized unless defined $candidate;

  if (defined Rex::Repositorio::Database->connection_dsn($self->config)) {
    return $self->_with_session(sub {
      my ($db, $username) = @_;
      return $self->_render_repositories($self->_database_config($db), $username);
    });
  }

  my $token = $ENV{REPOSITORIO_ADMIN_TOKEN} // '';
  return $self->_unauthorized unless length $token && secure_compare($candidate, $token);
  return $self->_render_repositories({TagStyle => 'TopDir', %{ $self->config }});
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

sub _with_session {
  my ($self, $callback) = @_;
  my ($token) = ($self->req->headers->authorization // '') =~ /\ABearer ([0-9a-f]{64})\z/iaa;
  return $self->_unauthorized unless defined $token;
  return $self->_with_database(sub {
    my ($db) = @_;
    my $username = $db->session_user($token);
    return $self->_unauthorized unless defined $username;
    return $callback->($db, $username);
  });
}

sub _unauthorized {
  my ($self) = @_;
  $self->res->headers->www_authenticate('Bearer realm="Repositorio Admin"');
  return $self->render(status => 401, json => {error => 'Authentication required'});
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
