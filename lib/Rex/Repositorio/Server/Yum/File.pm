#
# (c) Jan Gehring <jan.gehring@gmail.com>
#
# vim: set ts=2 sw=2 tw=0:
# vim: set expandtab:
#
use strict;

package Rex::Repositorio::Server::Yum::File;

use Mojo::Base 'Mojolicious::Controller';
use Cwd 'realpath';
use File::Spec;
use File::Path 'make_path';
use File::Basename qw'dirname';
use Mojo::URL;
use Mojo::UserAgent;

# VERSION

sub serve {
  my ($self) = @_;

  my $root_real = $self->_repo_root_realpath;
  return $self->_not_found unless defined $root_real;

  my $segments = $self->_request_segments;
  return $self->_not_found unless defined $segments;

  my @repos = $self->_published_repos;
  return $self->_not_found unless @repos;

  my ( $repo, $tag, $rel_parts ) = $self->_resolve_published_target( $segments, \@repos );
  unless ($repo) {
    my $entries = $self->_virtual_entries( $root_real, $segments, \@repos );
    return $self->_not_found unless $entries;
    my $display_path = @$segments ? '/' . join( '/', @$segments ) : '/';
    $self->stash( path    => $display_path );
    $self->stash( entries => $entries );
    return $self->render("file/serve");
  }

  my $tree_parts = $self->_tree_parts( $repo, $tag );
  my $tree_dir   = $self->_contained_dir( $root_real, $tree_parts );
  my $do_proxy   = lc( $repo->{proxy} // 'false' );
  my $proxy_on   = $do_proxy eq 'true' || $do_proxy eq 'on';

  my $orig_url = $self->_upstream_url( $repo, $rel_parts );
  if ( defined $orig_url ) {
    $self->app->log->debug( "Orig-URL: " . $self->redact_url($orig_url) );
  }

  if ( defined $tree_dir ) {
    my $candidate = @$rel_parts ? File::Spec->catfile( $tree_dir, @$rel_parts ) : $tree_dir;
    if ( -e $candidate || -l $candidate ) {
      my $resolved = realpath($candidate);
      return $self->_not_found
        unless defined $resolved && _is_within( $resolved, $tree_dir );

      if ( -d $resolved ) {
        my @entries;
        opendir( my $dh, $resolved ) or return $self->_not_found;
        while ( my $entry = readdir($dh) ) {
          next if $entry =~ m/^\./;
          my $entry_path = File::Spec->catfile( $resolved, $entry );
          my $entry_real = realpath($entry_path);
          next unless defined $entry_real && _is_within( $entry_real, $tree_dir );
          push @entries, {
            name => $entry,
            file => ( -f $entry_real ? 1 : '' ),
          };
        }
        closedir($dh);

        @entries =
          sort { "$a->{file}-$a->{name}" cmp "$b->{file}-$b->{name}" } @entries;

        $self->stash( path    => '/' . join( '/', @$segments ) );
        $self->stash( entries => \@entries );
        return $self->render("file/serve");
      }
      elsif ( -f $resolved ) {
        $self->app->log->debug("File-Download: $resolved");

        if ( $proxy_on && @$rel_parts && -f "$resolved.etag" && !-l "$resolved.etag" ) {
          my ($etag) = eval { local ( @ARGV, $/ ) = ("$resolved.etag"); <>; };
          $etag //= '';
          my $safe_url = $self->redact_url($orig_url);
          $self->app->log->debug("Making ETag request to upstream ($safe_url): ETag: $etag.");
          my $tx = $self->ua->head( $orig_url,
            { Accept => '*/*', 'If-None-Match' => $etag } );
          if ( !$tx->error ) {
            my $upstream = $tx->res->headers->header('ETag') // '';
            $upstream =~ s/"//g;
            if ( $upstream ne $etag ) {
              $self->app->log->debug(
                "Upstream ETag and local ETag does not match: $upstream != $etag");
              return $self->_proxy_url( $orig_url, $root_real, $tree_parts, $rel_parts, $repo );
            }
            else {
              $self->app->log->debug(
                "Upstream ETag and local ETag are the same: $upstream == $etag");
            }
          }
        }

        return $self->render_file( filepath => $resolved );
      }

      return $self->_not_found;
    }
  }

  if ( $proxy_on && @$rel_parts && defined $orig_url ) {
    my $target = $self->_safe_write_target( $root_real, $tree_parts, $rel_parts );
    return $self->_not_found unless defined $target;
    $self->app->log->debug( "Need to get file from upstream: " . $self->redact_url($orig_url) );
    return $self->_proxy_url( $orig_url, $root_real, $tree_parts, $rel_parts, $repo );
  }

  return $self->_not_found;
}

sub index {
  my ($self) = @_;
  return $self->serve
    if defined $self->stash('tag')
    || !defined $ENV{REPO_NAME}
    || $self->_tag_style ne 'TopDir';

  my $root_real = $self->_repo_root_realpath;
  return $self->_not_found unless defined $root_real;

  my ($repo) = $self->_published_repos;
  return $self->_not_found unless $repo;

  opendir( my $dh, $root_real ) or return $self->_not_found;
  my @tags;
  while ( my $entry = readdir($dh) ) {
    next unless _valid_tag($entry);
    next unless defined $self->_contained_dir( $root_real, [ $entry, @{ $repo->{local_parts} } ] );
    push @tags, $entry;
  }
  closedir($dh);
  @tags = sort @tags;

  $self->stash( "path", "/" );
  $self->stash( "tags", \@tags );
  $self->stash( repo_name => $repo->{name} );
  $self->stash( local_path => join( '/', @{ $repo->{local_parts} } ) );

  return $self->render("file/index");
}

sub _not_found {
  my ($self) = @_;
  return $self->render( text => "Not found", status => 404 );
}

sub _repo_root_realpath {
  my ($self) = @_;
  my $raw = $self->config->{RepositoryRoot};
  return unless defined $raw && !ref($raw) && length($raw);
  my $real = realpath($raw);
  return unless defined $real && -d $real;
  return $real;
}

sub _tag_style {
  my ($self) = @_;
  return ( $self->config->{TagStyle} // 'TopDir' ) eq 'BottomDir' ? 'BottomDir' : 'TopDir';
}

sub _valid_tag {
  my ($tag) = @_;
  return defined $tag && !ref($tag) && $tag =~ /\A[A-Za-z0-9][A-Za-z0-9._-]*\z/;
}

sub _valid_segment {
  my ($segment) = @_;
  return defined $segment
    && length($segment)
    && $segment ne '.'
    && $segment ne '..'
    && $segment !~ /\A\./
    && $segment !~ m{[/\\\0]};
}

sub _request_segments {
  my ($self) = @_;
  my $raw_path = $self->req->url->path->to_string;
  return if $raw_path =~ /\\|\0/;
  return if $raw_path =~ m{(?:\A|/)\.\.?(?:/|\z)};

  my $parts = $self->req->url->path->parts;
  return [] unless @$parts;
  for my $segment (@$parts) {
    return unless _valid_segment($segment);
  }
  return [ @$parts ];
}

sub _published_repos {
  my ($self) = @_;
  my $config = $self->config;
  my $repos  = ref($config) eq 'HASH' && ref($config->{Repository}) eq 'HASH' ? $config->{Repository} : {};
  my @names  = defined $ENV{REPO_NAME}
    ? ( exists $repos->{ $ENV{REPO_NAME} } ? ( $ENV{REPO_NAME} ) : () )
    : sort keys %$repos;

  my @published;
  for my $name (@names) {
    my $repo = $repos->{$name};
    next unless ref($repo) eq 'HASH';
    next if ( $repo->{type} // '' ) eq 'Docker';

    my $local = $repo->{local};
    next unless defined $local && !ref($local) && length($local);
    next if $local =~ m{\A/|\\|\0};
    my @local_parts = grep { length } split m{/}, $local;
    next unless @local_parts;
    next if grep { !_valid_segment($_) } @local_parts;

    push @published, { %$repo, name => $name, local_parts => \@local_parts };
  }
  return @published;
}

sub _tree_parts {
  my ( $self, $repo, $tag ) = @_;
  return $self->_tag_style eq 'TopDir'
    ? [ $tag, @{ $repo->{local_parts} } ]
    : [ @{ $repo->{local_parts} }, $tag ];
}

sub _resolve_published_target {
  my ( $self, $segments, $repos ) = @_;
  my $style = $self->_tag_style;
  my ( $best_repo, $best_tag, $best_rel, $best_len ) = ( undef, undef, undef, -1 );

  if ( $style eq 'TopDir' ) {
    return unless @$segments >= 2;
    my $tag = $segments->[0];
    return unless _valid_tag($tag);
    for my $repo (@$repos) {
      my $lp = $repo->{local_parts};
      my $n  = @$lp;
      next if @$segments < 1 + $n;
      my $match = 1;
      for my $i ( 0 .. $n - 1 ) {
        if ( $segments->[ 1 + $i ] ne $lp->[$i] ) {
          $match = 0;
          last;
        }
      }
      next unless $match && $n > $best_len;
      $best_len  = $n;
      $best_repo = $repo;
      $best_tag  = $tag;
      $best_rel  = [ @{$segments}[ ( 1 + $n ) .. $#$segments ] ];
    }
  }
  else {
    for my $repo (@$repos) {
      my $lp = $repo->{local_parts};
      my $n  = @$lp;
      next if @$segments < $n + 1;
      my $match = 1;
      for my $i ( 0 .. $n - 1 ) {
        if ( $segments->[$i] ne $lp->[$i] ) {
          $match = 0;
          last;
        }
      }
      next unless $match;
      my $tag = $segments->[$n];
      next unless _valid_tag($tag) && $n > $best_len;
      $best_len  = $n;
      $best_repo = $repo;
      $best_tag  = $tag;
      $best_rel  = [ @{$segments}[ ( $n + 1 ) .. $#$segments ] ];
    }
  }

  return unless $best_repo;
  return ( $best_repo, $best_tag, $best_rel );
}

sub _virtual_entries {
  my ( $self, $root_real, $segments, $repos ) = @_;
  my $style = $self->_tag_style;
  my %names;

  if ( $style eq 'TopDir' ) {
    if ( @$segments == 0 ) {
      opendir( my $dh, $root_real ) or return;
      while ( my $tag = readdir($dh) ) {
        next unless _valid_tag($tag);
        for my $repo (@$repos) {
          if ( defined $self->_contained_dir( $root_real, [ $tag, @{ $repo->{local_parts} } ] ) ) {
            $names{$tag} = 1;
            last;
          }
        }
      }
      closedir($dh);
    }
    else {
      my $tag = $segments->[0];
      return unless _valid_tag($tag);
      my @prefix = @{$segments}[ 1 .. $#$segments ];
      for my $repo (@$repos) {
        my $lp = $repo->{local_parts};
        next unless @$lp > @prefix;
        my $match = 1;
        for my $i ( 0 .. $#prefix ) {
          if ( $lp->[$i] ne $prefix[$i] ) {
            $match = 0;
            last;
          }
        }
        next unless $match;
        next unless defined $self->_contained_dir( $root_real, [ $tag, @$lp ] );
        $names{ $lp->[ scalar @prefix ] } = 1;
      }
    }
  }
  else {
    for my $repo (@$repos) {
      my $lp = $repo->{local_parts};
      my $base_dir = $self->_contained_dir( $root_real, $lp );
      next unless defined $base_dir;

      opendir( my $dh, $base_dir ) or next;
      my @tags;
      while ( my $tag = readdir($dh) ) {
        next unless _valid_tag($tag);
        next unless defined $self->_contained_dir( $root_real, [ @$lp, $tag ] );
        push @tags, $tag;
      }
      closedir($dh);
      next unless @tags;

      if ( @$segments < @$lp ) {
        my $match = 1;
        for my $i ( 0 .. $#$segments ) {
          if ( $lp->[$i] ne $segments->[$i] ) {
            $match = 0;
            last;
          }
        }
        $names{ $lp->[ scalar @$segments ] } = 1 if $match;
      }
      elsif ( @$segments == @$lp ) {
        my $match = 1;
        for my $i ( 0 .. $#$segments ) {
          if ( $lp->[$i] ne $segments->[$i] ) {
            $match = 0;
            last;
          }
        }
        if ($match) {
          $names{$_} = 1 for @tags;
        }
      }
    }
  }

  return unless %names;
  return [ map { { name => $_, file => '' } } sort keys %names ];
}

sub _contained_dir {
  my ( $self, $root_real, $parts ) = @_;
  my $cur = $root_real;
  for my $part (@$parts) {
    return unless _valid_segment($part);
    $cur = File::Spec->catdir( $cur, $part );
    return if -l $cur || !-d $cur;
    my $real = realpath($cur);
    return unless defined $real && _is_within( $real, $root_real );
  }
  my $final = realpath($cur);
  return unless defined $final && -d $final && _is_within( $final, $root_real );
  return $final;
}

sub _is_within {
  my ( $path_real, $base_real ) = @_;
  return defined $path_real
    && defined $base_real
    && ( $path_real eq $base_real || CORE::index( $path_real, "$base_real/" ) == 0 );
}

sub _upstream_url {
  my ( $self, $repo, $rel_parts ) = @_;
  my $repo_url = $repo->{url};
  return unless defined $repo_url && length($repo_url);
  my $url = Mojo::URL->new($repo_url);
  my $base_path = $url->path->to_string;
  $base_path =~ s{\A/+|/+\z}{}g;
  my $joined = join( '/', grep { length } ( $base_path, @$rel_parts ) );
  $url->path( length($joined) ? "/$joined" : '/' );
  return $url->to_unsafe_string;
}

sub _safe_write_target {
  my ( $self, $root_real, $tree_parts, $rel_parts ) = @_;
  return unless @$rel_parts;
  for my $part ( @$tree_parts, @$rel_parts ) {
    return unless _valid_segment($part);
  }

  my $cur = $root_real;
  my $tree_real;
  my @dir_parts = ( @$tree_parts, @{$rel_parts}[ 0 .. $#$rel_parts - 1 ] );
  my $tree_depth = @$tree_parts;

  for my $idx ( 0 .. $#dir_parts ) {
    $cur = File::Spec->catdir( $cur, $dir_parts[$idx] );
    if ( -e $cur || -l $cur ) {
      return if -l $cur || !-d $cur;
      my $real = realpath($cur);
      my $bound = ( defined $tree_real && $idx >= $tree_depth ) ? $tree_real : $root_real;
      return unless defined $real && _is_within( $real, $bound );
      $tree_real = $real if $idx == $tree_depth - 1;
    }
    elsif ( $idx < $tree_depth ) {
      # Parent missing; cannot have symlinks deeper down.
    }
  }

  my $target = File::Spec->catfile( $cur, $rel_parts->[-1] );
  return if -l $target || -d $target;
  return if -l "$target.etag" || -d "$target.etag";
  if ( -e $target ) {
    my $target_real = realpath($target);
    my $bound = $tree_real // $root_real;
    return unless defined $target_real && _is_within( $target_real, $bound );
  }
  return $target;
}

sub _proxy_url {
  my ( $self, $orig_url, $root_real, $tree_parts, $rel_parts, $repo ) = @_;

  my $safe_target = $self->_safe_write_target( $root_real, $tree_parts, $rel_parts );
  return $self->_not_found unless defined $safe_target;

  return $self->proxy_to(
    $orig_url,
    sub {
      my ( $c, $tx ) = @_;
      my $target = $c->_safe_write_target( $root_real, $tree_parts, $rel_parts );
      unless ( defined $target ) {
        $c->app->log->error("Blocked proxy cache write outside published repository tree");
        return;
      }
      $c->app->log->debug( "Got data from upstream (" . $c->redact_url($orig_url) . ")..." );
      make_path( dirname($target) );
      open my $fh, '>', $target or die($!);
      binmode $fh;
      print $fh $tx->res->body;
      close $fh;

      my $etag = $tx->res->headers->header('ETag') || '';
      if ($etag) {
        $etag =~ s/"//g;
        open my $fh_e, '>', "$target.etag" or die($!);
        print $fh_e $etag;
        close $fh_e;
      }
    },
    undef,
    {},
    repo => $repo,
  );
}

1;