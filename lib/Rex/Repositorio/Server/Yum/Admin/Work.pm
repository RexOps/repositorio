package Rex::Repositorio::Server::Yum::Admin::Work;

use strict;
use warnings;
use Cwd 'realpath';
use File::Basename qw(basename dirname);
use File::Find 'find';
use File::Path 'make_path';
use File::Spec;
use File::Temp;
use Log::Dispatch;
use Rex::Repositorio;
use Rex::Repositorio::Repository::MirrorProgress;
use Try::Tiny;

# VERSION

sub app {
  my ($class, $config) = @_;
  return Rex::Repositorio->new(config => $config, logger => Log::Dispatch->new(outputs => [
    ['Screen', min_level => 'warning', stderr => 1, newline => 1],
  ]));
}

sub snapshot_tags {
  my ($class, $app, $name) = @_;
  my $base = $app->config->{TagStyle} eq 'TopDir'
    ? $app->config->{RepositoryRoot} : dirname($app->get_repo_dir(repo => $name));
  opendir my $dh, $base or return [];
  my @tags = sort grep { !/^\./ && $_ ne 'head' && -d $app->get_repo_dir(repo => $name, tag => $_) } readdir $dh;
  closedir $dh;
  return \@tags;
}

sub execute {
  my ($class, $app, $job, $check_cancel, $save_progress) = @_;
  my ($kind, $name, $tag, $source) = @{$job}{qw(kind repository tag source)};

  if ($kind eq 'mirror') {
    my $progress = Rex::Repositorio::Repository::MirrorProgress->new($save_progress);
    try {
      $app->mirror(repo => $name, update_files => 1, check_cancel => $check_cancel, mirror_progress => $progress);
    }
    catch {
      die $_;
    }
    finally {
      $progress->flush;
    };
  }
  elsif ($kind eq 'osv') {
    $app->update_errata(repo => $name);
  }
  elsif ($kind eq 'snapshot') {
    my $target = $app->get_repo_dir(repo => $name, tag => $tag);
    my $base = $app->config->{TagStyle} eq 'TopDir'
      ? $app->config->{RepositoryRoot} : dirname($target);
    make_path($base);
    my $stage = File::Temp->newdir('.repositorio-tag-XXXXXXXX', DIR => $base);
    my $staged_tag = basename("$stage") . '/contents';
    my $staged = $app->get_repo_dir(repo => $name, tag => $staged_tag);
    $app->tag(repo => $name, clonetag => $source, tag => $staged_tag, force => 0);
    make_path(dirname($target));
    die "Snapshot already exists\n" if -e $target || -l $target;
    rename $staged, $target or die "Cannot publish snapshot: $!\n";
  }
  elsif ($kind eq 'delete_snapshot') {
    my $target = $app->get_repo_dir(repo => $name, tag => $tag);
    my $resolved = realpath($target);
    my $root = realpath($app->config->{RepositoryRoot});
    die "Snapshot directory is unavailable\n"
      unless defined $root && defined $resolved && index($resolved, "$root/") == 0 && !-l $target && -d $target;
    for my $other (keys %{ $app->config->{Repository} }) {
      next if $other eq $name;
      my $other_config = $app->config->{Repository}->{$other};
      next unless length($other_config->{local} // '');
      for my $other_tag ('head', $tag) {
        my $path = realpath($app->get_repo_dir(repo => $other, tag => $other_tag));
        die "Snapshot directory is shared with another repository\n"
          if defined $path && ($path eq $resolved || index($path, "$resolved/") == 0);
      }
    }

    my $stage = File::Temp->newdir('.repositorio-deleted-XXXXXXXX', DIR => dirname($target));
    rename $target, "$stage/snapshot" or die "Cannot remove snapshot: $!\n";
  }
  elsif ($kind eq 'storage') {
    my %inodes;
    my $bytes = 0;
    for my $tag_name ('head', @{ $class->snapshot_tags($app, $name) }) {
      my $path = $app->get_repo_dir(repo => $name, tag => $tag_name);
      next unless -d $path && !-l $path;
      find({no_chdir => 1, wanted => sub {
        my @stat = lstat($File::Find::name);
        return unless @stat && -f _ && !$inodes{"$stat[0]:$stat[1]"}++;
        $bytes += defined $stat[12] ? $stat[12] * 512 : $stat[7];
      }}, $path);
    }
    return $bytes;
  }
  else {
    die "Unknown operation\n";
  }

  return undef;
}

1;
