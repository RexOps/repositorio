#
# (c) Jan Gehring <jan.gehring@gmail.com>
#
# vim: set ts=2 sw=2 tw=0:
# vim: set expandtab:
#

package Rex::Repositorio::Repository::OpenSuSE;

use Moose;
use Carp;
use File::Temp;

# VERSION

extends "Rex::Repositorio::Repository::Yum";

sub mirror {
  my ( $self, %option ) = @_;
  my $url = $self->repo->{url};
  return unless $url;
  $url =~ s{/+\z}{};
  my $repo_dir = $self->app->get_repo_dir( repo => $self->repo->{name} );
  my $lock = $self->_lock_mirror_directory($repo_dir);

  return if $self->_mirror_rpmmd( $url, $repo_dir, \%option, missing_ok => 1, lock => $lock );
  $self->_mirror_yast( $url, $repo_dir, \%option );
}

sub _errata_rpm_dir {
  my ( $self, $tag ) = @_;
  my $repo_dir = $self->SUPER::_errata_rpm_dir($tag);
  return $repo_dir if -f "$repo_dir/repodata/repomd.xml";
  my $data_dir = 'suse';
  if ( -f "$repo_dir/content" ) {
    open my $content, '<', "$repo_dir/content" or confess "Cannot read YaST content: $!";
    while (my $line = <$content>) {
      my ($path) = $line =~ /\A\s*DATADIR\s+(\S+)/;
      $data_dir = $self->_mirror_relative_path($path) if defined $path;
    }
    close $content or confess "Cannot finish reading YaST content: $!";
  }
  return "$repo_dir/$data_dir";
}

sub _mirror_yast {
  my ( $self, $url, $repo_dir, $option ) = @_;
  $self->app->logger->notice("Downloading YaST metadata from $url...");
  my $stage = File::Temp->newdir( '.repositorio-XXXXXX', DIR => $repo_dir );
  $self->_fetch_mirror_file( "$url/content", "$stage/content", format => 'YaST' );

  my ( $description_dir, $data_dir ) = ( 'suse/setup/descr', 'suse' );
  my @entries;
  open my $content, '<', "$stage/content" or confess "Cannot read YaST content at $url: $!";
  while ( my $line = <$content> ) {
    next if $line =~ /^\s*#/;
    my ( $kind, @fields ) = split ' ', $line;
    next unless defined $kind;
    if ( $kind eq 'DESCRDIR' ) {
      $description_dir = $self->_mirror_relative_path( $fields[0] );
    }
    elsif ( $kind eq 'DATADIR' ) {
      $data_dir = $self->_mirror_relative_path( $fields[0] );
    }
    elsif ( $kind =~ /\A(?:HASH|KEY|META)\z/ ) {
      push @entries, [ $kind, @fields ];
    }
  }
  close $content or confess "Cannot close YaST content at $url: $!";

  my %files;
  for my $record (@entries) {
    my ( $kind, $algorithm, $checksum, $path ) = @$record;
    $path = $self->_mirror_relative_path($path);
    $path = "$description_dir/$path" if $kind eq 'META' && index( $path, "$description_dir/" ) != 0;
    confess "Invalid YaST metadata location $path" if $path eq 'content';
    my $entry = { $self->_rpm_checksum( $algorithm, $checksum, $path ) };
    $self->_fetch_mirror_file( "$url/$path", "$stage/$path", entry => $entry, format => 'YaST' )
      unless !$option->{update_metadata} && $self->_reuse_mirror_file( "$repo_dir/$path", "$stage/$path", $entry );
    $files{$path} = 1;
  }
  for my $path ( 'content.asc', 'content.key', 'directory.yast', "$description_dir/directory.yast" ) {
    next if $files{$path};
    $files{$path} = $self->_fetch_mirror_file( "$url/$path", "$stage/$path", missing_ok => 1 );
  }

  $self->_mirror_rpmmd( "$url/$data_dir", "$repo_dir/$data_dir", $option );
  for my $path ( ( sort keys %files ), 'content' ) {
    if ( $path eq 'content' || $files{$path} ) {
      $self->_publish_mirror_file( "$stage/$path", "$repo_dir/$path" );
    }
    elsif ( -e "$repo_dir/$path" || -l "$repo_dir/$path" ) {
      unlink "$repo_dir/$path" or confess "Cannot remove stale $repo_dir/$path: $!";
    }
  }
}

1;
