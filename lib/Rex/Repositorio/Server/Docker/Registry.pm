package Rex::Repositorio::Server::Docker::Registry;

use Mojo::Base 'Mojolicious::Controller';
use Mojo::Asset::File;
use Mojo::JSON qw(decode_json encode_json);
use Mojo::URL;

# VERSION

my $oci_manifest = 'application/vnd.oci.image.manifest.v1+json';
my $oci_index = 'application/vnd.oci.image.index.v1+json';
my $docker_manifest = 'application/vnd.docker.distribution.manifest.v2+json';
my $docker_index = 'application/vnd.docker.distribution.manifest.list.v2+json';

sub dispatch {
  my ($self) = @_;
  my $ok = eval { $self->_dispatch; 1 };
  unless ($ok) {
    $self->app->log->error("Registry request failed: $@");
    $self->_error( 500, 'UNKNOWN', 'Registry storage error' );
  }
}

sub _dispatch {
  my ($self) = @_;
  my $resource = $self->stash('resource') // '';
  my $method = $self->req->method;
  my $read = $method eq 'GET' || $method eq 'HEAD';
  my $store = $self->registry_store;
  return $self->_listing( 'repositories', $store->repositories ) if $read && $resource eq '_catalog';

  my ( $name, $action, $value ) = $resource =~ m{
    \A(.+)/(blobs/uploads(?:/[^/]+)?|blobs/[^/]+|manifests/[^/]+|tags/list|referrers/[^/]+)/?\z
  }x;
  return $self->_error( 404, 'UNSUPPORTED', 'Unknown registry endpoint' ) unless defined $name;
  return $self->_error( 400, 'NAME_INVALID', 'Invalid repository name' ) unless $store->valid_name($name);
  ( $action, $value ) = split '/', $action, 2;
  my $repo = $store->repository($name);

  if ( $action eq 'blobs' ) {
    if ( $value eq 'uploads' && $method eq 'POST' ) {
      my $lock = $store->lock;
      return $self->_start_upload( $name, $repo );
    }
    if ( $method =~ /\A(?:GET|PATCH|PUT|DELETE)\z/ && $value =~ m{\Auploads/(.*)\z} ) {
      my $id = $1;
      my $lock = $store->lock( $method eq 'GET' );
      return $self->_upload( $name, $repo, $id, $method );
    }
    if ( $value ne 'uploads' && $value !~ m{/} && ( $read || $method eq 'DELETE' ) ) {
      my $lock = $store->lock($read);
      return $self->_blob( $repo, $value, $method );
    }
  }
  if ( $action eq 'manifests' && ( $read || $method eq 'PUT' || $method eq 'DELETE' ) ) {
    my $lock = $store->lock($read);
    return $self->_manifest( $name, $repo, $value, $method );
  }
  if ( $read && $action eq 'tags' ) {
    return $self->_error( 404, 'NAME_UNKNOWN', 'Repository not found' ) unless -d $repo;
    return $self->_listing( 'tags', $store->tags($repo), name => $name );
  }
  if ( $read && $action eq 'referrers' ) {
    my $lock = $store->lock(1);
    return $self->_referrers( $repo, $value );
  }
  return $self->_error( 405, 'UNSUPPORTED', 'Method not supported for this endpoint' );
}

sub _blob {
  my ( $self, $repo, $digest, $method ) = @_;
  my $store = $self->registry_store;
  return $self->_error( 400, 'DIGEST_INVALID', 'Invalid blob digest' ) unless $store->valid_digest($digest);
  my $file = $store->blob_path($repo, $digest);
  if ( $method eq 'DELETE' ) {
    return $self->_error( 404, 'BLOB_UNKNOWN', 'Blob not found' ) unless $store->remove_blob($repo, $digest);
    return $self->rendered(202);
  }
  return $self->_error( 404, 'BLOB_UNKNOWN', 'Blob not found' ) unless -f $file;

  my $headers = $self->res->headers;
  my $asset = Mojo::Asset::File->new( path => $file );
  my $size = $asset->size;
  $asset->handle; # Keep the opened blob available while Mojolicious streams the response.
  $headers->header( 'Docker-Content-Digest' => $digest );
  $headers->content_type('application/octet-stream')->accept_ranges('bytes')->content_length($size);
  my $status = 200;
  if ( $method eq 'GET' && defined( my $range = $self->req->headers->range ) ) {
    if ( $size && $range =~ /\Abytes=(\d*)-(\d*)\z/ && ( length($1) || length($2) ) ) {
      my ( $first, $last ) = ( $1, $2 );
      my $start = length($first) ? $first : $last < $size ? $size - $last : 0;
      my $end = length($first) && length($last) && $last < $size ? $last : $size - 1;
      if ( $start <= $end && $start < $size ) {
        $asset->start_range($start)->end_range($end);
        $headers->content_range("bytes $start-$end/$size")->content_length($end - $start + 1);
        $status = 206;
      }
    }
    if ( $status != 206 ) {
      $headers->content_range("bytes */$size")->content_length(0);
      return $self->rendered(416);
    }
  }
  $self->res->content->asset($asset);
  return $self->rendered($status);
}

sub _start_upload {
  my ( $self, $name, $repo ) = @_;
  my $store = $self->registry_store;
  my $digest = $self->param('digest');
  my $mount = $self->param('mount');
  return $self->_error( 400, 'DIGEST_INVALID', 'Invalid blob digest' )
    if defined $digest && !$store->valid_digest($digest) || defined $mount && !$store->valid_digest($mount);

  if ( defined $mount ) {
    my $from = $self->param('from');
    my $source;
    if ( defined $from ) {
      return $self->_error( 400, 'NAME_INVALID', 'Invalid source repository name' ) unless $store->valid_name($from);
      $source = $store->blob_path( $store->repository($from), $mount );
    }
    else {
      $source = $store->shared_blob($mount);
    }
    if ( defined $source && -f $source ) {
      $store->mount_blob($repo, $mount, $source);
      return $self->_created("/v2/$name/blobs/$mount", $mount);
    }
  }

  my $id = $store->create_upload($repo);
  my $file = $store->upload_path($repo, $id);
  if ( defined $digest ) {
    my $ok = eval {
      $store->append_asset( $file, $self->req->content->asset );
      if ( $store->file_matches_digest($file, $digest) ) {
        $store->publish_blob($repo, $digest, $file);
        1;
      }
      else {
        0;
      }
    };
    my $error = $@;
    unless ($ok) {
      $store->remove_file($file);
      die $error if length $error;
      return $self->_error( 400, 'DIGEST_INVALID', 'Blob does not match the specified digest' );
    }
    return $self->_created("/v2/$name/blobs/$digest", $digest);
  }
  $self->_upload_headers($name, $id, 0);
  return $self->rendered(202);
}

sub _upload {
  my ( $self, $name, $repo, $id, $method ) = @_;
  my $store = $self->registry_store;
  my $file = $store->upload_path($repo, $id);
  return $self->_error( 404, 'BLOB_UPLOAD_UNKNOWN', 'Upload session not found' ) unless defined $file && -f $file;

  if ( $method eq 'DELETE' ) {
    $store->remove_file($file);
    return $self->rendered(204);
  }
  my $size = -s $file;
  if ( $method eq 'GET' ) {
    $self->_upload_headers($name, $id, $size);
    return $self->rendered(204);
  }

  my $digest = $self->param('digest');
  return $self->_error( 400, 'DIGEST_INVALID', 'A valid blob digest is required' )
    if $method eq 'PUT' && !$store->valid_digest($digest);
  my $asset = $self->req->content->asset;
  my $length = $asset->size;
  if ( defined( my $range = $self->req->headers->content_range ) ) {
    unless ( $range =~ /\A(?:bytes[ =])?(\d+)-(\d+)(?:\/(?:\d+|\*))?\z/
      && $length && $1 == $size && $2 == $size + $length - 1 ) {
      $self->_upload_headers($name, $id, $size);
      return $self->_error( 416, 'RANGE_INVALID', 'Upload is not at the requested offset' );
    }
  }
  $store->append_asset($file, $asset) if $length;
  if ( $method eq 'PATCH' ) {
    $self->_upload_headers($name, $id, $size + $length);
    return $self->rendered(202);
  }
  unless ( $store->file_matches_digest($file, $digest) ) {
    $store->truncate_upload($file, $size) if $length;
    $self->_upload_headers($name, $id, $size);
    return $self->_error( 400, 'DIGEST_INVALID', 'Blob does not match the specified digest' );
  }
  $store->publish_blob($repo, $digest, $file);
  return $self->_created("/v2/$name/blobs/$digest", $digest);
}

sub _upload_headers {
  my ( $self, $name, $id, $size ) = @_;
  my $headers = $self->res->headers;
  $headers->location("/v2/$name/blobs/uploads/$id");
  $headers->range( '0-' . ( $size ? $size - 1 : 0 ) );
  $headers->header( 'Docker-Upload-UUID' => $id );
}

sub _manifest {
  my ( $self, $name, $repo, $reference, $method ) = @_;
  my $store = $self->registry_store;
  unless ( $store->valid_tag($reference) || $store->valid_digest($reference) ) {
    return $self->_error( 400, 'TAG_INVALID', 'Invalid manifest reference' ) if $method eq 'PUT';
    return $self->_error( 404, 'MANIFEST_UNKNOWN', 'Manifest not found' );
  }
  return $self->_put_manifest( $name, $repo, $reference ) if $method eq 'PUT';
  if ( $method eq 'DELETE' ) {
    return $self->_error( 404, 'MANIFEST_UNKNOWN', 'Manifest not found' )
      unless $store->remove_manifest($repo, $reference);
    return $self->rendered(202);
  }
  my $digest = $store->manifest_digest($repo, $reference);
  my ( $body, $type ) = defined $digest && $store->valid_digest($digest) ? $store->manifest($repo, $digest) : ();
  return $self->_error( 404, 'MANIFEST_UNKNOWN', 'Manifest not found' ) unless defined $body;
  return $self->_error( 406, 'MANIFEST_UNKNOWN', 'Manifest media type is not accepted' )
    unless $self->_accepts($type);
  $self->res->headers->header( 'Docker-Content-Digest' => $digest );
  $self->res->headers->content_type($type)->content_length(length $body);
  # Send the stored representation without the dynamic renderer's gzip transform.
  $self->res->body($body);
  return $self->rendered(200);
}

sub _put_manifest {
  my ( $self, $name, $repo, $reference ) = @_;
  my $store = $self->registry_store;
  return $self->_error( 413, 'MANIFEST_INVALID', 'Manifest exceeds 4 MiB' )
    if $self->req->content->asset->size > 4 * 1024 * 1024;
  my $body = $self->req->body;
  my $metadata = eval { decode_json($body) };
  my ($type) = split /\s*;/, lc( $self->req->headers->content_type // '' ), 2;
  return $self->_error( 400, 'MANIFEST_INVALID', 'Expected a supported OCI or Docker manifest' )
    unless ref $metadata eq 'HASH' && ( $metadata->{schemaVersion} // '' ) eq '2'
    && defined $type && grep { $type eq $_ } ( $oci_manifest, $oci_index, $docker_manifest, $docker_index );
  return $self->_error( 400, 'MANIFEST_INVALID', 'Manifest media type differs from Content-Type' )
    if exists $metadata->{mediaType} && ( $metadata->{mediaType} // '' ) ne $type;
  return $self->_error( 400, 'MANIFEST_INVALID', 'Invalid artifact type or annotations' )
    if ref $metadata->{artifactType} || exists $metadata->{annotations} && ref $metadata->{annotations} ne 'HASH';
  my $index = $type eq $oci_index || $type eq $docker_index;
  my $descriptors = $index ? $metadata->{manifests} : $metadata->{layers};
  return $self->_error( 400, 'MANIFEST_INVALID', 'Manifest descriptors must be an array' )
    unless ref $descriptors eq 'ARRAY';
  my @references = $index ? @$descriptors : ( $metadata->{config}, @$descriptors );
  push @references, $metadata->{subject} if exists $metadata->{subject};
  for my $descriptor (@references) {
    return $self->_error( 400, 'MANIFEST_INVALID', 'Invalid manifest descriptor' )
      unless ref $descriptor eq 'HASH' && $store->valid_digest($descriptor->{digest})
      && defined $descriptor->{size} && $descriptor->{size} =~ /\A\d+\z/
      && defined $descriptor->{mediaType} && length $descriptor->{mediaType};
  }
  my $subject = $metadata->{subject};
  pop @references if defined $subject;
  for my $descriptor (@references) {
    my $digest = $descriptor->{digest};
    my $exists = $index ? $store->manifest_exists($repo, $digest) : -f $store->blob_path($repo, $digest);
    return $self->_error( 400, 'MANIFEST_BLOB_UNKNOWN', 'Manifest references missing content', $digest )
      unless $exists;
  }
  my $digest = $store->digest($body, $reference);
  return $self->_error( 400, 'DIGEST_INVALID', 'Manifest does not match the specified digest' )
    if $store->valid_digest($reference) && $digest ne $reference;
  my ( undef, $stored_type ) = $store->manifest($repo, $digest);
  return $self->_error( 400, 'MANIFEST_INVALID', 'Manifest already has a different media type' )
    if defined $stored_type && $stored_type ne $type;
  $store->save_manifest($repo, $reference, $digest, $type, $body);
  $self->res->headers->header( 'OCI-Subject' => $subject->{digest} ) if defined $subject;
  return $self->_created("/v2/$name/manifests/$digest", $digest);
}

sub _accepts {
  my ( $self, $type ) = @_;
  my $accept = $self->req->headers->accept;
  return 1 unless defined $accept && length $accept;
  my ($category) = split '/', $type, 2;
  my $score = -1;
  my $allowed = 0;
  for my $item ( split /,/, lc $accept ) {
    my ( $media, @parameters ) = split /\s*;\s*/, $item;
    $media =~ s/^\s+|\s+$//g;
    my $rank = $media eq $type ? 2 : $media eq "$category/*" ? 1 : $media eq '*/*' ? 0 : -1;
    next if $rank < 0 || $rank < $score;
    $score = $rank;
    $allowed = !( grep { /^q\s*=\s*0(?:\.0*)?$/ } @parameters );
  }
  return $allowed;
}

sub _listing {
  my ( $self, $key, $values, %fields ) = @_;
  my @items = sort { lc($a) cmp lc($b) || $a cmp $b } @$values;
  my ( $n, $last ) = ( $self->param('n'), $self->param('last') );
  return $self->_error( 400, 'PAGINATION_NUMBER_INVALID', 'Invalid page size' )
    if defined $n && $n !~ /\A[0-9]+\z/;
  if ( defined $last ) {
    @items = grep { lc($_) gt lc($last) || lc($_) eq lc($last) && $_ gt $last } @items;
  }
  if ( defined $n && $n < @items ) {
    @items = splice @items, 0, $n;
    if (@items) {
      my $next = Mojo::URL->new( $self->req->url->path->to_string );
      $next->query( n => $n, last => $items[-1] );
      $self->res->headers->link('<' . $next . '>; rel="next"');
    }
  }
  return $self->render( json => { $key => \@items, %fields } );
}

sub _referrers {
  my ( $self, $repo, $subject ) = @_;
  my $store = $self->registry_store;
  return $self->_error( 400, 'DIGEST_INVALID', 'Invalid subject digest' ) unless $store->valid_digest($subject);
  my $filter = $self->param('artifactType');
  my @matches;
  for my $digest ( sort @{ $store->manifest_digests($repo) } ) {
    my ( $body, $type ) = $store->manifest($repo, $digest);
    my $metadata = decode_json($body);
    next unless ref $metadata->{subject} eq 'HASH' && $metadata->{subject}->{digest} eq $subject;
    my $artifact = $metadata->{artifactType};
    $artifact = $metadata->{config}{mediaType}
      if !length( $artifact // '' ) && ( $type eq $oci_manifest || $type eq $docker_manifest );
    next if defined $filter && ( $artifact // '' ) ne $filter;
    my $descriptor = { mediaType => $type, digest => $digest, size => length $body };
    $descriptor->{artifactType} = $artifact if length( $artifact // '' );
    $descriptor->{annotations} = $metadata->{annotations} if defined $metadata->{annotations};
    push @matches, $descriptor;
  }
  my $headers = $self->res->headers;
  $headers->header( 'OCI-Filters-Applied' => 'artifactType' ) if defined $filter;
  $headers->content_type($oci_index);
  return $self->render( data => encode_json({ schemaVersion => 2, mediaType => $oci_index, manifests => \@matches }) );
}

sub _created {
  my ( $self, $location, $digest ) = @_;
  $self->res->headers->location($location)->header( 'Docker-Content-Digest' => $digest );
  return $self->rendered(201);
}

sub _error {
  my ( $self, $status, $code, $message, $detail ) = @_;
  my %error = ( code => $code, message => $message );
  $error{detail} = $detail if defined $detail;
  return $self->render( status => $status, json => { errors => [ \%error ] } );
}

1;
