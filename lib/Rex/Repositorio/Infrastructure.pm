package Rex::Repositorio::Infrastructure;

use strict;
use warnings;
use JSON::XS ();
use Digest::SHA 'sha256_hex';
use MIME::Base64 qw(encode_base64 decode_base64);
use Try::Tiny;

# VERSION

my $json = JSON::XS->new;
my $state = q{CASE WHEN state = 'scanning' AND started_at < CURRENT_TIMESTAMP - INTERVAL '15 minutes'
  THEN 'interrupted' ELSE state END};
my $fields = qq{id::text, node_id::text AS "nodeId", filename, format, digest, artifact,
  package_count AS "packageCount", file_count AS "fileCount", $state AS state, message,
  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS "createdAt",
  to_char(finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS "finishedAt"};
my $node_fields = 'id::text, kind, parent_id::text AS "parentId", name, environment, position_x AS "positionX", position_y AS "positionY", external_id AS "externalId"';
my $link_fields = 'id::text, source_id::text AS "sourceId", target_id::text AS "targetId", relationship, impact';

sub new { return bless {dbh => $_[1]}, $_[0] }

sub initialize {
  my ($class, $dbh) = @_;
  $dbh->do(q{
    CREATE TABLE IF NOT EXISTS repositorio_infrastructure_nodes (
      id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      kind text NOT NULL CHECK (kind IN ('group', 'system', 'service', 'project')),
      parent_id bigint REFERENCES repositorio_infrastructure_nodes (id),
      name text NOT NULL,
      environment text,
      CONSTRAINT repositorio_infrastructure_nodes_parent_check CHECK (
        (kind = 'group' AND parent_id IS NULL)
        OR (kind IN ('system', 'project') AND parent_id IS NOT NULL)
        OR kind = 'service'
      ),
      CHECK ((kind = 'system') = (environment IS NOT NULL))
    )
  });
  $dbh->do(q{
    DO $migration$
    DECLARE
      constraint_name text;
      index_schema text;
    BEGIN
      IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'repositorio_infrastructure_nodes'::regclass
          AND conname = 'repositorio_infrastructure_nodes_kind_check'
          AND position('project' in pg_get_constraintdef(oid)) = 0
      ) THEN
        ALTER TABLE repositorio_infrastructure_nodes
          DROP CONSTRAINT repositorio_infrastructure_nodes_kind_check,
          ADD CONSTRAINT repositorio_infrastructure_nodes_kind_check
            CHECK (kind IN ('group', 'system', 'service', 'project'));
      END IF;
      FOR constraint_name IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'repositorio_infrastructure_nodes'::regclass
          AND contype = 'c'
          AND conname <> 'repositorio_infrastructure_nodes_parent_check'
          AND position('parent_id' in pg_get_constraintdef(oid)) > 0
      LOOP
        EXECUTE format('ALTER TABLE repositorio_infrastructure_nodes DROP CONSTRAINT %I', constraint_name);
      END LOOP;
      IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'repositorio_infrastructure_nodes'::regclass
          AND conname = 'repositorio_infrastructure_nodes_parent_check'
      ) THEN
        ALTER TABLE repositorio_infrastructure_nodes
          ADD CONSTRAINT repositorio_infrastructure_nodes_parent_check CHECK (
            (kind = 'group' AND parent_id IS NULL)
            OR (kind IN ('system', 'project') AND parent_id IS NOT NULL)
            OR kind = 'service'
          );
      END IF;
      SELECT n.nspname INTO index_schema
      FROM pg_class c
      JOIN pg_index i ON i.indexrelid = c.oid
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE i.indrelid = 'repositorio_infrastructure_nodes'::regclass
        AND c.relname = 'repositorio_infrastructure_node_name'
        AND position('service' in pg_get_indexdef(c.oid)) = 0;
      IF index_schema IS NOT NULL THEN
        EXECUTE format('DROP INDEX %I.%I', index_schema, 'repositorio_infrastructure_node_name');
      END IF;
    END
    $migration$
  });
  $dbh->do(q{
    ALTER TABLE repositorio_infrastructure_nodes
      ADD COLUMN IF NOT EXISTS position_x integer,
      ADD COLUMN IF NOT EXISTS position_y integer,
      ADD COLUMN IF NOT EXISTS external_id text
  });
  $dbh->do(q{
    CREATE UNIQUE INDEX IF NOT EXISTS repositorio_infrastructure_node_name
    ON repositorio_infrastructure_nodes (
      COALESCE(parent_id, CASE WHEN kind = 'service' THEN -1::bigint ELSE 0::bigint END),
      lower(name)
    )
  });
  $dbh->do(q{
    CREATE UNIQUE INDEX IF NOT EXISTS repositorio_infrastructure_node_external_id
    ON repositorio_infrastructure_nodes (external_id)
    WHERE external_id IS NOT NULL
  });
  $dbh->do(q{
    CREATE TABLE IF NOT EXISTS repositorio_infrastructure_links (
      id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      source_id bigint NOT NULL REFERENCES repositorio_infrastructure_nodes (id),
      target_id bigint NOT NULL REFERENCES repositorio_infrastructure_nodes (id),
      relationship text NOT NULL CHECK (relationship IN ('forwards_to', 'calls', 'depends_on')),
      impact text NOT NULL CHECK (impact IN ('required', 'redundant', 'unknown')),
      CHECK (source_id <> target_id),
      UNIQUE (source_id, target_id, relationship)
    )
  });
  $dbh->do(q{
    CREATE TABLE IF NOT EXISTS repositorio_sbom_imports (
      id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      node_id bigint NOT NULL REFERENCES repositorio_infrastructure_nodes (id),
      filename text NOT NULL,
      format text NOT NULL,
      digest text NOT NULL,
      artifact text NOT NULL,
      document bytea NOT NULL,
      inventory jsonb NOT NULL,
      package_count integer NOT NULL,
      file_count integer NOT NULL,
      findings jsonb NOT NULL DEFAULT '[]',
      cves jsonb NOT NULL DEFAULT '[]',
      state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'scanning', 'scanned', 'failed')),
      message text,
      attempt integer NOT NULL DEFAULT 1,
      created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
      started_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
      finished_at timestamptz
    )
  });
  $dbh->do(q{
    DO $migration$
    DECLARE
      constraint_name text;
    BEGIN
      FOR constraint_name IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'repositorio_sbom_imports'::regclass
          AND contype = 'c'
          AND position('state' in pg_get_constraintdef(oid)) > 0
          AND position('queued' in pg_get_constraintdef(oid)) = 0
      LOOP
        EXECUTE format('ALTER TABLE repositorio_sbom_imports DROP CONSTRAINT %I', constraint_name);
      END LOOP;
      IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'repositorio_sbom_imports'::regclass
          AND contype = 'c'
          AND position('queued' in pg_get_constraintdef(oid)) > 0
      ) THEN
        ALTER TABLE repositorio_sbom_imports
          ADD CONSTRAINT repositorio_sbom_imports_state_check
            CHECK (state IN ('queued', 'scanning', 'scanned', 'failed'));
      END IF;
      ALTER TABLE repositorio_sbom_imports ALTER COLUMN state SET DEFAULT 'queued';
    END
    $migration$
  });
  $dbh->do(q{
    CREATE INDEX IF NOT EXISTS repositorio_sbom_imports_node
    ON repositorio_sbom_imports (node_id, id DESC)
  });
  $dbh->do(q{
    CREATE INDEX IF NOT EXISTS repositorio_sbom_imports_state
    ON repositorio_sbom_imports (state, id)
  });
}

sub overview {
  my ($self) = @_;
  my $dbh = $self->{dbh};
  my $latest = $dbh->selectall_arrayref(qq{
    SELECT DISTINCT ON (node_id) $fields, cves
    FROM repositorio_sbom_imports ORDER BY node_id, id DESC
  }, {Slice => {}});
  $_->{cves} = $_->{state} eq 'scanned' ? $json->decode($_->{cves}) : [] for @$latest;
  return {
    nodes => $dbh->selectall_arrayref("SELECT $node_fields FROM repositorio_infrastructure_nodes ORDER BY lower(name), id", {Slice => {}}),
    links => $dbh->selectall_arrayref("SELECT $link_fields FROM repositorio_infrastructure_links ORDER BY id", {Slice => {}}),
    latest => $latest,
    imports => $dbh->selectall_arrayref("SELECT $fields FROM repositorio_sbom_imports ORDER BY id DESC LIMIT 50", {Slice => {}}),
  };
}

sub node {
  my ($self, $id) = @_;
  return $self->{dbh}->selectrow_hashref("SELECT $node_fields FROM repositorio_infrastructure_nodes WHERE id = ?", undef, $id);
}

sub save_node {
  my ($self, $id, $kind, $parent, $name, $environment, $external_id) = @_;
  my $dbh = $self->{dbh};
  my $row;
  return $dbh->selectrow_hashref(qq{
    INSERT INTO repositorio_infrastructure_nodes (kind, parent_id, name, environment, external_id) VALUES (?, ?, ?, ?, ?)
    ON CONFLICT DO NOTHING RETURNING $node_fields
  }, undef, $kind, $parent, $name, $environment, $external_id) unless defined $id;
  my $ok = eval {
    $row = $dbh->selectrow_hashref(qq{
      UPDATE repositorio_infrastructure_nodes SET parent_id = ?, name = ?, environment = ?, external_id = ?,
        position_x = CASE WHEN parent_id IS NOT DISTINCT FROM CAST(? AS bigint) THEN position_x END,
        position_y = CASE WHEN parent_id IS NOT DISTINCT FROM CAST(? AS bigint) THEN position_y END
      WHERE id = ? RETURNING $node_fields
    }, undef, $parent, $name, $environment, $external_id, $parent, $parent, $id);
    1;
  };
  return $row if $ok;
  return if ($dbh->state // '') eq '23505';
  die $@;
}

sub delete_node {
  my ($self, $id, $cascade) = @_;
  my $dbh = $self->{dbh};
  $dbh->begin_work;
  return try {
    my ($exists) = $dbh->selectrow_array(
      'SELECT 1 FROM repositorio_infrastructure_nodes WHERE id = ? FOR UPDATE',
      undef, $id,
    );
    unless ($exists) {
      $dbh->rollback;
      return 'not_found';
    }
    my $ids = $dbh->selectcol_arrayref(q{
      WITH RECURSIVE subtree(id, depth) AS (
        SELECT id, 0 FROM repositorio_infrastructure_nodes WHERE id = ?
        UNION ALL
        SELECT n.id, s.depth + 1
          FROM repositorio_infrastructure_nodes n
          JOIN subtree s ON n.parent_id = s.id
      )
      SELECT id::text FROM subtree ORDER BY depth DESC, id DESC
    }, undef, $id);
    if (@$ids > 1 && !$cascade) {
      $dbh->rollback;
      return 'has_children';
    }
    my $placeholders = join ', ', ('?') x @$ids;
    $dbh->do(
      "DELETE FROM repositorio_infrastructure_links WHERE source_id IN ($placeholders) OR target_id IN ($placeholders)",
      undef, @$ids, @$ids,
    );
    $dbh->do("DELETE FROM repositorio_sbom_imports WHERE node_id IN ($placeholders)", undef, @$ids);
    for my $target (@$ids) {
      $dbh->do('DELETE FROM repositorio_infrastructure_nodes WHERE id = ?', undef, $target);
    }
    $dbh->commit;
    return 'deleted';
  } catch {
    my $error = $_;
    my $state = $dbh->state // '';
    try { $dbh->rollback };
    return 'has_children' if $state eq '23503';
    die $error;
  };
}

sub save_position {
  my ($self, $id, $parent, $x, $y) = @_;
  return $self->{dbh}->do(q{
    UPDATE repositorio_infrastructure_nodes SET position_x = ?, position_y = ?
    WHERE id = ? AND parent_id IS NOT DISTINCT FROM CAST(? AS bigint)
  }, undef, $x, $y, $id, $parent) > 0;
}

sub save_link {
  my ($self, $source, $target, $relationship, $impact, $create_only) = @_;
  my $conflict = $create_only ? 'DO NOTHING' : 'DO UPDATE SET impact = EXCLUDED.impact';
  return $self->{dbh}->selectrow_hashref(qq{
    INSERT INTO repositorio_infrastructure_links (source_id, target_id, relationship, impact) VALUES (?, ?, ?, ?)
    ON CONFLICT (source_id, target_id, relationship) $conflict
    RETURNING $link_fields
  }, undef, $source, $target, $relationship, $impact);
}

sub update_link {
  my ($self, $id, $source, $target, $relationship, $impact) = @_;
  my $dbh = $self->{dbh};
  my $row = eval {
    $dbh->selectrow_hashref(qq{
      UPDATE repositorio_infrastructure_links
      SET source_id = ?, target_id = ?, relationship = ?, impact = ?
      WHERE id = ? RETURNING $link_fields
    }, undef, $source, $target, $relationship, $impact, $id);
  };
  return $row unless $@;
  return 0 if ($dbh->state // '') eq '23505';
  die $@;
}

sub delete_link {
  my ($self, $id) = @_;
  return $self->{dbh}->do('DELETE FROM repositorio_infrastructure_links WHERE id = ?', undef, $id) > 0;
}

sub create_import {
  my ($self, $node, $filename, $bytes, $inventory) = @_;
  return $self->{dbh}->selectrow_hashref(q{
    INSERT INTO repositorio_sbom_imports
      (node_id, filename, format, digest, artifact, document, inventory, package_count, file_count, state)
    VALUES (?, ?, ?, ?, ?, decode(?, 'base64'), CAST(? AS jsonb), ?, ?, 'queued') RETURNING id::text, attempt
  }, undef, $node, $filename, $inventory->{format}, sha256_hex($bytes), $inventory->{artifact}, encode_base64($bytes, ''),
    $json->encode($inventory), $inventory->{packageCount}, $inventory->{fileCount});
}

sub import_details {
  my ($self, $id) = @_;
  my $row = $self->{dbh}->selectrow_hashref("SELECT $fields, inventory, findings FROM repositorio_sbom_imports WHERE id = ?", undef, $id);
  return unless $row;
  $row->{inventory} = $json->decode($row->{inventory});
  $row->{findings} = $row->{state} eq 'scanned' ? $json->decode($row->{findings}) : [];
  return $row;
}

sub _enrich_findings {
  my ($findings, $inventory, $meta) = @_;
  $inventory //= {};
  $meta //= {};
  my (%by_id, %outgoing, %incoming, %depth);
  for my $item (@{$inventory->{components} // []}) {
    $by_id{$item->{id}} = $item if defined $item->{id};
  }
  for my $edge (@{$inventory->{dependencies} // []}) {
    next unless ref($edge) eq 'ARRAY' && @$edge >= 2;
    my ($from, $to) = @$edge;
    next unless defined $from && defined $to;
    push @{$outgoing{$from}}, $to;
    $incoming{$to} = 1;
  }
  my @queue = grep { defined $_ } @{$inventory->{roots} // []};
  $depth{$_} = 0 for @queue;
  for (my $i = 0; $i < @queue; $i++) {
    my $id = $queue[$i];
    for my $child (@{$outgoing{$id} // []}) {
      next if exists $depth{$child};
      $depth{$child} = $depth{$id} + 1;
      push @queue, $child;
    }
  }
  my @enriched;
  for my $finding (@{$findings // []}) {
    my $cid = $finding->{componentId};
    my $comp = defined($cid) && length($cid) ? $by_id{$cid} : undef;
    my $relationship = !$comp ? 'unassigned'
      : !exists($depth{$cid}) ? (($incoming{$cid} || $outgoing{$cid}) ? 'linked' : 'unknown')
      : $depth{$cid} == 0 ? 'root'
      : $depth{$cid} == 1 ? 'direct'
      : 'transitive';
    my (%seen_path, @paths);
    for my $path (@{$comp ? ($comp->{paths} // []) : []}, $finding->{path}) {
      next unless defined($path) && length($path);
      push @paths, $path unless $seen_path{$path}++;
    }
    push @enriched, {
      id           => $finding->{id},
      severity     => $finding->{severity} // 'UNKNOWN',
      componentId  => $comp ? $cid : undef,
      package      => $finding->{package} // ($comp ? ($comp->{name} // '') : ''),
      version      => $finding->{version} // ($comp ? ($comp->{version} // '') : ''),
      fixedVersion => $finding->{fixedVersion} // '',
      path         => $finding->{path} // '',
      paths        => \@paths,
      purl         => $comp ? ($comp->{purl} // '') : '',
      relationship => $relationship,
      title        => $finding->{title} // '',
      nodeId       => $meta->{nodeId},
      importId     => $meta->{importId},
      finishedAt   => $meta->{finishedAt},
    };
  }
  return @enriched;
}

sub scope_findings {
  my ($self, $node_id) = @_;
  my $dbh = $self->{dbh};
  my $rows;
  if (defined $node_id) {
    return unless $self->node($node_id);
    $rows = $dbh->selectall_arrayref(qq{
      WITH RECURSIVE subtree(id) AS (
        SELECT id FROM repositorio_infrastructure_nodes WHERE id = ?
        UNION ALL
        SELECT n.id FROM repositorio_infrastructure_nodes n JOIN subtree s ON n.parent_id = s.id
      )
      SELECT DISTINCT ON (i.node_id)
        i.id::text AS id,
        i.node_id::text AS "nodeId",
        $state AS state,
        to_char(i.finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS "finishedAt",
        i.inventory,
        i.findings
      FROM repositorio_sbom_imports i
      JOIN subtree s ON s.id = i.node_id
      ORDER BY i.node_id, i.id DESC
    }, {Slice => {}}, $node_id);
  } else {
    $rows = $dbh->selectall_arrayref(qq{
      SELECT DISTINCT ON (i.node_id)
        i.id::text AS id,
        i.node_id::text AS "nodeId",
        $state AS state,
        to_char(i.finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS "finishedAt",
        i.inventory,
        i.findings
      FROM repositorio_sbom_imports i
      ORDER BY i.node_id, i.id DESC
    }, {Slice => {}});
  }
  my @findings;
  for my $row (@$rows) {
    next unless ($row->{state} // '') eq 'scanned';
    my $decoded_findings = $json->decode($row->{findings});
    next unless ref($decoded_findings) eq 'ARRAY' && @$decoded_findings;
    my $inventory = $json->decode($row->{inventory});
    push @findings, _enrich_findings($decoded_findings, $inventory, {
      nodeId     => $row->{nodeId},
      importId   => $row->{id},
      finishedAt => $row->{finishedAt},
    });
  }
  return {findings => \@findings};
}

sub retry_import {
  my ($self, $id) = @_;
  return $self->{dbh}->selectrow_hashref(qq{
    UPDATE repositorio_sbom_imports SET state = 'queued', message = NULL, finished_at = NULL,
      started_at = CURRENT_TIMESTAMP, attempt = attempt + 1
    WHERE id = ? AND ($state) NOT IN ('queued', 'scanning') RETURNING id::text, attempt
  }, undef, $id);
}

sub claim_next_scan {
  my ($self, $limit) = @_;
  $limit = 2 unless defined $limit && !ref($limit) && $limit =~ /\A[1-9][0-9]*\z/;
  my $dbh = $self->{dbh};
  $dbh->begin_work;
  return try {
    $dbh->selectrow_array('SELECT pg_advisory_xact_lock(735982, 1)');
    $dbh->do(q{
      UPDATE repositorio_sbom_imports
         SET state = 'failed',
             message = 'Der Scan wurde unterbrochen. Versuche ihn erneut.',
             finished_at = CURRENT_TIMESTAMP
       WHERE state = 'scanning' AND started_at < CURRENT_TIMESTAMP - INTERVAL '15 minutes'
    });
    my ($active) = $dbh->selectrow_array("SELECT count(*) FROM repositorio_sbom_imports WHERE state = 'scanning'");
    if (($active // 0) >= $limit) {
      $dbh->commit;
      return;
    }
    my $row = $dbh->selectrow_hashref(q{
      UPDATE repositorio_sbom_imports
         SET state = 'scanning', started_at = CURRENT_TIMESTAMP
       WHERE id = (
         SELECT id FROM repositorio_sbom_imports
          WHERE state = 'queued'
          ORDER BY id ASC
          LIMIT 1
          FOR UPDATE SKIP LOCKED
       )
       RETURNING id::text, attempt
    });
    $dbh->commit;
    return $row;
  } catch {
    my $error = $_;
    try { $dbh->rollback };
    die $error;
  };
}

sub scan_input {
  my ($self, $id, $attempt) = @_;
  my $row = $self->{dbh}->selectrow_hashref(q{
    SELECT encode(document, 'base64') AS document, inventory
    FROM repositorio_sbom_imports WHERE id = ? AND attempt = ? AND state = 'scanning'
  }, undef, $id, $attempt);
  return unless $row;
  return (decode_base64($row->{document}), $json->decode($row->{inventory}));
}

sub finish_scan {
  my ($self, $id, $attempt, $findings, $cves, $error) = @_;
  $self->{dbh}->do(q{
    UPDATE repositorio_sbom_imports SET state = ?, message = ?, findings = CAST(? AS jsonb),
      cves = CAST(? AS jsonb), finished_at = CURRENT_TIMESTAMP
    WHERE id = ? AND attempt = ? AND state = 'scanning'
  }, undef, $error ? 'failed' : 'scanned', $error, $json->encode($findings), $json->encode($cves), $id, $attempt);
}

1;
