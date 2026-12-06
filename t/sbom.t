use strict;
use warnings;
use utf8;
use Test::More;
use JSON::XS qw(encode_json);
use Rex::Repositorio::Infrastructure;
use Rex::Repositorio::SBOM;
use Rex::Repositorio::SBOM::Trivy;

my $purl = 'pkg:npm/example@1.2.3';
my $inventory = Rex::Repositorio::SBOM->parse(encode_json({
  bomFormat => 'CycloneDX', specVersion => '1.6',
  metadata => {component => {'bom-ref' => 'image', type => 'container', name => 'München'}},
  components => [
    {'bom-ref' => 'parent', type => 'library', name => 'parent', version => '2'},
    {'bom-ref' => 'example', type => 'library', name => 'example', version => '1.2.3', purl => $purl,
      evidence => {occurrences => [{location => '/app/example.js'}]}},
    {'bom-ref' => 'other', type => 'library', name => 'example', version => '1.2.3'},
    {'bom-ref' => 'file', type => 'file', name => '/app/config.json'},
  ],
  dependencies => [{ref => 'image', dependsOn => ['parent']}, {ref => 'parent', dependsOn => ['example', 'missing', 'example']}],
}));
is $inventory->{artifact}, 'München', 'reads UTF-8 artifact';
is $inventory->{packageCount}, 3, 'counts package components separately from root and files';
is $inventory->{fileCount}, 2, 'counts distinct file paths from all component types';
is_deeply $inventory->{dependencies}, [['image', 'parent'], ['parent', 'example']], 'retains only observed, unique edges';
is_deeply $inventory->{roots}, ['image'], 'preserves declared root';
is_deeply $inventory->{components}[1]->{paths}, ['/app/example.js'], 'reads occurrence paths';
is_deeply $inventory->{components}[3]->{paths}, ['/app/config.json'], 'reads explicit file entries';

my ($findings, $cves) = Rex::Repositorio::SBOM::Trivy->findings({Results => [{
  Vulnerabilities => [
    {VulnerabilityID => 'CVE-2099-0001', PkgName => 'example', InstalledVersion => '1.2.3', Severity => 'HIGH', PkgIdentifier => {PURL => $purl}},
    {VulnerabilityID => 'CVE-2099-0001', PkgName => 'example', InstalledVersion => '1.2.3', Severity => 'CRITICAL'},
    {VulnerabilityID => 'GHSA-DEMO-0001', PkgName => 'example', InstalledVersion => '1.2.3', Severity => 'HIGH', PkgPath => '/app/example.js'},
  ],
}]}, $inventory);
is $findings->[0]->{componentId}, 'example', 'matches the exact purl';
ok !defined($findings->[1]->{componentId}), 'ambiguous package identity remains unassigned';
is $findings->[2]->{componentId}, 'example', 'an exact path resolves duplicate package names';
is_deeply $cves, [{id => 'CVE-2099-0001', severity => 'CRITICAL'}], 'counts each CVE once at the highest reported severity';

my $tag_value = <<'SPDX';
SPDXVersion: SPDX-2.3
SPDXID: SPDXRef-DOCUMENT
DocumentName: checkout
PackageName: checkout
SPDXID: SPDXRef-Root
PrimaryPackagePurpose: CONTAINER
PackageName: http-client
SPDXID: SPDXRef-Lib
PackageVersion: 1.2.3
ExternalRef: PACKAGE-MANAGER purl pkg:npm/http-client@1.2.3
FileName: /app/client.js
SPDXID: SPDXRef-File
Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Root
Relationship: SPDXRef-Lib DEPENDENCY_OF SPDXRef-Root
Relationship: SPDXRef-File CONTAINED_BY SPDXRef-Lib
SPDX
my $spdx = Rex::Repositorio::SBOM->parse($tag_value);
is $spdx->{format}, 'SPDX', 'imports Trivy SPDX tag-value';
is_deeply $spdx->{dependencies}, [['SPDXRef-Root', 'SPDXRef-Lib']], 'normalizes inverse SPDX dependency';
is_deeply $spdx->{components}[1]->{paths}, ['/app/client.js'], 'preserves inverse file ownership';
my $spdx_json = Rex::Repositorio::SBOM->parse(encode_json({
  spdxVersion => 'SPDX-2.3', name => 'sample', packages => [
    {SPDXID => 'SPDXRef-Lib', name => 'example', versionInfo => '1', hasFiles => ['SPDXRef-File']},
  ], files => [{SPDXID => 'SPDXRef-File', fileName => './example.jar'}],
}));
is_deeply $spdx_json->{components}[0]->{paths}, ['./example.jar'], 'reads SPDX JSON hasFiles references';
is_deeply $spdx_json->{dependencies}, [], 'does not infer dependencies from file ownership';

eval { Rex::Repositorio::SBOM->parse('{"components":[]}') };
like $@, qr/Ungültiges SBOM/, 'rejects arbitrary JSON';

my $enrich_inventory = {
  roots        => ['root'],
  dependencies => [['root', 'parent'], ['parent', 'example'], ['orphanA', 'orphanB']],
  components   => [
    {id => 'root',    name => 'svc',     version => '1',     purl => 'pkg:golang/svc@1',     paths => []},
    {id => 'parent',  name => 'parent',  version => '2',     purl => 'pkg:golang/parent@2',  paths => []},
    {id => 'example', name => 'example', version => '1.2.3', purl => $purl,                  paths => ['/app/example.js']},
    {id => 'orphanB', name => 'orphanB', version => '0.1',   purl => 'pkg:npm/orphanb@0.1',  paths => []},
    {id => 'alone',   name => 'alone',   version => '0.2',   purl => '',                     paths => []},
  ],
};
my @enriched = Rex::Repositorio::Infrastructure::_enrich_findings([
  {id => 'CVE-2099-0001', severity => 'CRITICAL', componentId => 'root',    package => 'svc',     version => '1',     fixedVersion => '2', path => ''},
  {id => 'CVE-2099-0002', severity => 'HIGH',     componentId => 'parent',  package => 'parent',  version => '2',     fixedVersion => '',  path => ''},
  {id => 'GHSA-DEMO-0001', severity => 'MEDIUM',  componentId => 'example', package => 'example', version => '1.2.3', fixedVersion => '1.2.4', path => '/app/extra.js'},
  {id => 'CVE-2099-0003', severity => 'LOW',      componentId => 'orphanB', package => 'orphanB', version => '0.1',   fixedVersion => '',  path => ''},
  {id => 'CVE-2099-0004', severity => 'LOW',      componentId => 'alone',   package => 'alone',   version => '0.2',   fixedVersion => '',  path => ''},
  {id => 'CVE-2099-0005', severity => 'UNKNOWN',  componentId => undef,     package => 'missing', version => '9',     fixedVersion => '',  path => '/tmp/x'},
], $enrich_inventory, {nodeId => '12', importId => '34', finishedAt => '2026-12-06T20:00:00Z'});

is $enriched[0]->{relationship}, 'root', 'enriches root dependency relationship';
is $enriched[1]->{relationship}, 'direct', 'enriches direct dependency relationship';
is $enriched[2]->{relationship}, 'transitive', 'enriches transitive dependency relationship';
is $enriched[2]->{purl}, $purl, 'enriches component purl';
is_deeply $enriched[2]->{paths}, ['/app/example.js', '/app/extra.js'], 'merges unique component and finding paths';
is $enriched[3]->{relationship}, 'linked', 'enriches linked component without root ancestry';
is $enriched[4]->{relationship}, 'unknown', 'enriches disconnected component as unknown';
is $enriched[5]->{relationship}, 'unassigned', 'enriches unmapped finding as unassigned';
is_deeply $enriched[5]->{paths}, ['/tmp/x'], 'preserves finding path when component is unassigned';
is $enriched[2]->{nodeId}, '12', 'attaches nodeId metadata';

done_testing;
