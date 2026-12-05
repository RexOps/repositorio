use strict;
use warnings;
use utf8;
use Test::More;
use JSON::XS qw(encode_json);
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

done_testing;
