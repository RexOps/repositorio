use strict;
use warnings;
use utf8;

use File::Temp 'tempdir';
use IO::Compress::Zip qw($ZipError);
use JSON::XS qw(encode_json);
use Test::Mojo;
use Test::More;
use Time::HiRes 'sleep';
use Rex::Repositorio::Database;
use Rex::Repositorio::Errata::Catalog;
use Rex::Repositorio::Errata::OSV;

my $temp = tempdir(CLEANUP => 1);
my $archive = "$temp/catalog.zip";

my %fixtures = (
  'DEB-1' => { ecosystems => ['Debian:12', 'Debian:13', 'Ubuntu:24.04'], package => 'curl' },
  'DEB-2' => { ecosystems => ['Debian:12'], package => 'curl', withdrawn => '2025-01-02T00:00:00Z' },
  'MAVEN-1' => { ecosystems => ['Maven'], package => 'org.example:library' },
  'NPM-1' => { ecosystems => ['npm'], package => '@example/library' },
  'GO-1' => { ecosystems => ['Go'], package => 'example.com/tools/library' },
);

my @ids = sort keys %fixtures;
my $zip = IO::Compress::Zip->new($archive, Name => "$ids[0].json") or die $ZipError;
for my $i (0 .. $#ids) {
  my $id = $ids[$i];
  my $fixture = $fixtures{$id};
  $zip->newStream(Name => "$id.json") or die $ZipError if $i;
  $zip->print(encode_json({
    id => $id,
    summary => 'Bibliothek mit erhöhtem Risiko',
    aliases => ['CVE-2099-0001'],
    ($fixture->{withdrawn} ? (withdrawn => $fixture->{withdrawn}) : ()),
    affected => [map {+{
      package => {ecosystem => $_, name => $fixture->{package}},
      ranges => [{type => 'ECOSYSTEM', events => [{introduced => '0'}, {fixed => '1.0.1'}]}],
    }} @{ $fixture->{ecosystems} }],
  })) or die $ZipError;
}
$zip->close or die $ZipError;

my @releases;
Rex::Repositorio::Errata::OSV::each_advisory($archive, 'Debian', sub { push @releases, $_[1] }, include_releases => 1);
is_deeply \@releases, ['Debian:12', 'Debian:13'], 'base ecosystem imports all its releases and skips withdrawn advisories';
is Rex::Repositorio::Errata::Catalog::download_url('Red Hat'),
  'https://storage.googleapis.com/osv-vulnerabilities/Red%20Hat/all.zip', 'official distribution URL';
ok !eval { Rex::Repositorio::Errata::Catalog::download_url('https://example.org'); 1 }, 'download only accepts supported ecosystems';
is Rex::Repositorio::Errata::Catalog::package_key('PyPI', 'Example.Tools'), 'example-tools', 'PEP 503 package normalization';

subtest 'standalone catalog and admin API' => sub {
  plan skip_all => 'Set REPOSITORIO_TEST_DB_DSN to run PostgreSQL integration tests'
    unless length($ENV{REPOSITORIO_TEST_DB_DSN} // '');
  local $ENV{REPOSITORIO_DB_DSN} = $ENV{REPOSITORIO_TEST_DB_DSN};
  local $ENV{REPOSITORIO_DB_USER} = $ENV{REPOSITORIO_TEST_DB_USER};
  local $ENV{REPOSITORIO_DB_PASSWORD} = $ENV{REPOSITORIO_TEST_DB_PASSWORD};

  require DBI;
  my $setup = DBI->connect($ENV{REPOSITORIO_DB_DSN}, $ENV{REPOSITORIO_DB_USER}, $ENV{REPOSITORIO_DB_PASSWORD}, {RaiseError => 1});
  my $schema = $setup->quote_identifier('repositorio_osv_test_' . $$ . '_' . time);
  $setup->do("CREATE SCHEMA $schema");
  local $ENV{PGOPTIONS} = join ' ', grep { length } ($ENV{PGOPTIONS} // '', "-c search_path=$schema");
  local $ENV{REPO_CONFIG} = encode_json({RepositoryRoot => $temp, Repository => {}});

  eval {
    my $db = Rex::Repositorio::Database->connect_from_env;
    $db->initialize;
    $db->create_admin('Maintainer', 'Standalone-Catalog-Password');
    ok !keys %{ $db->repositories }, 'there are no configured mirrors';
    is $db->replace_osv_catalog('Debian', $archive), 1, 'imports the distribution once across releases';
    is_deeply $db->osv_catalogs->[0]{releases}, ['Debian:12', 'Debian:13'], 'catalog exposes imported releases';
    my $found = $db->osv_catalog_entries('Debian', 'curl', 'Debian:13', 30, 0);
    is scalar(@$found), 1, 'search filters by distribution release';
    is $found->[0]{synopsis}, 'Bibliothek mit erhöhtem Risiko', 'summary preserves UTF-8';
    is $found->[0]{ranges}[0]{events}[1]{fixed}, '1.0.1', 'index preserves version ranges';
    is_deeply $db->osv_catalog_entries('Debian', 'curl', 'Debian:99', 30, 0), [], 'unrelated releases are excluded';
    ok !eval { $db->replace_osv_catalog('Debian', "$temp/missing.zip"); 1 }, 'replacement rejects an invalid archive';
    is scalar(@{$db->osv_catalog_entries('Debian', 'curl', '', 30, 0)}), 2, 'failed replacement preserves the previous snapshot';

    my $t = Test::Mojo->new('Rex::Repositorio::Server::Yum');
    my $admin = '/_repositorio/admin';
    my $path = "$admin/security/catalog";
    $t->get_ok($path)->status_is(401);
    $t->post_ok("$admin/session" => json => {username => 'maintainer', password => 'Standalone-Catalog-Password'})->status_is(201);
    my $auth = {Authorization => 'Bearer ' . $t->tx->res->json->{token}};
    $t->get_ok("$path?ecosystem=Debian&release=Debian%3A13&package=curl" => $auth)
      ->status_is(200)->json_is('/report/entries/0/id', 'DEB-1')->json_is('/report/entries/0/aliases/0', 'CVE-2099-0001')
      ->json_is('/report/hasMore', Mojo::JSON::false());
    $t->post_ok($path => $auth => json => {ecosystem => 'not-supported'})->status_is(400);

    {
      no warnings 'redefine';
      local *Rex::Repositorio::Errata::Catalog::update = sub {
        my (undef, $worker_db, $source) = @_;
        $worker_db->replace_osv_catalog($source, $archive);
        return;
      };
      $t->post_ok($path => $auth => json => {ecosystem => 'Maven'})->status_is(202);
      for (1 .. 100) {
        $t->ua->get($path => $auth);
        last if ($db->osv_catalog_jobs->[0]{state} // '') =~ /\A(?:succeeded|failed)\z/;
        sleep 0.05;
      }
    }
    $t->get_ok("$path?ecosystem=Maven&package=org.example%3Alibrary" => $auth)
      ->status_is(200)->json_is('/jobs/0/state', 'succeeded')->json_is('/jobs/0/ecosystem', 'Maven')
      ->json_is('/report/entries/0/id', 'MAVEN-1');
    $t->get_ok("$admin/operations" => $auth)->status_is(200)->json_is('/recent', []);
    for my $ecosystem ('npm', 'Go') {
      my ($fixture_id) = grep { $fixtures{$_}{ecosystems}[0] eq $ecosystem } @ids;
      my $package = $fixtures{$fixture_id}{package};
      $db->replace_osv_catalog($ecosystem, $archive);
      is $db->osv_catalog_entries($ecosystem, $package, '', 30, 0)->[0]{id}, $fixture_id, "finds a $ecosystem package";
    }
    1;
  };
  my $error = $@;
  $setup->do("DROP SCHEMA $schema CASCADE");
  die $error if length $error;
};

done_testing;
