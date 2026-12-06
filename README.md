## repositorio - A tool to mirror and administrate linux repositories.

repositorio is a tool to mirror and administrate linux repositories and to tag them.

This is the master branch of the development repository. In this branch you'll find all the new stuff that is work-in-progress.

### Development with Perl 5.44.0

With Nix and [devenv](https://devenv.sh/getting-started/) installed, run
`devenv shell` from the project directory. The shell provides Perl 5.44.0,
the project's CPAN dependencies, and Dist::Zilla. The first run may take a
while because Nix builds Perl and its modules from source.

```sh
perl -v
prove -l t
dzil build
```

From outside the shell, run `devenv test` to check the Perl version and run
the test suite.

### Admin UI

The Next.js app in `admin/` provides a signed-in repository inventory
and admin screens for mirrors and snapshots, statistics, Docker/OCI registries,
and package security. It runs on Node.js 22 or later. The Perl backend uses
PostgreSQL for administrators, sessions, repository definitions, and the admin
operation history.

#### Start the development stack

Run the stack from the project directory with devenv 2.

```sh
devenv up
```

This starts PostgreSQL on `127.0.0.1`, initializes or upgrades the local database,
starts the Perl backend, and runs Next.js in development mode. Frontend
dependencies are installed from `admin/package-lock.json` on the first run and
when it changes. The frontend logs its URL, normally
`http://127.0.0.1:3001/admin`.

Set `DatabasePort = 55432` in the project-root `repositorio.conf` to change the
preferred development PostgreSQL port. The default is 5432. If the preferred
port is busy, devenv selects the next free port and Repositorio uses that same
port. The backend logs the actual address at startup. Both HTTP services also
use loopback and automatic port selection.

The local database uses password authentication over TCP. On first startup with
TCP, the backend provisions a password for the devenv database role and stores
it under `.devenv/state/repositorio/` with restricted file permissions. If the
role already has a password set outside devenv, provide it using
`REPOSITORIO_DB_PASSWORD`.

While the stack is running, create an administrator once in a second terminal.

```sh
devenv shell -- perl bin/repositorio --admin-create=admin
```

The database persists under `.devenv/state/postgres/` and downloaded packages
under `.devenv/state/repositorio/packages/`.
Use Ctrl-C to stop the stack, or `devenv down` if started with `devenv up -d`.

#### Start the services manually

Create a PostgreSQL database and give the Repositorio role permission to create
tables in its schema. For a database that accepts TCP connections, set these
options in `repositorio.conf`.

```text
DatabaseName = repositorio
DatabaseHost = db.example.net
DatabasePort = 55432
DatabaseUser = repositorio
DatabaseSSLMode = verify-full
```

`DatabaseName` enables the database. If omitted, the host and port default to
`127.0.0.1` and 5432 respectively. Provide the password through
`REPOSITORIO_DB_PASSWORD` or a libpq password file. For TLS with
`verify-full`, configure the CA trusted by libpq. PostgreSQL's own
`listen_addresses`, `port` and `pg_hba.conf` control server-side TCP access.

Existing deployments can continue to specify the full connection through
`REPOSITORIO_DB_DSN` and `REPOSITORIO_DB_USER`. The explicit DSN takes
precedence over the database settings in `repositorio.conf`.

```sh
repositorio --db-init
repositorio --db-import
repositorio --admin-create=admin
```

Run the import with the existing `repositorio.conf` in place. It copies whole
`<Repository ...>` blocks, including Docker and OSV settings, updates matching
names, and preserves database-only definitions. With a database configured, PostgreSQL is
the source for repository definitions. Global settings such as
`RepositoryRoot`, `TagStyle`, and logging still come from the file. The
built-in server reads repository definitions at startup and must be restarted
after a new import. Installations without a database continue to read repository
definitions from `repositorio.conf`.

The administrator command prompts for a password and asks for confirmation on
an interactive terminal. For provisioning via a pipe, it reads one line from
standard input. Passwords are hashed with Argon2id. Sessions expire after eight
hours and are revoked when the user signs out.

Run `repositorio --db-init` again when upgrading an existing admin database
to apply the operation history and download progress schema. Mirror syncs, snapshot creation and
removal, mirror removal, storage measurements, and OSV imports run in subprocesses of the Perl
server. Their status is shown in the admin UI. The statistics cover mirror runs
started from the admin UI. Storage is measured on request and counts shared
hardlinks once per repository.

Adding a mirror in the admin UI starts its first sync. The Mirror & Snapshots
page shows the current sync status and lets you cancel and resume a sync.
Cancellation takes effect at the next safe download checkpoint. Resuming
reuses complete packages that match the upstream metadata and downloads the
interrupted file again. The new repository metadata is published only after
the required downloads succeed.

Removing a mirror deletes its configuration, the current copy, and every snapshot.
Removal is refused while another job for that repository is still queued or running,
and it cannot be cancelled once it has started. `repositorio --db-import` can restore
a definition that is still present in `repositorio.conf`. It does not restore the
deleted files.

Use **Download-Einstellungen** to choose IPv4, IPv6, or both for a mirror, its
inactivity timeout in seconds, and how many package files to download at once.
Parallel downloads accept a whole number from 1 to 16 and default to 1. By
default, both address families are available and the timeout is 120 seconds.
Unless overridden on the mirror, the server settings `DownloadLocalAddress` and
`DownloadTimeout` apply. In a file configuration, set `ip_family` (`ipv4`,
`ipv6`, or `both`), `download_timeout`, and `download_parallelism` in the
repository block. After an idle timeout the download restarts on a new
connection. Three timeouts on one file fail the job with the file and timeout
in the error message. Use **Fortsetzen** to try again with the current settings.

Open **Details** on a mirror job to see bytes transferred in the current run,
the remaining package bytes, and every package file currently being downloaded.
The package total becomes available after the mirror has read the indexes and
checked existing files. Metadata and optional installer images are counted in
transferred bytes and stay sequential.

The registry screen uses the existing OCI store. It shows tags and manifests and
can remove a specific tag while preserving the manifest and other tags.

Under **CVE / OSV → OSV-Katalog**, download and update OSV advisories for
distributions and package ecosystems such as Debian, Ubuntu, Maven, Go, and
npm. No mirror is required. Search the downloaded data by package name and,
where available, distribution release. Results include affected version ranges
and known fixes from OSV. **Mirror-Paketprüfung** checks a specific package
version against a local mirror or snapshot.

Start the built-in server and run the frontend in another terminal.

```sh
repositorio --server daemon -- --listen http://127.0.0.1:3000
```

```sh
cd admin
npm ci
REPOSITORIO_API_URL=http://127.0.0.1:3000 REPOSITORIO_COOKIE_SECURE=false npm run dev
```

Open `http://127.0.0.1:3001/admin` and sign in with the administrator account.
The cookie defaults to Secure for HTTPS deployments. The override above is for
local HTTP testing. The Next.js scripts bind to loopback. For a UI preview
without a backend, run `REPOSITORIO_DEMO=1 npm run dev` with no API URL set.

To run the PostgreSQL integration tests, set `REPOSITORIO_TEST_DB_DSN`
and, if needed, `REPOSITORIO_TEST_DB_USER` and `REPOSITORIO_TEST_DB_PASSWORD`.
The tests create and clean up their own schema.

#### Infrastructure and SBOMs

Run `repositorio --db-init` when upgrading an existing admin database.
Open **Infrastruktur** in the admin UI. In **Service Tree**, create groups,
systems, services, and software projects. Services can also be created without a
system and assigned to a system later. A system can move to another group while keeping its
services, scans and connections. Configure runtime connections with their direction
and redundancy. The outage simulation uses these configured paths across groups.

Use **SBOM-Import** to upload a CycloneDX JSON or SPDX 2.x file (JSON or tag-value,
up to 10 MiB) and assign it to a system, service, or software project. You can
create the import target from the same screen. The target can use any package
repository. For example, generate an SBOM from a source checkout, a container
image, or a host filesystem:

```sh
trivy fs --format cyclonedx --output project.cdx.json .
trivy image --format cyclonedx --output checkout-api.cdx.json checkout-api:1.8.4
trivy rootfs --format cyclonedx --output system.cdx.json /
```

The backend runs `trivy sbom` asynchronously after each import. Install Trivy in
the backend process's PATH or set `REPOSITORIO_TRIVY` to an absolute executable
path. The development environment includes it. The server needs a writable
Trivy cache and access to the configured vulnerability database repositories
when the database needs updating. SBOM scans use Trivy's vulnerability database.
The import remains available if a scan
fails, and **Erneut versuchen** restarts the scan.

Every scope counts distinct CVE IDs from the latest SBOM per target using the
highest reported severity for each ID. Scan coverage shows how many targets
have a completed scan. Package edges and file paths come from the SBOM where
available. Runtime connections are configured in the Service Tree.

### Need help?

If you need help, feel free to join us on irc.freenode.net on channel #rex (this is the channel for all RexOps projects) or just post an issue in the tracker.

### Supported Repositories

Right now *yum*, *apt* and *yast (opensuse)* repositories are supported. It is also possible to query errata for packages if an errata database is present. See *errata* chapter for more information.

Repositorio also serves Docker and OCI container images through the Distribution API V2.

Use `type = OpenSuSE` to mirror openSUSE Leap and Tumbleweed repositories.
Both `Yum` and `OpenSuSE` mirror RPM-MD metadata and preserve any upstream
metadata signatures and keys. Install `zstd` on the mirror host to download
packages from repositories with Zstandard-compressed primary metadata.

YaST (OpenSuSE) repository support is only for mirroring. If you want to create custom repositories for your SuSE systems, repositorio will create yum repositories. You can add those repositories with the following command:

```
zypper ar -t YUM http://my-repo-server.domain.tld/head/my-repo/ my-repo
```


### Configuration

To configure repositorio create a configuration file */etc/rex/repositorio.conf*. For an example file please see *repositorio.conf* file in this repository.

```
RepositoryRoot = /data/repositories

<Log4perl>
  config = log4perl.conf
</Log4perl>


# this will create the repository inside
# /data/repositories/head/rex-centos-6-x86-64/CentOS/6/rex/x86_64
<Repository rex-centos-6-x86-64>
  url   = http://nightly.rex.linux-files.org/CentOS/6/rex/x86_64
  local = rex-centos-6-x86-64/CentOS/6/rex/x86_64
  type  = Yum
</Repository>
```

You also need to create a Log4perl configuration file. You can set the location in repositorio.conf file.

```
log4perl.rootLogger                    = DEBUG, FileAppndr1

log4perl.appender.FileAppndr1          = Log::Log4perl::Appender::File
log4perl.appender.FileAppndr1.filename = /var/log/repositorio.log
log4perl.appender.FileAppndr1.layout   = Log::Log4perl::Layout::SimpleLayout
```

### Mirror a repository

To mirror a defined repository you can use the following command:

```
repositorio --mirror --repo=rex-centos-6-x86-64
```

To mirror every configured directory, you can use the **all** keyword.

```
repositorio --mirror --repo=all
```

APT mirrors verify indexes and packages against the strongest available
checksum. Install `xz` on the mirror host to download packages from suites
that publish their package index only as `Packages.xz`, such as Debian 13
security updates.

APT and RPM-MD mirrors refresh their release metadata on every run.
Use *--update-metadata* to also re-download index files that already match
the current release.

```
repositorio --mirror --repo=rex-centos-6-x86-64 --update-metadata
```

To reload all package files of a repository there is the *--update-files* option.

```
repositorio --mirror --repo=rex-centos-6-x86-64 --update-files
```

### Managing a repository

If you need to create a custom repository, you can do this as well.

Just add the repository to your configuration file:

```
<Repository custom-centos-6-x86-64>
  local = custom-centos-6-x86-64/CentOS/6/custom/x86_64/
  type  = Yum
</Repository
```

Initialize the repository:

```
repositorio --init --repo=custom-centos-6-x86-64
```

Now you can add and remove files from this directory.

```
repositorio --add-file=my-package-1.0.rpm --repo=custom-centos-6-x86-64
repositorio --remove-file=my-package-0.9.rpm --repo=custom-centos-6-x86-64
```


### Tagging

Every repository is per default stored in the *head* tag. If you want to create stable tags for your production servers,
you can do this with the *--tag* option.

A tag is just a hardlinked copy of the *head* tag.

```
repositorio --tag=production --repo=rex-centos-6-x86-64
```

### Errata and CVE checks

Configure OSV for each repository using its exact OSV ecosystem and release.
The following example uses Debian 13. Other ecosystem identifiers include
`Ubuntu:24.04:LTS` and `Rocky Linux:9`. Check the
[OSV ecosystem definitions](https://ossf.github.io/osv-schema/#affectedpackage-field)
for product streams such as RHEL and Ubuntu Pro.

```
<Repository debian-trixie>
  url              = https://deb.debian.org/debian/
  local            = debian
  type             = Apt
  arch             = amd64
  dist             = trixie
  component        = main
  errata           = osv
  errata_ecosystem = Debian:13
</Repository>
```

```sh
repositorio --repo=debian-trixie --update-errata
repositorio --repo=debian-trixie --errata --package=openssl --arch=amd64 --version=3.5.0-1
```

The update command downloads the [OSV ZIP for the configured ecosystem](https://google.github.io/osv.dev/data/#data-dumps).
Set `errata_archive` to a local OSV ZIP to import offline. A successful import
replaces that repository's local index. A failed import keeps the previous
index. Checks use the latest imported OSV data and read the package index from
the requested tag. Use `--tag=TAG` to select a snapshot, with `head` as the default.
APT checks can resolve the source package and version from its binary package
record in the index. Use the snapshot containing the package being checked
when its binary name or version differs from the source.

For YUM and OpenSuSE, `repositorio` also reads the selected tag's RPM
`updateinfo` metadata when present. Run `--mirror` to refresh it. Set
`errata = updateinfo` for RPM-only advisory lookups. RPM advisories provide
published updates. An exact security fix from the mirrored repository can
close an open OSV range for that build when the advisory and OSV entry share
an ID. Previously imported `errata.json` files remain readable. Replace the old
CentOS or EPEL `errata` value to enable OSV or `updateinfo` for future refreshes.

Use `--errata-json` for JSON output. HTTP returns the existing version-keyed
update list by default. Request `format=details` for the same report as the JSON
CLI output.

```sh
curl -G 'http://localhost:3000/head/debian-trixie/errata' \
  --data-urlencode 'package=openssl' --data-urlencode 'arch=amd64' \
  --data-urlencode 'version=3.5.0-1' --data-urlencode 'format=details'
```

The package status is `affected`, `no_known_issues`, or `unknown`.
`no_known_issues` means the queried package version was indexed and the
imported data had no applicable finding. The report includes the OSV import
timestamp. Each finding distinguishes a fix listed in the tag's package
index, a published fix missing from the tag, unavailable package metadata, and
an advisory without a published fix in the available sources. For fixes listed
in the tag, `fix_mirrored` also indicates whether the package file is present
locally, including on metadata-only mirrors.

### Serving a directory

To serve a directory we advice you to use Apache or nginx. You can just point the document root to *RepositoryRoot* in your repositorio.conf file.

If you don't want to install a webserver, you can also use the build-in webserver to server repositories.

```
repositorio --repo=repo-name --server prefork
```

### Docker and OCI registry

Add a repository of type `Docker` to `repositorio.conf`.

```
<Repository docker>
  local = docker-images
  type = Docker
</Repository>
```

Initialize the repository and start a local registry.

```sh
repositorio --repo=docker --init
repositorio --repo=docker --server daemon -- --listen http://127.0.0.1:5000
```

Tag an image already available locally and push it.

```sh
docker tag my-image:latest localhost:5000/example/my-image:latest
docker push localhost:5000/example/my-image:latest
docker pull localhost:5000/example/my-image:latest
```

For a private registry, set both `auth_user` and `auth_password_file` in
the repository configuration. The password file contains one line and should
be readable only by the registry service account. Without these settings the
registry permits anonymous access. For remote access, serve the registry over
HTTPS, for example through a TLS reverse proxy. Use `docker login HOST:PORT`
to authenticate against a private registry.

The registry stores content in the `oci/` subdirectory of its repository path.
To migrate images from a v1 registry, repush images from a Docker or OCI client
that already has them locally.
