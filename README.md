# Repositorio

Repositorio is a tool to mirror, manage, snapshot, and serve Linux package repositories and Docker/OCI container images. It also provides a web Admin UI for vulnerability checks (CVE/OSV), SBOM scanning, infrastructure topology modeling, and outage impact simulation.

With Repositorio, you can mirror upstream APT, YUM/RPM-MD, and openSUSE repositories locally, create reproducible hardlink snapshots for production servers, host custom package repositories, and track vulnerabilities across both mirrored packages and deployed services.

![Repositories overview in the Repositorio Admin UI](doc/screenshots/admin-repositories.png)

![Infrastructure service tree and topology map in the Repositorio Admin UI](doc/screenshots/admin-infrastructure-topology.png)

## Features

### Package Repository Mirroring and Custom Repositories
- **Supported formats**: `Apt` (Debian, Ubuntu), `Yum` (RPM-MD), `OpenSuSE` (Leap and Tumbleweed), and `Plain`.
- **Integrity and compression**:
  - APT mirrors verify indexes and packages against the strongest available checksum and support `Packages.xz` (requires `xz`).
  - `Yum` and `OpenSuSE` mirror RPM-MD metadata, preserve upstream metadata signatures and keys, and support Zstandard-compressed primary metadata (requires `zstd`).
  - YaST (`OpenSuSE`) is mirror-only; custom repositories for SuSE systems are created in `Yum` format.
- **Custom repositories**: Initialize local repositories (`--init`), add or remove packages (`--add-file`, `--remove-file`), and optionally sign repositories with GPG.
- **Download controls**: Configure parallel package downloads (`1`–`16`, default `1`), address family (`ipv4`, `ipv6`, or `both`), and inactivity timeout (default `120` seconds, automatic reconnect and retry up to 3 timeouts).
- **Resilient syncs**: Cancel running mirror jobs at safe checkpoints, resume interrupted syncs while reusing already verified files, view live transfer progress, and create mirrors from built-in distribution presets.

### Snapshots and Tagging
- Every repository stores its current mirrored state under the `head` tag by default.
- Create immutable, hardlink-based snapshots (`--tag`, `--clonetag`, or in the Admin UI) to keep consistent package states for staging and production servers without duplicating package files on disk.

### Docker and OCI Container Registry
- Built-in Distribution API V2 registry (`type = Docker`, stored in `oci/`).
- Supports optional HTTP authentication via `auth_user` and `auth_password_file` (recommended behind HTTPS).
- Browse images, tags, and manifests in the Admin UI and delete individual tags without removing shared manifests or other tags.

### Admin Web UI
- Built with Next.js (`admin/`) and backed by the Perl server and PostgreSQL.
- Supports English and German (`next-intl`), Argon2id password hashing, and 8-hour sessions with explicit sign-out revocation.
- Includes dedicated views for:
  - **Repositories**: Inventory, local `head` state, and snapshots.
  - **Mirror & Snapshots**: Distribution presets, manual syncs, cancel/resume, live download details, download settings, and snapshot management.
  - **Statistics**: 30-day mirror run history and on-demand storage usage measurement (hardlinked files counted once per repository).
  - **Container Registry**: Docker/OCI images, tags, and manifests.
  - **CVE / OSV**: Standalone OSV catalog and mirror package checks.
  - **Infrastructure**: Service Tree, interactive topology map, outage simulation, and SBOM import/scanning.
  - **API Tokens**: Scoped JWT token creation and revocation.

### Vulnerability Tracking (CVE / OSV and RPM `updateinfo`)
- **Standalone OSV Catalog**: Download and search [OSV](https://osv.dev/) advisories for Linux distributions and package ecosystems (such as Debian, Ubuntu, Rocky Linux, Maven, Go, and npm) without configuring a mirror.
- **Mirror Package Check**: Query a specific package name, version, and architecture against a local mirror or snapshot (`head` or a named tag) via the Admin UI, CLI (`--errata`, `--errata-json`), or HTTP API (`format=details`).
- **Clear finding states**: Reports `affected`, `no_known_issues`, or `unknown`, distinguishes fixes present in the tag (`fix_mirrored`) from missing or unpublished fixes, and combines OSV data with RPM `updateinfo` metadata when available.

### Infrastructure Service Tree, SBOMs, and Outage Simulation
- **Service Tree**: Organize infrastructure into groups, systems, services (including unassigned services), and software projects.
- **Interactive Topology & Outage Simulation**: Model runtime connections (`forwards_to`, `calls`, `depends_on`) with redundancy/impact rules across groups and simulate outages to inspect affected nodes and call paths.
- **SBOM Import & Scanning**: Upload CycloneDX JSON or SPDX 2.x files (`.spdx`, `.spdx.json`, up to 10 MiB). The backend scans imported SBOMs asynchronously with `trivy sbom`, aggregates distinct CVEs per scope, tracks scan coverage, and renders collapsible package dependency and "Required by" trees.

### Scoped JWT API Tokens and Automation
- Create HS256 JWT API tokens with `infrastructure` (Service Tree and SBOM uploads) or `admin` (full access) scope via the Admin UI or CLI (`--token-create`, `--token-list`, `--token-revoke`).
- Use the helper scripts in `scripts/` for CI and host automation:
  - [scripts/upload-project-sbom.sh](scripts/upload-project-sbom.sh) — generate and upload a CycloneDX SBOM from a local project directory.
  - [scripts/upload-docker-container-sboms.sh](scripts/upload-docker-container-sboms.sh) — export and upload CycloneDX SBOMs for running Docker containers.

## Kubernetes Integration (`repositorio-k8s`)

For Kubernetes environments, the companion project [repositorio-k8s](https://github.com/RexOps/repositorio-k8s) continuously synchronizes cluster workloads and SBOMs into Repositorio's Service Tree.

`repositorio-k8s` builds into a single static Go binary with two runtime modes and requires no Custom Resource Definitions (CRDs):

- **Controller (`Deployment`)**: Watches Kubernetes `Node`, `Pod`, and `ReplicaSet` resources in real time (with optional `Lease`-based leader election) and reconciles Repositorio's `group` (cluster) -> `system` (compute node) -> `service` (pod/container) hierarchy across rollouts and pod migrations.
- **Node Agent (`DaemonSet`)**: Runs on compute nodes and uses embedded Syft to generate deterministic CycloneDX JSON SBOMs for the host root filesystem and running container images, deduplicating uploads by SHA-256 digest.

It authenticates against Repositorio with an `infrastructure`-scoped JWT API token (including support for automatic token file rotation) and can be deployed via Kustomize or Helm. See the [repositorio-k8s repository](https://github.com/RexOps/repositorio-k8s) for manifests, chart values, and setup instructions.

### Kubernetes Deployment (Helm)

Deploy the Repositorio backend, Next.js Admin UI, PostgreSQL (embedded `StatefulSet` or external database), and optional Docker/OCI registry with the Helm chart in [charts/repositorio](charts/repositorio/README.md):

```sh
helm install repositorio oci://ghcr.io/rexops/charts/repositorio \
  --namespace repositorio \
  --create-namespace
```

See [charts/repositorio/README.md](charts/repositorio/README.md) for Ingress/TLS, external PostgreSQL, Trivy cache, and OCI registry configuration details.

## Development Setup

### Prerequisites

Install [Nix](https://nixos.org/download/) and [devenv](https://devenv.sh/getting-started/) (devenv 2).

From [devenv.nix](devenv.nix), the development environment provides:
- Perl `5.44.0` with all required CPAN dependencies and `Dist::Zilla`
- Node.js `22` (configured for `admin/`)
- PostgreSQL `17`
- `trivy`, `git`, `xz`, and `zstd`

The first `devenv` run may take a while because Nix builds Perl `5.44.0` and its CPAN modules from source.

### Start the Full Development Stack

Start PostgreSQL, the Perl backend, and the Next.js Admin UI in development mode from the repository root:

```sh
devenv up
```

What `devenv up` does:
1. Starts PostgreSQL `17` on `127.0.0.1`. The preferred port is `5432`, or `DatabasePort` if set in [repositorio.conf](repositorio.conf). If the preferred port is busy, `devenv` selects the next free port automatically.
2. Provisions a `scram-sha-256` password for your local PostgreSQL role under `.devenv/state/repositorio/` (unless `REPOSITORIO_DB_PASSWORD` is already set for an existing role password), runs `repositorio --db-init`, and starts the Perl backend on loopback (port `3002` or the next free port).
3. Installs frontend dependencies from `admin/package-lock.json` when missing or changed, and starts Next.js in dev mode (normally `http://127.0.0.1:3001/admin`).

While the stack is running, create an administrator account once in a second terminal:

```sh
devenv shell -- perl bin/repositorio --admin-create=admin
```

Local state persists under `.devenv/state/postgres/` and downloaded packages under `.devenv/state/repositorio/packages/`. Stop the stack with `Ctrl-C`, or with `devenv down` if started via `devenv up -d`.

### Admin UI Preview Without a Backend (Demo Mode)

To preview the Admin UI with built-in sample data and no Perl backend or PostgreSQL:

```sh
cd admin
npm ci
REPOSITORIO_DEMO=1 npm run dev
```

Ensure `REPOSITORIO_API_URL` is unset when starting demo mode, then open `http://127.0.0.1:3001/admin`.

### Tests, Type Checks, and Packaging

Run the Perl version check and Perl test suite:

```sh
devenv test
```

Or run commands inside the development shell:

```sh
devenv shell
perl -v
prove -l t
dzil build
```

To include the PostgreSQL integration tests, set `REPOSITORIO_TEST_DB_DSN` (and, if needed, `REPOSITORIO_TEST_DB_USER` and `REPOSITORIO_TEST_DB_PASSWORD`). The test suite creates and cleans up its own schema.

Run the Admin UI type checks and unit tests inside `admin/`:

```sh
devenv shell -- sh -c 'cd admin && npm run typecheck && node --test test/*.test.mjs'
```

## Manual and Production Setup

### PostgreSQL Configuration

Create a PostgreSQL database and grant the Repositorio database role permission to create tables in its schema. Configure TCP settings in `/etc/rex/repositorio.conf` (or `./repositorio.conf`):

```text
DatabaseName = repositorio
DatabaseHost = db.example.net
DatabasePort = 5432
DatabaseUser = repositorio
DatabaseSSLMode = verify-full
```

- `DatabaseName` enables PostgreSQL storage. When omitted, `DatabaseHost` defaults to `127.0.0.1` and `DatabasePort` defaults to `5432`.
- Supply the password via `REPOSITORIO_DB_PASSWORD` or a libpq password file (`PGPASSFILE`). For `DatabaseSSLMode = verify-full`, make sure the CA is trusted by libpq.
- Alternatively, set `REPOSITORIO_DB_DSN` and `REPOSITORIO_DB_USER`; an explicit DSN takes precedence over `repositorio.conf`.

### Database Initialization, Import, Users, and Tokens

Run the database management commands:

```sh
repositorio --db-init
repositorio --db-import
repositorio --admin-create=admin
```

- `--db-init`: Creates or upgrades the PostgreSQL schema (including operation history, download progress, Infrastructure/SBOM tables, and API tokens). Run `--db-init` again after upgrading Repositorio.
- `--db-import`: Imports `<Repository ...>` blocks (including Docker and OSV settings) from `repositorio.conf` into PostgreSQL, updates matching names, and preserves database-only definitions. Global settings such as `RepositoryRoot`, `TagStyle`, and logging continue to come from `repositorio.conf`. Restart the built-in server after importing. Installations without a database continue reading repository definitions from `repositorio.conf`.
- `--admin-create=NAME`: Prompts for a password with confirmation on an interactive terminal, or reads one line from `stdin` for scripted setup. Passwords are hashed with Argon2id.

Manage scoped HS256 JWT API tokens from the CLI (or via **API Tokens** in the Admin UI):

```sh
repositorio --token-create=k8s-prod-controller --token-user=admin --token-scope=infrastructure --token-days=90
repositorio --token-list
repositorio --token-revoke=1
```

Available scopes are `infrastructure` (Service Tree and SBOMs) and `admin` (full access).

### Start Backend and Frontend Manually

Start the built-in Perl backend:

```sh
repositorio --server daemon -- --listen http://127.0.0.1:3000
```

Start the Next.js Admin UI in another terminal (for production, run `npm run build && npm run start`):

```sh
cd admin
npm ci
REPOSITORIO_API_URL=http://127.0.0.1:3000 REPOSITORIO_COOKIE_SECURE=false npm run dev
```

Open `http://127.0.0.1:3001/admin` and sign in. Session cookies default to `Secure` for HTTPS deployments; set `REPOSITORIO_COOKIE_SECURE=false` only for local HTTP testing.

## Configuration and CLI Reference

### Configuration File (`repositorio.conf`)

Repositorio looks for `./repositorio.conf`, `/etc/rex/repositorio.conf`, or `/usr/local/etc/rex/repositorio.conf`. See [repositorio.conf](repositorio.conf) for a full example.

```text
RepositoryRoot = /data/repositories
TagStyle       = TopDir

<Log4perl>
  config = log4perl.conf
</Log4perl>

<Repository debian-trixie>
  url   = https://deb.debian.org/debian/
  local = debian
  type  = Apt
  arch  = amd64
  dist  = trixie
  component = main
</Repository>
```

Example `log4perl.conf`:

```text
log4perl.rootLogger                    = INFO, FileAppndr1
log4perl.appender.FileAppndr1          = Log::Log4perl::Appender::File
log4perl.appender.FileAppndr1.filename = /var/log/repositorio.log
log4perl.appender.FileAppndr1.layout   = Log::Log4perl::Layout::SimpleLayout
```

### Mirroring Repositories

Mirror a single repository or all configured repositories:

```sh
repositorio --mirror --repo=debian-trixie
repositorio --mirror --repo=all
```

APT and RPM-MD mirrors refresh their release metadata on every run:
- `--update-metadata`: Re-download index files even if they already match the current release.
- `--update-files`: Re-download package files even if they already exist locally.

Download options can be set globally (`DownloadLocalAddress`, `DownloadTimeout`, `DownloadRetryCount`), per repository in `repositorio.conf` (`ip_family` as `ipv4`/`ipv6`/`both`, `download_timeout`, `download_parallelism`), or in the Admin UI under **Download settings**. After an idle timeout, Repositorio reconnects and retries up to 3 times per file.

Removing a mirror in the Admin UI deletes its configuration, local `head` state, and all snapshots (blocked while another job for that repository is queued or running). `repositorio --db-import` can restore a configuration still present in `repositorio.conf`, but not deleted files.

### Custom Repositories

Define a repository without an upstream `url`, initialize it, and manage packages:

```text
<Repository custom-el9-x86-64>
  local = custom-el9/x86_64/
  type  = Yum
</Repository>
```

```sh
repositorio --init --repo=custom-el9-x86-64
repositorio --add-file=my-package-1.0-1.x86_64.rpm --repo=custom-el9-x86-64
repositorio --remove-file=my-package-0.9-1.x86_64.rpm --repo=custom-el9-x86-64
```

On openSUSE/SLES clients, register custom `Yum` repositories with:

```sh
zypper ar -t YUM http://repo.example.net/head/custom-el9/x86_64/ custom-el9
```

### Tagging and Snapshots

Create a snapshot from `head` or clone an existing tag:

```sh
repositorio --tag=production --repo=debian-trixie
repositorio --clonetag=production --tag=production-2026-12 --repo=debian-trixie
```

### Errata and CVE Checks

Configure OSV on a repository using its exact OSV ecosystem and release identifier (see the [OSV ecosystem definitions](https://ossf.github.io/osv-schema/#affectedpackage-field)):

```text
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

Import the OSV dump and query a package:

```sh
repositorio --repo=debian-trixie --update-errata
repositorio --repo=debian-trixie --errata --package=openssl --arch=amd64 --version=3.5.0-1
repositorio --repo=debian-trixie --errata --package=openssl --arch=amd64 --version=3.5.0-1 --tag=production --errata-json
```

Notes:
- `--update-errata` downloads the ecosystem archive from [OSV data dumps](https://google.github.io/osv.dev/data/#data-dumps). Set `errata_archive` to a local ZIP path for offline imports.
- For `Yum` and `OpenSuSE`, Repositorio also reads RPM `updateinfo` metadata from the selected tag (set `errata = updateinfo` for RPM-only advisory lookups). An exact RPM security fix closes an open OSV range for that build when both share an advisory ID.
- HTTP query example:

```sh
curl -G 'http://127.0.0.1:3000/head/debian-trixie/errata' \
  --data-urlencode 'package=openssl' \
  --data-urlencode 'arch=amd64' \
  --data-urlencode 'version=3.5.0-1' \
  --data-urlencode 'format=details'
```

### SBOM Imports and Trivy Scanning

Generate CycloneDX SBOMs with Trivy from a project checkout, container image, or host filesystem and upload them in **Infrastructure -> SBOM Import** or via the upload scripts:

```sh
trivy fs --format cyclonedx --output project.cdx.json .
trivy image --format cyclonedx --output checkout-api.cdx.json checkout-api:1.8.4
trivy rootfs --format cyclonedx --output system.cdx.json /
```

```sh
REPOSITORIO_API_URL=http://127.0.0.1:3002 REPOSITORIO_API_TOKEN="$TOKEN" \
  scripts/upload-project-sbom.sh ./my-project
REPOSITORIO_API_URL=http://127.0.0.1:3002 REPOSITORIO_API_TOKEN="$TOKEN" \
  scripts/upload-docker-container-sboms.sh
```

The backend runs `trivy sbom` asynchronously after each import. Ensure `trivy` is in the backend process's `PATH` or set `REPOSITORIO_TRIVY` to an absolute executable path, and ensure the backend has a writable Trivy cache and access to the configured vulnerability database.

### Serving Repositories

For production HTTP delivery, point Apache or nginx at `RepositoryRoot`. For built-in serving, run:

```sh
repositorio --repo=debian-trixie --server prefork
```

### Docker and OCI Registry

Add a `Docker` repository to `repositorio.conf` (or manage it via the database):

```text
<Repository docker>
  local = docker-images
  type  = Docker
</Repository>
```

Initialize and start the registry:

```sh
repositorio --repo=docker --init
repositorio --repo=docker --server daemon -- --listen http://127.0.0.1:5000
```

Push and pull images:

```sh
docker tag my-image:latest 127.0.0.1:5000/example/my-image:latest
docker push 127.0.0.1:5000/example/my-image:latest
docker pull 127.0.0.1:5000/example/my-image:latest
```

To require authentication, configure both `auth_user` and `auth_password_file` (one-line password file readable only by the service account) and serve over HTTPS via a TLS reverse proxy.

## Help and License

- **Issues & Bug Reports**: [GitHub Issues](https://github.com/RexOps/repositorio/issues)
- **License**: Apache License 2.0
