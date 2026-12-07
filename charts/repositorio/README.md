# Repositorio Helm Chart

Deploys the **Repositorio** package repository backend, Next.js **Admin UI**, optional embedded **PostgreSQL** (`StatefulSet`), and optional **Docker/OCI Registry** onto Kubernetes.

## Prerequisites

- Kubernetes 1.25+
- Helm 3.12+
- A `StorageClass` supporting dynamic provisioning (or an `existingClaim`) for `/data/repositories` and PostgreSQL

## Quick Start

### Install from OCI Registry (GHCR)

```sh
helm install repositorio oci://ghcr.io/rexops/charts/repositorio \
  --namespace repositorio \
  --create-namespace \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host=repo.example.com \
  --set ingress.tls[0].secretName=repositorio-tls \
  --set ingress.tls[0].hosts[0]=repo.example.com
```

### Install from Local Checkout

```sh
helm install repositorio ./charts/repositorio \
  --namespace repositorio \
  --create-namespace
```

Create an initial administrator user if you did not pre-seed one via `auth.initialAdmin`:

```sh
kubectl -n repositorio exec -it deploy/repositorio-backend -- repositorio --admin-create=admin
```

## Configuration

### Embedded PostgreSQL vs. External Database

By default, the chart deploys an embedded `postgres:17-alpine` `StatefulSet` (`postgresql.enabled=true`). If `postgresql.auth.password` is left empty, a random password is generated on initial install and preserved across `helm upgrade` via Helm `lookup`.

To use an external PostgreSQL instance (e.g., CloudNativePG or Managed PostgreSQL):

```yaml
postgresql:
  enabled: false

externalDatabase:
  host: pg-cluster-rw.database.svc.cluster.local
  port: 5432
  database: repositorio
  sslMode: verify-full
  username: repositorio
  existingSecret: repositorio-db-credentials
  existingSecretPasswordKey: password
```

Alternatively, pass a full `dbi:Pg:` connection string via `externalDatabase.dsn` or `externalDatabase.existingSecretDsnKey`.

### Ingress & TLS

When `ingress.enabled=true`, the Ingress routes:
- `/admin` (`Prefix`) -> `<fullname>-admin:3001`
- `/` (`Prefix`) -> `<fullname>-backend:3002`

For SBOM uploads (up to 10 MiB by default) behind `ingress-nginx`, increase the body size limit:

```yaml
ingress:
  enabled: true
  className: nginx
  annotations:
    nginx.ingress.kubernetes.io/proxy-body-size: "16m"
  hosts:
    - host: repo.example.com
  tls:
    - secretName: repositorio-tls
      hosts:
        - repo.example.com
```

> **Note:** `admin.cookieSecure` defaults to `true`. If you test over plain HTTP without TLS, set `--set admin.cookieSecure=false` so browsers accept the session cookie.

### Trivy SBOM Scanning Cache

To persist the Trivy vulnerability database across pod restarts (when using a backend image built with `INSTALL_TRIVY=true` or a custom Trivy sidecar/binary via `backend.trivyPath`), enable the cache PVC:

```yaml
persistence:
  trivyCache:
    enabled: true
    size: 5Gi
```

### Optional Docker / OCI Container Registry

Enable `registry.enabled=true` to deploy a dedicated Distribution API v2 registry pod:

```yaml
registry:
  enabled: true
  repositoryName: docker
  localPath: docker-images
  auth:
    enabled: true
    username: push
    password: change-me-strong-password
  persistence:
    # "shared" mounts persistence.repositories so the Admin UI can inspect manifests & tags.
    # For multi-node clusters where backend and registry run on different nodes, use RWX storage.
    mode: shared
  ingress:
    enabled: true
    className: nginx
    annotations:
      nginx.ingress.kubernetes.io/proxy-body-size: "0"
    hosts:
      - host: registry.example.com
    tls:
      - secretName: repositorio-registry-tls
        hosts:
          - registry.example.com
```

### Persistence & Rollout Strategy

`persistence.repositories` defaults to `ReadWriteOnce` (`50Gi`). Consequently, `backend.strategy` (and `registry.strategy` in `shared` or RWO `dedicated` mode) defaults to `Recreate` to avoid Multi-Attach volume deadlocks during pod rollouts. If you use a `ReadWriteMany` `StorageClass`, you can override `backend.strategy.type: RollingUpdate`.

## Key Values

| Parameter | Description | Default |
|---|---|---|
| `global.imageRegistry` | Global image registry override | `""` |
| `global.imageTag` | Global tag override for Repositorio images | `""` |
| `backend.image.repository` | Backend image repository | `rexops/repositorio` |
| `backend.serverMode` | Mojolicious server mode (`prefork` or `daemon`) | `prefork` |
| `backend.logLevel` | Backend log level (`MOJO_LOG_LEVEL`) | `info` |
| `admin.image.repository` | Admin UI image repository | `rexops/repositorio-admin` |
| `admin.cookieSecure` | Set `Secure` attribute on session cookies | `true` |
| `auth.existingSecret` | Existing Secret for `jwtSecret` and/or initial admin password | `""` |
| `auth.jwtSecret` | Explicit HS256 JWT secret (>= 32 bytes) | `""` |
| `auth.initialAdmin.username` | Optional initial admin username created on startup | `""` |
| `persistence.repositories.enabled` | Enable PVC for `/data/repositories` | `true` |
| `persistence.repositories.size` | Size of repositories PVC | `50Gi` |
| `persistence.trivyCache.enabled` | Enable PVC for `/var/cache/trivy` | `false` |
| `postgresql.enabled` | Deploy embedded PostgreSQL `StatefulSet` | `true` |
| `externalDatabase.host` | External PostgreSQL host (`postgresql.enabled=false`) | `""` |
| `ingress.enabled` | Enable Kubernetes `Ingress` for `/admin` and `/` | `false` |
| `registry.enabled` | Enable optional Docker/OCI Registry `Deployment` | `false` |

See [values.yaml](values.yaml) for the complete list of configurable parameters.

## Upgrading

- After upgrading to a newer `appVersion`, the backend container automatically runs `repositorio --db-init` on startup to apply schema migrations.
- Always back up PostgreSQL and `/data/repositories` before major upgrades.
