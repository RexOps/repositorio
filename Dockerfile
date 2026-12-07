# syntax=docker/dockerfile:1

ARG PERL_IMAGE=perl:5.42-slim
ARG NODE_IMAGE=node:22-alpine

# ==============================================================================
# Stage 1: Build Perl CPAN dependencies for backend
# ==============================================================================
FROM ${PERL_IMAGE} AS backend-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    curl \
    libdb-dev \
    libexpat1-dev \
    libpq-dev \
    libssl-dev \
    libxml2-dev \
    pkg-config \
    zlib1g-dev \
  && rm -rf /var/lib/apt/lists/*

# Install Perl runtime dependencies from dist.ini / devenv.nix
RUN cpanm --notest --quiet \
    common::sense \
    Config::General \
    Crypt::Argon2 \
    Crypt::URandom \
    DB_File \
    DBI \
    DBD::Pg \
    IO::All \
    IO::Socket::SSL \
    JSON::XS \
    List::MoreUtils \
    Log::Dispatch \
    LWP::Protocol::https \
    LWP::UserAgent \
    Mojolicious \
    Moose \
    Params::Validate \
    Term::ReadKey \
    Try::Tiny \
    URI \
    XML::LibXML \
    XML::Simple \
  && rm -rf /root/.cpanm

# ==============================================================================
# Stage 2: Backend runtime image (ghcr.io/<owner>/repositorio)
# ==============================================================================
FROM ${PERL_IMAGE} AS backend

ARG INSTALL_TRIVY=false
ARG TRIVY_VERSION=0.69.3
ARG TARGETARCH

LABEL org.opencontainers.image.title="Repositorio Backend" \
      org.opencontainers.image.description="Linux package repository mirroring, snapshots, OCI registry, and errata/SBOM backend" \
      org.opencontainers.image.source="https://github.com/RexOps/repositorio" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN apt-get update && apt-get install -y --no-install-recommends \
    apt-utils \
    ca-certificates \
    createrepo-c \
    curl \
    gnupg \
    libdb5.3t64 \
    libexpat1 \
    libpq5 \
    libxml2 \
    xz-utils \
    zlib1g \
    zstd \
  && if [ -x /usr/bin/createrepo_c ] && [ ! -e /usr/local/bin/createrepo ]; then \
       ln -s /usr/bin/createrepo_c /usr/local/bin/createrepo; \
     fi \
  && rm -rf /var/lib/apt/lists/*

RUN if [ "${INSTALL_TRIVY}" = "true" ]; then \
      case "${TARGETARCH}" in \
        amd64) trivy_arch="64bit" ;; \
        arm64) trivy_arch="ARM64" ;; \
        *) echo "Unsupported architecture for Trivy: ${TARGETARCH}" >&2; exit 1 ;; \
      esac && \
      curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${trivy_arch}.tar.gz" \
        | tar -xz -C /usr/local/bin trivy && \
      chmod 0755 /usr/local/bin/trivy; \
    fi

COPY --from=backend-builder /usr/local/lib/perl5/site_perl /usr/local/lib/perl5/site_perl

WORKDIR /opt/repositorio
COPY bin/ ./bin/
COPY lib/ ./lib/
COPY docker/repositorio.conf /etc/rex/repositorio.conf
COPY docker/backend-entrypoint.sh /usr/local/bin/backend-entrypoint.sh

RUN printf '#!/bin/sh\nexec perl /opt/repositorio/bin/repositorio "$@"\n' > /usr/local/bin/repositorio \
  && chmod 0755 /opt/repositorio/bin/repositorio /usr/local/bin/repositorio /usr/local/bin/backend-entrypoint.sh \
  && groupadd --system --gid 10001 repositorio \
  && useradd --system --uid 10001 --gid repositorio --create-home --home-dir /var/lib/repositorio --shell /usr/sbin/nologin repositorio \
  && mkdir -p /data/repositories /var/cache/trivy \
  && chown -R repositorio:repositorio /data/repositories /var/cache/trivy /var/lib/repositorio

ENV HOME=/var/lib/repositorio \
    XDG_CACHE_HOME=/var/cache \
    PERL5LIB=/opt/repositorio/lib \
    REPOSITORIO_LISTEN=http://0.0.0.0:3002 \
    REPOSITORIO_SERVER_MODE=prefork

USER repositorio
WORKDIR /data/repositories
VOLUME ["/data/repositories", "/var/cache/trivy"]
EXPOSE 3002

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD perl -MIO::Socket::INET -e 'exit(IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => 3002, Timeout => 3) ? 0 : 1)'

ENTRYPOINT ["/usr/local/bin/backend-entrypoint.sh"]

# ==============================================================================
# Stage 3: Build Next.js Admin UI
# ==============================================================================
FROM ${NODE_IMAGE} AS admin-builder

WORKDIR /app
COPY admin/package.json admin/package-lock.json ./
RUN npm ci

COPY admin/ ./
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

# ==============================================================================
# Stage 4: Admin UI runtime image (ghcr.io/<owner>/repositorio-admin)
# ==============================================================================
FROM ${NODE_IMAGE} AS admin

LABEL org.opencontainers.image.title="Repositorio Admin UI" \
      org.opencontainers.image.description="Next.js Admin web interface for Repositorio" \
      org.opencontainers.image.source="https://github.com/RexOps/repositorio" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3001

RUN addgroup --system --gid 10001 nextjs \
  && adduser --system --uid 10001 --ingroup nextjs nextjs

COPY --from=admin-builder --chown=nextjs:nextjs /app/.next/standalone ./
COPY --from=admin-builder --chown=nextjs:nextjs /app/.next/static ./.next/static

USER nextjs
EXPOSE 3001

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD node -e 'fetch("http://127.0.0.1:3001/admin").then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))'

CMD ["node", "server.js"]
