#!/bin/sh
set -eu

init_database() {
  attempt=0
  max_attempts="${REPOSITORIO_DB_INIT_RETRIES:-30}"
  until repositorio --db-init >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge "$max_attempts" ]; then
      echo "Database initialization failed after ${max_attempts} attempts:" >&2
      repositorio --db-init
      exit 1
    fi
    sleep 1
  done
  echo "Repositorio database schema is ready."
}

bootstrap_admin() {
  if [ -n "${REPOSITORIO_ADMIN_USER:-}" ] && [ -n "${REPOSITORIO_ADMIN_PASSWORD:-}" ]; then
    if ! err=$(printf '%s\n' "$REPOSITORIO_ADMIN_PASSWORD" | repositorio --admin-create="$REPOSITORIO_ADMIN_USER" 2>&1); then
      case "$err" in
        *"already exists"*) ;;
        *)
          printf '%s\n' "$err" >&2
          exit 1
          ;;
      esac
    else
      echo "Created initial administrator '${REPOSITORIO_ADMIN_USER}'."
    fi
  fi
}

if [ "$#" -eq 0 ]; then
  if [ -n "${REPOSITORIO_DB_DSN:-}" ] || grep -Eq '^[[:space:]]*DatabaseName[[:space:]]*=' /etc/rex/repositorio.conf 2>/dev/null; then
    init_database
    bootstrap_admin
  fi
  exec repositorio --server "${REPOSITORIO_SERVER_MODE:-prefork}" -- --listen "${REPOSITORIO_LISTEN:-http://0.0.0.0:3002}"
fi

case "$1" in
  -*)
    exec repositorio "$@"
    ;;
  *)
    exec "$@"
    ;;
esac
