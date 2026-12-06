#!/usr/bin/env bash
# Upload a CycloneDX SBOM for each running Docker container in the active context.
set -euo pipefail

usage() {
  cat <<'HELP'
Usage: upload-docker-container-sboms.sh [system-id-or-name]

Set REPOSITORIO_API_URL to the Repositorio backend URL.
Pass an infrastructure- or admin-scoped API token in REPOSITORIO_API_TOKEN,
pass an existing admin session in REPOSITORIO_SESSION_TOKEN, or set
REPOSITORIO_USER and optionally REPOSITORIO_PASSWORD (prompted if unset).

If a system is given, it must exist in the Service Tree and each container is
assigned to a service under that system. If omitted, containers are assigned
to unassigned services without a system and can be assigned to a system later
in the Service Tree. Missing services are created automatically. The script
scans the exported container filesystem with Docker and Trivy, including
changes inside the container. Mounted volumes and bind mounts are excluded.

Requires Docker, Trivy, curl, jq, and Python 3 with tarfile.data_filter
(for example Python 3.12+). Uploads queue scans on the server. An error for one
container does not stop the others, but the script exits nonzero if any failed.

Examples (local development):
  REPOSITORIO_API_URL=http://127.0.0.1:3002 REPOSITORIO_USER=admin \
    scripts/upload-docker-container-sboms.sh
  REPOSITORIO_API_URL=http://127.0.0.1:3002 REPOSITORIO_USER=admin \
    scripts/upload-docker-container-sboms.sh 'Docker Host'
HELP
}

die() {
  printf 'Error: %s\n' "$*" >&2
  exit 1
}

case "${1-}" in
  -h|--help) usage; exit 0 ;;
esac
if (( $# > 1 )) || [[ $# == 1 && -z $1 ]]; then
  usage >&2
  exit 2
fi
system_selector=${1-}

# Keep credentials out of curl's command-line arguments and child environments.
api_token=${REPOSITORIO_API_TOKEN-}
session_token=${REPOSITORIO_SESSION_TOKEN-}
login_password=${REPOSITORIO_PASSWORD-}
unset REPOSITORIO_API_TOKEN REPOSITORIO_SESSION_TOKEN REPOSITORIO_PASSWORD
if [[ -n $api_token && -n $session_token ]]; then
  die "Set either REPOSITORIO_API_TOKEN or REPOSITORIO_SESSION_TOKEN, not both."
fi

command -v docker >/dev/null || die "Docker was not found."
containers=$(docker ps --no-trunc --format '{{.ID}} {{.Names}}') || die "Could not list running Docker containers."
if [[ -z $containers ]]; then
  printf 'No running Docker containers.\n'
  exit 0
fi

for command_name in trivy curl jq python3; do
  command -v "$command_name" >/dev/null || die "$command_name was not found."
done
python3 -c 'from tarfile import data_filter' 2>/dev/null || die "Python needs tarfile.data_filter. Use an up-to-date Python installation."

base_url=${REPOSITORIO_API_URL-}
if [[ ! $base_url =~ ^https?://[^/?#@[:space:]]+(/[^?#[:space:]]*)?$ ]]; then
  die "Set REPOSITORIO_API_URL to the HTTP or HTTPS backend URL."
fi
api_url="${base_url%/}/_repositorio/admin"

umask 077
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/repositorio-docker-sboms.XXXXXXXX")
response="$work_dir/response.json"
auth_header="$work_dir/authorization"
nodes="$work_dir/nodes.json"
own_session=0

curl_options=(--silent --show-error --connect-timeout 10 --globoff --proto '=http,https')

cleanup() {
  if [[ $own_session == 1 ]]; then
    curl --disable "${curl_options[@]}" --max-time 5 --output /dev/null \
      --header "@$auth_header" --request DELETE --url "$api_url/session" || true
  fi
  rm -rf -- "$work_dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
: > "$auth_header"

request() {
  local endpoint=$1
  shift
  http_status=$(curl --disable "${curl_options[@]}" --max-time 300 \
    --header "@$auth_header" --header 'Accept: application/json' --output "$response" \
    --write-out '%{http_code}' --url "$api_url$endpoint" "$@")
}

api_error() {
  local message
  message=$(jq -r '.error | strings' "$response" 2>/dev/null) || message=
  printf '%s (HTTP %s)%s\n' "$1" "$http_status" "${message:+: $message}" >&2
}

if [[ -n $api_token ]]; then
  (( ${#api_token} <= 4096 )) && [[ $api_token =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]] \
    || die "Invalid Repositorio API token."
  bearer_token=$api_token
elif [[ -n $session_token ]]; then
  [[ $session_token =~ ^[0-9a-fA-F]{64}$ ]] || die "Invalid Repositorio session token."
  bearer_token=$session_token
else
  [[ -n ${REPOSITORIO_USER-} ]] || die "Set REPOSITORIO_API_TOKEN, REPOSITORIO_SESSION_TOKEN, or REPOSITORIO_USER."
  if [[ -z $login_password ]]; then
    [[ -t 0 ]] || die "Set REPOSITORIO_API_TOKEN, REPOSITORIO_SESSION_TOKEN, or REPOSITORIO_PASSWORD for unattended runs."
    IFS= read -rs -p 'Repositorio password: ' login_password
    printf '\n' >&2
  fi
  credentials=$(printf '%s' "$login_password" | jq -Rs --arg username "$REPOSITORIO_USER" \
    '{username: $username, password: .}')
  unset login_password
  request /session --header 'Content-Type: application/json' --data-binary @- \
    <<< "$credentials" || die "Could not connect to Repositorio."
  unset credentials
  if [[ $http_status != 201 ]]; then
    api_error "Repositorio login failed"
    exit 1
  fi
  bearer_token=$(jq -er '.token | strings | select(test("^[0-9a-fA-F]{64}$"))' "$response") \
    || die "Repositorio returned an invalid session token."
  own_session=1
fi
printf 'Authorization: Bearer %s\n' "$bearer_token" > "$auth_header"
unset api_token session_token bearer_token login_password

refresh_nodes() {
  request /infrastructure || return 1
  if [[ $http_status != 200 ]]; then
    api_error "Could not load the Service Tree"
    return 1
  fi
  cp "$response" "$nodes"
}

refresh_nodes || exit 1
system_id=
if [[ -n $system_selector ]]; then
  system_id=$(jq -er --arg selector "$system_selector" '
    [.nodes[] | select(.kind == "system" and (.id == $selector or .name == $selector))]
    | if length == 1 then .[0].id else empty end
  ' "$nodes") || die "System '$system_selector' was not found or is ambiguous. Use its ID."
fi

find_service() {
  jq -r --arg parent "$system_id" --arg name "$1" '
    .nodes[] | select(
      .kind == "service"
      and (if $parent == "" then .parentId == null else .parentId == $parent end)
      and (.name | ascii_downcase) == ($name | ascii_downcase)
    ) | .id
  ' "$nodes"
}

service_id() {
  local name=$1 target payload
  target=$(find_service "$name") || return 1
  if [[ -n $target ]]; then
    printf '%s\n' "$target"
    return 0
  fi
  payload=$(jq -nc --arg parentId "$system_id" --arg name "$name" \
    '{kind: "service", parentId: (if $parentId == "" then null else $parentId end), $name}') || return 1
  request /infrastructure/nodes --header 'Content-Type: application/json' \
    --data-binary "$payload" || return 1
  case "$http_status" in
    201) jq -er '.id | strings' "$response" ;;
    409)
      # A concurrent run may have created the same service.
      refresh_nodes || return 1
      target=$(find_service "$name") || return 1
      [[ -n $target ]] || return 1
      printf '%s\n' "$target"
      ;;
    *) api_error "Could not create service '$name'"; return 1 ;;
  esac
}

extract_rootfs() {
  python3 - "$1" "$2" <<'PY'
import posixpath
import sys
import tarfile


def container_data(member, destination):
    if member.issym() and member.linkname.startswith("/"):
        # Absolute symlinks are rooted in the container, such as /etc/os-release.
        member.linkname = posixpath.relpath(
            posixpath.normpath(member.linkname),
            "/" + posixpath.dirname(member.name).lstrip("/"),
        )
    try:
        return tarfile.data_filter(member, destination)
    except (tarfile.SpecialFileError, tarfile.AbsoluteLinkError,
            tarfile.LinkOutsideDestinationError):
        return None


with tarfile.open(sys.argv[1]) as archive:
    archive.extractall(sys.argv[2], filter=container_data)
PY
}

upload_container() {
  local id=$1 name=$2 name_hash target import_id query bytes
  local container_dir="$work_dir/container"
  local archive="$container_dir/rootfs.tar"
  local sbom="$container_dir/container.cdx.json"

  if (( ${#name} > 120 )); then
    name_hash=$(python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest()[:16])' "$name") || return 1
    name="${name:0:103}-$name_hash"
  fi
  local rootfs="$container_dir/filesystem/$name"
  mkdir -p "$rootfs" || return 1
  docker export --output "$archive" "$id" || return 1
  extract_rootfs "$archive" "$rootfs" || return 1
  rm -- "$archive" || return 1
  (cd "$container_dir/filesystem" && trivy rootfs --offline-scan --format cyclonedx --output "$sbom" "$name") || return 1

  bytes=$(wc -c < "$sbom") || return 1
  if (( bytes == 0 || bytes > 10485760 )); then
    printf 'SBOM is empty or above the 10 MiB upload limit.\n' >&2
    return 1
  fi

  target=$(service_id "$name") || return 1
  query=$(jq -nr --arg target "$target" --arg name "$name.cdx.json" \
    '"target=\($target | @uri)&filename=\($name | @uri)"') || return 1
  request "/infrastructure/imports?$query" --header 'Content-Type: application/octet-stream' \
    --data-binary "@$sbom" || return 1
  if [[ $http_status != 202 ]]; then
    api_error "Could not upload SBOM"
    return 1
  fi
  import_id=$(jq -er '.id | strings' "$response") || return 1
  printf 'Queued Repositorio scan %s for %s.\n' "$import_id" "$name"
}

uploaded=0
failed=0
while read -r container_id container_name; do
  printf 'Scanning %s (%s) …\n' "$container_name" "${container_id:0:12}"
  if upload_container "$container_id" "$container_name"; then
    uploaded=$((uploaded + 1))
  else
    printf 'Failed to upload SBOM for %s.\n' "$container_name" >&2
    failed=$((failed + 1))
  fi
  rm -rf -- "$work_dir/container"
done <<< "$containers"

printf '%s uploaded, %s failed.\n' "$uploaded" "$failed"
(( failed == 0 ))
