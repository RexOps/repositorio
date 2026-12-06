#!/usr/bin/env bash
# Generate a CycloneDX SBOM from a project directory and upload it to Repositorio.
set -euo pipefail

usage() {
  cat <<'HELP'
Usage: upload-project-sbom.sh PROJECT_DIR [SYSTEM_ID]

Set REPOSITORIO_API_URL to the Repositorio backend URL.
Pass an infrastructure- or admin-scoped API token in REPOSITORIO_API_TOKEN,
pass an existing admin session in REPOSITORIO_SESSION_TOKEN, or set
REPOSITORIO_USER and optionally REPOSITORIO_PASSWORD (prompted if unset).

The project directory name identifies the service that receives the SBOM.
The script reuses the service if it exists and creates it otherwise.
With SYSTEM_ID, the service belongs to that existing system. Without it, the
service is unassigned and can be moved to a system later in the Service Tree.

Requires Trivy, curl, and jq. Prints the import ID once the server accepts the
SBOM and queues its scan. The temporary local SBOM is removed on exit.

Example:
  REPOSITORIO_API_URL=http://127.0.0.1:3000 REPOSITORIO_USER=admin \
    scripts/upload-project-sbom.sh ./my-project 42
HELP
}

die() {
  printf 'Error: %s\n' "$*" >&2
  exit 1
}

case "${1-}" in
  -h|--help) usage; exit 0 ;;
esac
if (( $# < 1 || $# > 2 )) || [[ -z $1 ]]; then
  usage >&2
  exit 2
fi

system_id=${2-}
if (( $# == 2 )) && [[ ! $system_id =~ ^[1-9][0-9]{0,18}$ ]]; then
  die "SYSTEM_ID must be a positive numeric ID."
fi

# Keep credentials out of curl's command-line arguments and child environments.
api_token=${REPOSITORIO_API_TOKEN-}
session_token=${REPOSITORIO_SESSION_TOKEN-}
login_password=${REPOSITORIO_PASSWORD-}
unset REPOSITORIO_API_TOKEN REPOSITORIO_SESSION_TOKEN REPOSITORIO_PASSWORD
if [[ -n $api_token && -n $session_token ]]; then
  die "Set either REPOSITORIO_API_TOKEN or REPOSITORIO_SESSION_TOKEN, not both."
fi

for command_name in trivy curl jq; do
  command -v "$command_name" >/dev/null || die "$command_name was not found."
done

base_url=${REPOSITORIO_API_URL-}
if [[ ! $base_url =~ ^https?://[^/?#@[:space:]]+(/[^?#[:space:]]*)?$ ]]; then
  die "Set REPOSITORIO_API_URL to the HTTP or HTTPS backend URL."
fi
api_url="${base_url%/}/_repositorio/admin"

project_dir=$(CDPATH= cd -P -- "$1" && printf '%s/' "$PWD") || die "Could not open project directory '$1'."
project_dir=${project_dir%/}
project_name=$(jq -ner --arg name "${project_dir##*/}" '
  $name | gsub("^\\s+|\\s+$"; "")
  | select(length > 0 and length <= 120 and (test("[[:cntrl:]]") | not))
') || die "The project directory needs a name of 1–120 characters without control characters."

if [[ -n $api_token ]]; then
  (( ${#api_token} <= 4096 )) && [[ $api_token =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]] \
    || die "Invalid Repositorio API token."
elif [[ -n $session_token ]]; then
  [[ $session_token =~ ^[0-9a-fA-F]{64}$ ]] || die "Invalid Repositorio session token."
else
  [[ -n ${REPOSITORIO_USER-} ]] || die "Set REPOSITORIO_API_TOKEN, REPOSITORIO_SESSION_TOKEN, or REPOSITORIO_USER."
  if [[ -z $login_password ]]; then
    [[ -t 0 ]] || die "Set REPOSITORIO_API_TOKEN, REPOSITORIO_SESSION_TOKEN, or REPOSITORIO_PASSWORD for unattended runs."
    IFS= read -rs -p 'Repositorio password: ' login_password || die "Could not read the password."
    printf '\n' >&2
  fi
fi

umask 077
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/repositorio-project-sbom.XXXXXXXX")
sbom="$work_dir/project.cdx.json"
response="$work_dir/response.json"
auth_header="$work_dir/authorization"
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
    --write-out '%{http_code}' --url "$api_url$endpoint" "$@") \
    || die "Could not complete the Repositorio request."
}

api_error() {
  local message
  message=$(jq -r '.error | strings' "$response" 2>/dev/null) || message=
  die "$1 (HTTP $http_status)${message:+: $message}"
}

if [[ -n $api_token ]]; then
  bearer_token=$api_token
elif [[ -n $session_token ]]; then
  bearer_token=$session_token
else
  credentials=$(printf '%s' "$login_password" | jq -Rs --arg username "$REPOSITORIO_USER" \
    '{username: $username, password: .}')
  unset login_password
  request /session --header 'Content-Type: application/json' --data-binary @- <<< "$credentials"
  unset credentials
  [[ $http_status == 201 ]] || api_error "Repositorio login failed"
  bearer_token=$(jq -er '.token | strings | select(test("^[0-9a-fA-F]{64}$"))' "$response") \
    || die "Repositorio returned an invalid session token."
  own_session=1
fi
printf 'Authorization: Bearer %s\n' "$bearer_token" > "$auth_header"
unset api_token session_token bearer_token login_password

load_target() {
  request /infrastructure
  [[ $http_status == 200 ]] || api_error "Could not load the Service Tree"
  if [[ -n $system_id ]]; then
    jq -e --arg id "$system_id" 'any(.nodes[]; .kind == "system" and .id == $id)' \
      "$response" >/dev/null || die "System ID $system_id was not found."
  fi
  target=$(jq -r --arg parent "$system_id" --arg name "$project_name" '
    .nodes[] | select(.kind == "service" and (.parentId // "") == $parent
      and (.name | ascii_downcase) == ($name | ascii_downcase)) | .id
  ' "$response")
}

load_target
printf 'Generating CycloneDX SBOM for %s …\n' "$project_name" >&2
project_parent=${project_dir%/*}
# Use a relative target so the SBOM does not include the local checkout path.
(cd -- "${project_parent:-/}" && trivy fs --offline-scan --format cyclonedx "./${project_dir##*/}") \
  > "$sbom" || die "Trivy could not generate the SBOM."
bytes=$(wc -c < "$sbom")
if (( bytes == 0 || bytes > 10485760 )); then
  die "The SBOM is empty or above the 10 MiB upload limit."
fi

if [[ -z $target ]]; then
  payload=$(jq -nc --arg parent "$system_id" --arg name "$project_name" \
    '{kind: "service", parentId: (if $parent == "" then null else $parent end), $name}')
  request /infrastructure/nodes --header 'Content-Type: application/json' --data-binary "$payload"
  case "$http_status" in
    201) target=$(jq -er '.id | strings' "$response") ;;
    409)
      # Another run may have created the same service during the scan.
      load_target
      [[ -n $target ]] || die "Could not find a matching service after a name conflict."
      ;;
    *) api_error "Could not create service '$project_name'" ;;
  esac
fi

query=$(jq -nr --arg target "$target" --arg name "$project_name.cdx.json" \
  '"target=\($target | @uri)&filename=\($name | @uri)"')
request "/infrastructure/imports?$query" --header 'Content-Type: application/octet-stream' \
  --data-binary "@$sbom"
[[ $http_status == 202 ]] || api_error "Could not upload SBOM"
import_id=$(jq -er '.id | strings' "$response")
printf 'Queued Repositorio scan %s for %s (service ID %s).\n' "$import_id" "$project_name" "$target"
