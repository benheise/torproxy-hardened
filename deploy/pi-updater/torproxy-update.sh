#!/usr/bin/env bash
# Keep a Portainer-managed torproxy stack on the newest *verified* image.
#
#   torproxy-update.sh            check, verify, and update (or notify, see MODE)
#   torproxy-update.sh --dry-run  check and verify only; change nothing
#
# Each run:
#   1. resolves IMAGE:TAG (default ghcr.io/benheise/torproxy-hardened:latest)
#      to its index digest;
#   2. reads the digest the Portainer stack currently pins;
#   3. if they differ, runs scripts/verify-image.sh on the new digest:
#      cosign signature and SBOM/vulnerability attestations made by this
#      repository's build workflow on main (and GitHub provenance when gh is
#      installed and logged in);
#   4. MODE=update: rewrites the digest in the stack and redeploys it through
#      the Portainer API, waits for the container to report healthy, and rolls
#      back to the previous digest if it doesn't. MODE=notify: only reports.
#
# A signed pipeline only protects you if something verifies before deploying;
# Portainer CE does not check signatures, so this does.
#
# Settings: /etc/torproxy-updater.env (root:root, 0600), see the example file.
#   PORTAINER_URL      e.g. https://127.0.0.1:9443
#   PORTAINER_API_KEY  Portainer access token (My account > Access tokens)
#   PORTAINER_INSECURE 1 to accept Portainer's self-signed certificate
#   STACK_NAME         default torproxy
#   CONTAINER          default torproxy
#   IMAGE              default ghcr.io/benheise/torproxy-hardened
#   TAG                default latest (bridges for the bridges variant)
#   MODE               update (default) or notify
#   VERIFY_SCRIPT      default /usr/local/lib/torproxy/verify-image.sh
#   NOTIFY_URL         optional: POST a one-line message here (e.g. an ntfy topic)
#   HEALTH_TIMEOUT     seconds to wait for "healthy" after an update (default 600)
#
# Needs: bash, curl, jq, docker (buildx), cosign 3.x; gh optional.
set -euo pipefail

dry_run=0
[[ "${1:-}" == --dry-run ]] && dry_run=1

: "${PORTAINER_URL:?PORTAINER_URL is required}"
: "${PORTAINER_API_KEY:?PORTAINER_API_KEY is required}"
STACK_NAME=${STACK_NAME:-torproxy}
CONTAINER=${CONTAINER:-torproxy}
IMAGE=${IMAGE:-ghcr.io/benheise/torproxy-hardened}
TAG=${TAG:-latest}
MODE=${MODE:-update}
VERIFY_SCRIPT=${VERIFY_SCRIPT:-/usr/local/lib/torproxy/verify-image.sh}
HEALTH_TIMEOUT=${HEALTH_TIMEOUT:-600}

log() { echo "torproxy-update: $*"; }
notify() {
  log "$*"
  if [[ -n "${NOTIFY_URL:-}" ]]; then
    curl -fsS --max-time 20 -d "torproxy-update: $*" "$NOTIFY_URL" >/dev/null || log "notification failed"
  fi
}
die() { notify "ERROR: $*"; exit 1; }

curl_opts=(-fsS --max-time 60 -H "X-API-Key: $PORTAINER_API_KEY")
[[ "${PORTAINER_INSECURE:-0}" == 1 ]] && curl_opts+=(-k)
api() { # METHOD PATH [JSON-BODY-FILE]
  local method=$1 path=$2
  if [[ -n "${3:-}" ]]; then
    curl "${curl_opts[@]}" -X "$method" -H 'Content-Type: application/json' \
      --data-binary "@$3" "$PORTAINER_URL/api$path"
  else
    curl "${curl_opts[@]}" -X "$method" "$PORTAINER_URL/api$path"
  fi
}

# 1. What is published now.
want=$(docker buildx imagetools inspect "$IMAGE:$TAG" --format '{{json .Manifest}}' | jq -r '.digest') \
  || die "cannot resolve $IMAGE:$TAG"
[[ "$want" == sha256:* ]] || die "cannot resolve $IMAGE:$TAG"

# 2. What the stack runs.
stack=$(api GET /stacks | jq -c --arg n "$STACK_NAME" '[.[] | select(.Name == $n)] | first // empty')
[[ -n "$stack" ]] || die "no Portainer stack named $STACK_NAME"
stack_id=$(jq -r '.Id' <<<"$stack")
endpoint_id=$(jq -r '.EndpointId' <<<"$stack")
file=$(api GET "/stacks/$stack_id/file" | jq -r '.StackFileContent')
image_re="${IMAGE//./\\.}@sha256:[0-9a-f]{64}"
mapfile -t pinned < <(grep -oE "$image_re" <<<"$file" | sort -u)
[[ ${#pinned[@]} -eq 1 ]] || die "expected exactly one $IMAGE@sha256 reference in stack $STACK_NAME, found ${#pinned[@]}"
have=${pinned[0]#*@}

if [[ "$have" == "$want" ]]; then
  log "up to date: $IMAGE:$TAG = $want"
  exit 0
fi
log "$IMAGE:$TAG is $want; stack $STACK_NAME runs $have"

# 3. Verify before anything else happens.
if ! "$VERIFY_SCRIPT" "$IMAGE@$want"; then
  die "verification FAILED for $IMAGE@$want; the stack was not changed"
fi

if (( dry_run )) || [[ "$MODE" == notify ]]; then
  notify "verified update available: $IMAGE@$want (running $have)"
  exit 0
fi
[[ "$MODE" == update ]] || die "unknown MODE $MODE"

# 4. Update through Portainer, keeping the stack's environment variables.
deploy() { # DIGEST
  local body
  body=$(mktemp)
  jq -n --arg file "${file//"$IMAGE@$have"/"$IMAGE@$1"}" --argjson env "$(jq -c '.Env // []' <<<"$stack")" \
    '{stackFileContent: $file, env: $env, prune: false, pullImage: true}' > "$body"
  api PUT "/stacks/$stack_id?endpointId=$endpoint_id" "$body" >/dev/null
  rm -f "$body"
}
healthy_within() { # SECONDS DIGEST: the container running DIGEST reports healthy
  local deadline=$((SECONDS + $1)) state
  while (( SECONDS < deadline )); do
    state=$(docker inspect "$CONTAINER" --format \
      '{{.Config.Image}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' 2>/dev/null || echo missing)
    [[ "$state" == "$IMAGE@$2 "* ]] || { sleep 5; continue; }   # still the old container
    case ${state##* } in
      healthy) return 0 ;;
      unhealthy) return 1 ;;
    esac
    sleep 15
  done
  return 1
}

deploy "$want" || die "Portainer refused the update to $want; the stack still runs $have"
if healthy_within "$HEALTH_TIMEOUT" "$want"; then
  notify "updated $STACK_NAME to $IMAGE@$want (was $have)"
else
  log "not healthy after ${HEALTH_TIMEOUT}s; rolling back to $have"
  if deploy "$have"; then
    for _ in $(seq 1 24); do   # Portainer may answer before the container is recreated
      [[ "$(docker inspect "$CONTAINER" --format '{{.Config.Image}}' 2>/dev/null)" == "$IMAGE@$have" ]] && break
      sleep 5
    done
    die "update to $want failed its healthcheck; rolled back to $have"
  fi
  die "update to $want failed its healthcheck AND the rollback to $have failed"
fi
