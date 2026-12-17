#!/usr/bin/env bash
# Keep a torproxy deployment on the newest *verified* image.
#
#   torproxy-update.sh            check, verify, and update (or notify, see MODE)
#   torproxy-update.sh --dry-run  check and verify only; change nothing
#
# Each run:
#   1. resolves IMAGE:TAG (default ghcr.io/benheise/torproxy-hardened:latest)
#      to its index digest;
#   2. reads the digest the deployment currently pins (from the compose file
#      on disk, or from the Portainer stack);
#   3. if they differ, runs scripts/verify-image.sh on the new digest:
#      cosign signature and SBOM/vulnerability attestations made by this
#      repository's build workflow on main (and GitHub provenance when gh is
#      installed and logged in);
#   4. refuses a rollback: the new image's signed scan time must be later
#      than the newest one this host has deployed. A valid signature only
#      proves an image was built by the pipeline at some point, so without
#      this check a registry or tag compromise could move `latest` back to an
#      old, signed, vulnerable image and this updater would install it;
#      The image must also be the variant this deployment follows (default
#      for TAG=latest, bridges for TAG=bridges);
#   5. MODE=update: rewrites the digest and redeploys, waits for the container
#      to report healthy, and rolls back to the previous digest if it doesn't.
#      MODE=notify: only reports.
# It also warns when the running image is older than STALE_DAYS, which is how
# a stalled pipeline (or a registry that keeps serving an old tag) shows up on
# the host.
#
# A signed pipeline only protects you if something verifies before deploying;
# compose, Arcane and Portainer don't check signatures, so this does.
#
# Settings: /etc/torproxy-updater.env (root:root, 0600), see the example file.
#   BACKEND            compose (default) or portainer
#   compose backend (plain Docker Compose, Arcane, Dockge: a file on disk):
#     COMPOSE_FILE     default /opt/stacks/torproxy/compose.yaml
#     COMPOSE_PROJECT  default torproxy
#   portainer backend (the stack lives in Portainer's database):
#     PORTAINER_URL      e.g. https://127.0.0.1:9443
#     PORTAINER_API_KEY  Portainer access token (My account > Access tokens)
#     PORTAINER_INSECURE 1 to accept Portainer's self-signed certificate
#     STACK_NAME         default torproxy
#   CONTAINER          default torproxy
#   IMAGE              default ghcr.io/benheise/torproxy-hardened
#   TAG                default latest (bridges for the bridges variant)
#   VARIANT            expected image variant (default: bridges if TAG starts
#                      with "bridges", otherwise default)
#   MODE               update (default) or notify
#   VERIFY_SCRIPT      default /usr/local/lib/torproxy/verify-image.sh
#   STATE_DIR          default /var/lib/torproxy-updater
#   STALE_DAYS         warn when the running image is older (default 21; 0 = off)
#   ALLOW_ROLLBACK     1 to accept an older image once (a deliberate rollback)
#   NOTIFY_URL         optional: POST a one-line message here (e.g. an ntfy topic)
#   HEALTH_TIMEOUT     seconds to wait for "healthy" after an update (default 600)
#
# Needs: bash, curl, jq, docker (buildx, compose), cosign 3.x; gh optional.
set -euo pipefail

dry_run=0
[[ "${1:-}" == --dry-run ]] && dry_run=1

BACKEND=${BACKEND:-compose}
COMPOSE_FILE=${COMPOSE_FILE:-/opt/stacks/torproxy/compose.yaml}
COMPOSE_PROJECT=${COMPOSE_PROJECT:-torproxy}
STACK_NAME=${STACK_NAME:-torproxy}
CONTAINER=${CONTAINER:-torproxy}
IMAGE=${IMAGE:-ghcr.io/benheise/torproxy-hardened}
TAG=${TAG:-latest}
MODE=${MODE:-update}
VERIFY_SCRIPT=${VERIFY_SCRIPT:-/usr/local/lib/torproxy/verify-image.sh}
STATE_DIR=${STATE_DIR:-/var/lib/torproxy-updater}
STALE_DAYS=${STALE_DAYS:-21}
HEALTH_TIMEOUT=${HEALTH_TIMEOUT:-600}
if [[ -z "${VARIANT:-}" ]]; then
  if [[ "$TAG" == bridges* ]]; then VARIANT=bridges; else VARIANT=default; fi
fi

log() { echo "torproxy-update: $*"; }
notify() {
  log "$*"
  if [[ -n "${NOTIFY_URL:-}" ]]; then
    curl -fsS --max-time 20 -d "torproxy-update: $*" "$NOTIFY_URL" >/dev/null || log "notification failed"
  fi
}
die() { trap - ERR; notify "ERROR: $*"; exit 1; }
# Anything that fails without its own message (a refused connection, a
# missing tool) must still be reported, not just end the unit quietly.
trap 'notify "ERROR: unexpected failure at line $LINENO; nothing more was done"' ERR

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$STATE_DIR"
state=$STATE_DIR/deployed-$CONTAINER   # "<epoch> <digest>" of the newest image deployed

# --- backends: read the deployment's compose text, and deploy a new one -------
case $BACKEND in
  compose)
    [[ -f "$COMPOSE_FILE" ]] || die "no compose file at $COMPOSE_FILE"
    read_file() { cat "$COMPOSE_FILE"; }
    write_and_deploy() { # NEW-CONTENT
      # Written in place, so the file keeps its owner and mode (a manager
      # such as Arcane may need to keep editing it).
      cp -p "$COMPOSE_FILE" "$COMPOSE_FILE.previous"
      printf '%s\n' "$1" > "$COMPOSE_FILE"
      docker compose -p "$COMPOSE_PROJECT" -f "$COMPOSE_FILE" up -d --remove-orphans >/dev/null
    }
    ;;
  portainer)
    : "${PORTAINER_URL:?PORTAINER_URL is required}" "${PORTAINER_API_KEY:?PORTAINER_API_KEY is required}"
    curl_opts=(-fsS --max-time 60 -H "X-API-Key: $PORTAINER_API_KEY")
    [[ "${PORTAINER_INSECURE:-0}" == 1 ]] && curl_opts+=(-k)
    api() { # METHOD PATH [JSON-BODY-FILE]
      if [[ -n "${3:-}" ]]; then
        curl "${curl_opts[@]}" -X "$1" -H 'Content-Type: application/json' --data-binary "@$3" "$PORTAINER_URL/api$2"
      else
        curl "${curl_opts[@]}" -X "$1" "$PORTAINER_URL/api$2"
      fi
    }
    stack=$(api GET /stacks | jq -c --arg n "$STACK_NAME" '[.[] | select(.Name == $n)] | first // empty')
    [[ -n "$stack" ]] || die "no Portainer stack named $STACK_NAME"
    stack_id=$(jq -r '.Id' <<<"$stack")
    endpoint_id=$(jq -r '.EndpointId' <<<"$stack")
    read_file() { api GET "/stacks/$stack_id/file" | jq -r '.StackFileContent'; }
    write_and_deploy() { # NEW-CONTENT; keeps the stack's environment variables
      jq -n --arg file "$1" --argjson env "$(jq -c '.Env // []' <<<"$stack")" \
        '{stackFileContent: $file, env: $env, prune: false, pullImage: true}' > "$work/body.json"
      api PUT "/stacks/$stack_id?endpointId=$endpoint_id" "$work/body.json" >/dev/null
    }
    ;;
  *) die "unknown BACKEND $BACKEND (compose or portainer)" ;;
esac

# Verify IMAGE@DIGEST and print the newest signed scan time (epoch seconds)
# from its vulnerability attestations. Fails if verification fails.
verified_scan_time() { # DIGEST OUTDIR
  "$VERIFY_SCRIPT" "$IMAGE@$1" "$2" >"$2.log" 2>&1 || { cat "$2.log"; return 1; }
  local newest=0 t f
  for f in "$2"/vuln-*.json; do
    [[ -s "$f" ]] || continue
    t=$(date -u -d "$(jq -r '.metadata.scanFinishedOn' "$f")" +%s 2>/dev/null) || continue
    (( t > newest )) && newest=$t
  done
  (( newest > 0 )) || { echo "no signed scan time in the attestations of $1" >&2; return 1; }
  echo "$newest"
}

# 1. What is published now.
want=$(docker buildx imagetools inspect "$IMAGE:$TAG" --format '{{json .Manifest}}' | jq -r '.digest') \
  || die "cannot resolve $IMAGE:$TAG"
[[ "$want" =~ ^sha256:[0-9a-f]{64}$ ]] || die "cannot resolve $IMAGE:$TAG"

# 2. What the deployment pins.
file=$(read_file) || die "cannot read the $BACKEND deployment"
image_re="${IMAGE//./\\.}@sha256:[0-9a-f]{64}"
mapfile -t pinned < <(grep -oE "$image_re" <<<"$file" | sort -u)
[[ ${#pinned[@]} -eq 1 ]] || die "expected exactly one $IMAGE@sha256 reference in the deployment, found ${#pinned[@]}"
have=${pinned[0]#*@}

# The newest image this host has deployed: from the state file, or, on the
# first run, from the running image's own attestations.
floor=0
if [[ -s "$state" ]]; then
  read -r floor _ < "$state"
  [[ "$floor" =~ ^[0-9]+$ ]] || die "corrupt state file $state"
elif floor=$(verified_scan_time "$have" "$work/have" 2>/dev/null); then
  echo "$floor $have" > "$state"
else
  floor=0
  log "the running image $have has no verifiable scan time; no rollback floor yet"
fi

if (( STALE_DAYS > 0 && floor > 0 )); then
  age=$(( ($(date -u +%s) - floor) / 86400 ))
  if (( age > STALE_DAYS )); then
    notify "WARNING: the newest image deployed here was built $age days ago (limit $STALE_DAYS); check that the build pipeline is still publishing"
  fi
fi

if [[ "$have" == "$want" ]]; then
  log "up to date: $IMAGE:$TAG = $want"
  exit 0
fi
log "$IMAGE:$TAG is $want; the deployment runs $have"

# 3. Verify before anything else happens.
cand=$(verified_scan_time "$want" "$work/want") \
  || die "verification FAILED for $IMAGE@$want; the deployment was not changed"

# The verified image must be the variant this deployment follows: `latest`
# pointed at the bridges image (or the reverse) is validly signed too.
got_variant=$(docker buildx imagetools inspect "$IMAGE@$want" --format '{{json .Image}}' \
  | jq -r '[.. | objects | .Labels? // empty | ."dev.torproxy.variant" // empty] | unique | join(",")')
[[ "$got_variant" == "$VARIANT" ]] \
  || die "$IMAGE@$want is the '${got_variant:-unlabelled}' variant, but this deployment follows '$VARIANT'; the deployment was not changed"

# 4. Never go backwards.
if (( cand <= floor )) && [[ "${ALLOW_ROLLBACK:-0}" != 1 ]]; then
  die "REFUSING ROLLBACK: $IMAGE:$TAG now points at $want, scanned $(date -u -d "@$cand" +%F), older than the image already deployed here ($(date -u -d "@$floor" +%F)). The tag may have been moved back. The deployment was not changed (set ALLOW_ROLLBACK=1 for a deliberate rollback)"
fi

if (( dry_run )) || [[ "$MODE" == notify ]]; then
  notify "verified update available: $IMAGE@$want (running $have)"
  exit 0
fi
[[ "$MODE" == update ]] || die "unknown MODE $MODE"

# 5. Update, wait for healthy, roll back if it isn't.
deploy() { write_and_deploy "${file//"$IMAGE@$have"/"$IMAGE@$1"}"; }
running_image() { docker inspect "$CONTAINER" --format '{{.Config.Image}}' 2>/dev/null || true; }
healthy_within() { # SECONDS DIGEST: the container running DIGEST passes its healthcheck
  # Runs the image's own check instead of waiting for Docker's verdict: the
  # image checks every 15 s only while starting (and Docker older than 25
  # ignores that setting), then every 15 minutes, so Docker's status can stay
  # "starting" long after the proxy works.
  local deadline=$((SECONDS + $1)) status
  while (( SECONDS < deadline )); do
    if [[ "$(running_image)" != "$IMAGE@$2" ]]; then sleep 5; continue; fi   # still the old container
    status=$(docker inspect "$CONTAINER" --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' 2>/dev/null || echo missing)
    case $status in
      healthy) return 0 ;;
      unhealthy) return 1 ;;
    esac
    if timeout 45 docker exec "$CONTAINER" /usr/bin/healthcheck >/dev/null 2>&1; then return 0; fi
    sleep 10
  done
  return 1
}

deploy "$want" || die "the update to $want was refused; check which image the deployment runs (it was $have)"
if healthy_within "$HEALTH_TIMEOUT" "$want"; then
  echo "$cand $want" > "$state"
  notify "updated to $IMAGE@$want (was $have)"
else
  log "not healthy after ${HEALTH_TIMEOUT}s; rolling back to $have"
  if deploy "$have"; then
    for _ in $(seq 1 24); do   # the manager may answer before the container is recreated
      [[ "$(running_image)" == "$IMAGE@$have" ]] && break
      sleep 5
    done
    die "update to $want failed its healthcheck; rolled back to $have"
  fi
  die "update to $want failed its healthcheck AND the rollback to $have failed"
fi
