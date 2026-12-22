#!/usr/bin/env bash
# Keep a torproxy deployment on the newest *verified* image.
#
#   torproxy-update.sh            check, verify, and update (or notify, see MODE)
#   torproxy-update.sh --dry-run  check and verify only; change nothing
#   torproxy-update.sh --check    only test that the running proxy reaches Tor
#   torproxy-update.sh --vet [DIGEST]  for install.sh: make the checks of steps
#                                 3 and 4 on the published image, for a host that
#                                 runs DIGEST or nothing yet, and print its digest
#
# deploy/pi-updater/install.sh installs this script, its settings and a daily
# timer.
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
#      When the running image has no scan time that verifies, the new one must
#      be at most 21 days old instead.
#      The image must also be the variant this deployment follows (default
#      for TAG=latest, bridges for TAG=bridges);
#   5. waits until the image is MIN_RELEASE_AGE_HOURS old, which leaves time to
#      notice an unexpected or bad build before it lands here;
#   6. MODE=update: checks that the running proxy reaches Tor (so a Tor or
#      network outage is not blamed on the new image), pulls the image,
#      rewrites the digest and redeploys, waits for the container to report
#      healthy, and rolls back to the previous digest if it doesn't. An image
#      that failed while the previous one still works is not tried again on
#      this host. A run cut short after the switch (power loss, reboot) is
#      finished by the next run.
#      MODE=notify: only reports.
# It also warns when the running image is older than STALE_DAYS, which is how
# a stalled pipeline (or a registry that keeps serving an old tag) shows up on
# the host.
#
# A signed pipeline only protects you if something verifies before deploying;
# compose, Arcane and Portainer don't check signatures, so this does.
#
# Settings: /etc/torproxy-updater.env (root:root, 0600), see the example file.
# The script reads it itself; a variable set in the environment wins.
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
#   MIN_RELEASE_AGE_HOURS  install an image only once its signed scan is this
#                      old (default 48; 0 = at once, for an urgent fix)
#   ALLOW_ROLLBACK     1 to accept an older image once (a deliberate rollback)
#   FORCE              1 to update even though the running proxy is not working
#   NOTIFY_URL         optional: POST a one-line message here (e.g. an ntfy topic)
#   PING_URL           optional dead-man's switch such as healthchecks.io: pinged
#                      after every successful run, "<url>/fail" after a failed
#                      one, and it alerts when the pings stop
#   HEALTH_TIMEOUT     seconds to wait for "healthy" after an update (default 600)
#
# State, in STATE_DIR: deployed-, previous-, skip-, pending- and told-* files,
# one set per CONTAINER. Delete skip-<container> to try a failed image again.
#
# Needs: bash, curl, jq, flock, docker (buildx, compose), cosign 3.x.
set -euo pipefail

dry_run=0 check_only=0 vet=0 vet_have=""
case "${1:-}" in
  '') ;;
  --dry-run) dry_run=1 ;;
  --check) check_only=1 ;;
  --vet) vet=1 dry_run=1 vet_have=${2:-} ;;
  *) echo "usage: torproxy-update.sh [--dry-run|--check]" >&2; exit 2 ;;
esac

# KEY=VALUE lines, read as data (never executed). The last line for a key
# counts, and the environment wins over the file.
declare -A from_file=()
CONFIG=${CONFIG:-/etc/torproxy-updater.env}
if [[ -r "$CONFIG" ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" =~ ^[[:space:]]*([A-Z_]+)=(.*)$ ]] || continue
    key=${BASH_REMATCH[1]} val=${BASH_REMATCH[2]}
    val=${val%"${val##*[![:space:]]}"}
    if [[ "$val" =~ ^\"(.*)\"$ || "$val" =~ ^\'(.*)\'$ ]]; then val=${BASH_REMATCH[1]}; fi
    case $key in
      BACKEND | COMPOSE_FILE | COMPOSE_PROJECT | PORTAINER_URL | PORTAINER_API_KEY | PORTAINER_INSECURE | STACK_NAME | \
        CONTAINER | IMAGE | TAG | VARIANT | MODE | VERIFY_SCRIPT | STATE_DIR | STALE_DAYS | MIN_RELEASE_AGE_HOURS | \
        ALLOW_ROLLBACK | FORCE | NOTIFY_URL | PING_URL | HEALTH_TIMEOUT)
        [[ -z "${!key+set}" || -n "${from_file[$key]:-}" ]] || continue
        from_file[$key]=1
        printf -v "$key" '%s' "$val" ;;
      *) echo "torproxy-update: ignoring unknown setting $key in $CONFIG" >&2 ;;
    esac
  done < "$CONFIG"
fi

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
MIN_RELEASE_AGE_HOURS=${MIN_RELEASE_AGE_HOURS:-48}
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
ping_url() { # [/fail]
  [[ -n "${PING_URL:-}" ]] || return 0
  curl -fsS --max-time 20 --retry 2 -o /dev/null "${PING_URL%/}${1:-}" 2>/dev/null || log "could not reach PING_URL"
}

bad_setting() { ping_url /fail; die "$*"; }
for n in STALE_DAYS MIN_RELEASE_AGE_HOURS HEALTH_TIMEOUT; do
  [[ "${!n}" =~ ^(0|[1-9][0-9]{0,5})$ ]] || bad_setting "$n must be a whole number"
done
(( HEALTH_TIMEOUT > 0 )) || bad_setting "HEALTH_TIMEOUT must be at least 1"
[[ "$MODE" == update || "$MODE" == notify ]] || bad_setting "unknown MODE $MODE (update or notify)"

running_image() { docker inspect "$CONTAINER" --format '{{.Config.Image}}' 2>/dev/null || true; }
proxy_works() { timeout 45 docker exec "$CONTAINER" /usr/bin/healthcheck >/dev/null 2>&1; }
proxy_works_within() { # SECONDS; at least one try
  local deadline=$((SECONDS + $1))
  until proxy_works; do
    (( SECONDS < deadline )) || return 1
    sleep 5
  done
}
if (( check_only )); then
  if proxy_works_within "$HEALTH_TIMEOUT"; then log "$CONTAINER reaches the Tor network"; exit 0; fi
  log "$CONTAINER did not reach the Tor network within ${HEALTH_TIMEOUT}s"
  exit 1
fi

mkdir -p "$STATE_DIR"
state=$STATE_DIR/deployed-$CONTAINER    # "<epoch> <digest>" of the newest image deployed
previous=$STATE_DIR/previous-$CONTAINER # digest before that; its image is kept for a manual rollback
skip=$STATE_DIR/skip-$CONTAINER         # digest that failed here
pending=$STATE_DIR/pending-$CONTAINER   # "<epoch> <new digest> <old digest> [failed]" while a switch is unfinished

# One run at a time: the timer and a run by hand must not both redeploy.
exec 9>"$STATE_DIR/lock-$CONTAINER"
flock -n 9 || { log "another run is in progress; nothing done"; exit 0; }

# Anything that fails without its own message (a refused connection, a
# missing tool) must still be reported, not just end the unit quietly.
trap 'notify "ERROR: unexpected failure at line $LINENO; nothing more was done"' ERR
trap 'die "stopped before it finished (a timeout or a shutdown); the next run picks it up"' TERM INT
work=$(mktemp -d)
# shellcheck disable=SC2329  # called by the EXIT trap
on_exit() {
  local rc=$?
  trap - ERR
  rm -rf "$work"
  (( dry_run )) || { if (( rc == 0 )); then ping_url; else ping_url /fail; fi; }
}
trap on_exit EXIT

# Send a standing message at most once per VALUE, so a daily timer does not
# repeat it every day; it still goes to the log.
notify_once() { # KEY VALUE MESSAGE
  local f=$STATE_DIR/told-$1-$CONTAINER
  if [[ "$(cat "$f" 2>/dev/null)" == "$2" ]]; then log "$3"; return 0; fi
  notify "$3"
  echo "$2" > "$f"
}

# --- backends: read the deployment's compose text, and deploy a new one -------
(( ! vet )) || BACKEND=none
case $BACKEND in
  none) ;;
  compose)
    [[ -f "$COMPOSE_FILE" ]] || die "no compose file at $COMPOSE_FILE"
    read_file() { cat "$COMPOSE_FILE"; }
    write_and_deploy() { # NEW-CONTENT
      # Every step is chained: callers test the result, which turns set -e off
      # in here. Written in place, so the file keeps its owner and mode (a
      # manager such as Arcane may need to keep editing it). The saved copy is
      # complete before the original changes: a failed write puts it back, and
      # step 0 does after a power loss.
      cp -p "$COMPOSE_FILE" "$COMPOSE_FILE.previous.tmp" \
        && sync "$COMPOSE_FILE.previous.tmp" \
        && mv "$COMPOSE_FILE.previous.tmp" "$COMPOSE_FILE.previous" || return 1
      if ! { printf '%s\n' "$1" > "$COMPOSE_FILE" && sync "$COMPOSE_FILE"; }; then
        cat "$COMPOSE_FILE.previous" > "$COMPOSE_FILE"
        return 1
      fi
      docker compose -p "$COMPOSE_PROJECT" -f "$COMPOSE_FILE" up -d >/dev/null
    }
    ;;
  portainer)
    : "${PORTAINER_URL:?PORTAINER_URL is required}" "${PORTAINER_API_KEY:?PORTAINER_API_KEY is required}"
    # From a file (in a folder only root can read), not the command line, which
    # every local user can see.
    printf 'X-API-Key: %s\n' "$PORTAINER_API_KEY" > "$work/header"
    curl_opts=(-fsS --max-time 60 -H "@$work/header")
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
        '{stackFileContent: $file, env: $env, prune: false, pullImage: true}' > "$work/body.json" || return 1
      api PUT "/stacks/$stack_id?endpointId=$endpoint_id" "$work/body.json" >/dev/null
    }
    ;;
  *) die "unknown BACKEND $BACKEND (compose or portainer)" ;;
esac

# Verify IMAGE@DIGEST and print the newest signed scan time (epoch seconds)
# from its vulnerability attestations. Fails if verification fails.
verified_scan_time() { # DIGEST OUTDIR
  "$VERIFY_SCRIPT" "$IMAGE@$1" "$2" >"$2.log" 2>&1 || { cat "$2.log" >&2; return 1; }
  local newest=0 t f
  for f in "$2"/vuln-*.json; do
    [[ -s "$f" ]] || continue
    t=$(date -u -d "$(jq -r '.metadata.scanFinishedOn' "$f")" +%s 2>/dev/null) || continue
    (( t > newest )) && newest=$t
  done
  (( newest > 0 )) || { echo "no signed scan time in the attestations of $1" >&2; return 1; }
  echo "$newest"
}

image_re="${IMAGE//./\\.}@sha256:[0-9a-f]{64}"
pinned_digest() { # COMPOSE-TEXT; fails unless it has exactly one reference
  local refs
  mapfile -t refs < <(grep -v '^[[:space:]]*#' <<<"$1" | grep -oE "$image_re" | sort -u)
  [[ ${#refs[@]} -eq 1 ]] || return 1
  echo "${refs[0]#*@}"
}
switch() { # FROM TO: put the TO digest in the deployment and redeploy
  local text
  text=$(read_file) || return 1
  write_and_deploy "${text//"$IMAGE@$1"/"$IMAGE@$2"}"
}
healthy_within() { # SECONDS DIGEST: the container running DIGEST passes its healthcheck
  # Runs the image's own check instead of waiting for Docker's verdict: the
  # image checks every 15 s only while starting (and Docker older than 25
  # ignores that setting), then every 15 minutes, so Docker's status can stay
  # "starting" long after the proxy works.
  local deadline=$((SECONDS + $1))
  while (( SECONDS < deadline )); do
    # A manager may answer before the old container is replaced.
    if [[ "$(running_image)" == "$IMAGE@$2" ]] && proxy_works; then return 0; fi
    sleep 5
  done
  return 1
}
# Check the image the deployment was just switched to, and go back if it does
# not work. Also finishes, on the next run, a switch that was cut short.
settle() { # SCAN-TIME NEW OLD
  local older
  local top=0
  if healthy_within "$HEALTH_TIMEOUT" "$2"; then
    # The state keeps the newest image ever deployed here, also when an older
    # one was accepted with ALLOW_ROLLBACK=1.
    [[ ! -s "$state" ]] || read -r top _ < "$state"
    if (( $1 > top )); then echo "$1 $2" > "$state"; fi
    # Keep the image just left, so a rollback by hand needs no download, and
    # remove the one before it. Other images are not touched.
    older=$(cat "$previous" 2>/dev/null || true)
    if [[ -n "$older" && "$older" != "$2" && "$older" != "$3" ]]; then docker image rm "$IMAGE@$older" >/dev/null 2>&1 || true; fi
    echo "$3" > "$previous"
    rm -f "$pending" "$skip"
    notify "updated to $IMAGE@$2 (was $3)"
    return 0
  fi
  roll_back "$1" "$2" "$3" "did not reach the Tor network within ${HEALTH_TIMEOUT}s"
}
roll_back() { # SCAN-TIME NEW OLD REASON; never returns
  log "$2 $4; rolling back to $3"
  # Until the old image is back the marker stays, so a run cut short here is
  # picked up again, and it says that the new image already failed.
  echo "$1 $2 $3 failed" > "$pending"
  switch "$2" "$3" || die "$2 $4 AND the rollback to $3 failed; look at the deployment now"
  if healthy_within "$HEALTH_TIMEOUT" "$3"; then
    echo "$2" > "$skip"
    rm -f "$pending"
    die "$2 $4; rolled back to $3, which works. The new image will not be tried again on this host (delete $skip to retry it)"
  fi
  # Neither image works: Tor or the network is down, not the new image.
  rm -f "$pending"
  die "$2 $4; rolled back to $3, which does not reach Tor either. That points at the network or Tor, so the update will be tried again"
}
writable() { [[ "$BACKEND" != compose ]] || [[ -w "$COMPOSE_FILE" && -w "$(dirname "$COMPOSE_FILE")" ]]; }

# 0. A switch that never got its checks: finish it before anything new.
if [[ -s "$pending" ]] && (( ! dry_run )); then
  writable || die "cannot write $COMPOSE_FILE or its folder, and the last update is unfinished"
  read -r p_scan p_new p_old p_failed < "$pending" || true
  [[ "$p_scan $p_new $p_old" =~ ^[0-9]+\ sha256:[0-9a-f]{64}\ sha256:[0-9a-f]{64}$ ]] || die "corrupt state file $pending"
  text=$(read_file) || die "cannot read the $BACKEND deployment"
  if ! now=$(pinned_digest "$text"); then
    # Power was lost while the file was being written: take the saved copy.
    [[ "$BACKEND" == compose ]] && saved=$(cat "$COMPOSE_FILE.previous" 2>/dev/null) && now=$(pinned_digest "$saved") \
      && [[ "$now" == "$p_new" || "$now" == "$p_old" ]] || die "the last update was cut short and $COMPOSE_FILE is damaged; restore it by hand"
    log "the compose file was damaged by the interruption; restoring the saved copy"
    printf '%s\n' "$saved" > "$COMPOSE_FILE"
  fi
  if [[ -n "$p_failed" ]] && [[ "$now" == "$p_new" || "$now" == "$p_old" ]]; then
    roll_back "$p_scan" "$p_new" "$p_old" "failed before the last run was cut short"
  elif [[ "$now" == "$p_new" ]]; then
    log "the last update, to $p_new, was cut short before its checks; checking it now"
    switch "$p_new" "$p_new" || roll_back "$p_scan" "$p_new" "$p_old" "could not be deployed"
    settle "$p_scan" "$p_new" "$p_old"
  elif [[ "$now" == "$p_old" ]]; then
    log "the last update was cut short before the switch; staying on $p_old"
    [[ "$(running_image)" == "$IMAGE@$p_old" ]] || switch "$p_old" "$p_old" || die "cannot redeploy $p_old after an update that was cut short"
    rm -f "$pending"
  else
    log "the deployment was changed by hand since the last update was cut short; carrying on from there"
    rm -f "$pending"
  fi
fi

# 1. What is published now.
want=$(docker buildx imagetools inspect "$IMAGE:$TAG" --format '{{json .Manifest}}' | jq -r '.digest') \
  || die "cannot resolve $IMAGE:$TAG"
[[ "$want" =~ ^sha256:[0-9a-f]{64}$ ]] || die "cannot resolve $IMAGE:$TAG"

# 2. What the deployment pins.
if (( vet )); then
  have=$vet_have
else
  file=$(read_file) || die "cannot read the $BACKEND deployment"
  have=$(pinned_digest "$file") || die "expected exactly one $IMAGE@sha256:<digest> reference in the deployment"
  if (( ! dry_run )) && [[ "${FORCE:-0}" != 1 ]] && [[ "$(running_image)" != "$IMAGE@$have" ]]; then
    die "the deployment pins $have, but the container ${CONTAINER} runs $(running_image | grep . || echo nothing). Redeploy it (docker compose -p $COMPOSE_PROJECT up -d, or from its manager)"
  fi
fi

# The newest image this host has deployed: from the state file, or, on the
# first run, from the running image's own attestations.
floor=0 newest=""
if [[ -s "$state" ]]; then
  read -r floor newest < "$state"
  [[ "$floor" =~ ^[0-9]+$ ]] || die "corrupt state file $state"
elif [[ -n "$have" ]] && floor=$(verified_scan_time "$have" "$work/have"); then
  (( dry_run )) || echo "$floor $have" > "$state"
else
  floor=0
  log "no signed scan time for the running image (${have:-none}); accepting only an image at most 21 days old"
fi

now_s=$(date -u +%s)
if (( STALE_DAYS > 0 && floor > 0 )); then
  age=$(( (now_s - floor) / 86400 ))
  # A rebuild with nothing new produces the same digest and attests it again,
  # so look at the newest signed scan before calling the image old.
  if (( age > STALE_DAYS )) && [[ "$have" == "$want" ]] && fresh=$(verified_scan_time "$have" "$work/fresh") && (( fresh > floor )); then
    floor=$fresh
    (( dry_run )) || echo "$floor $have" > "$state"
    age=$(( (now_s - floor) / 86400 ))
  fi
  if (( age > STALE_DAYS )); then
    # once a week while it lasts
    notify_once stale "$(( now_s / 604800 ))" "WARNING: the newest image deployed here was built $age days ago (limit $STALE_DAYS); check that the build pipeline is still publishing"
  fi
fi

if (( ! vet )) && [[ "$have" == "$want" ]]; then
  if (( ! dry_run )) && ! proxy_works_within 120; then
    die "up to date ($want), but the proxy does not reach the Tor network"
  fi
  log "up to date: $IMAGE:$TAG = $want"
  exit 0
fi
log "$IMAGE:$TAG is $want; the deployment runs ${have:-nothing yet}"
if (( ! vet )) && [[ "$newest" == "$want" ]] && [[ "${ALLOW_ROLLBACK:-0}" != 1 ]]; then
  log "not installing it: this host already ran it and was moved back to $have by hand. The next newer image will be installed (ALLOW_ROLLBACK=1 reinstalls this one)"
  exit 0
fi
if (( ! vet )) && [[ "$(cat "$skip" 2>/dev/null)" == "$want" ]]; then
  log "not installing it: it failed here before while the current image worked. Delete $skip to try it again"
  exit 0
fi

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
if (( floor == 0 && cand < now_s - 21 * 86400 )) && [[ "${ALLOW_ROLLBACK:-0}" != 1 ]]; then
  die "REFUSING $want: it was scanned $(date -u -d "@$cand" +%F), more than 21 days ago, and this host has no newer image on record to compare it with. The tag may have been moved back, or the pipeline has stopped (set ALLOW_ROLLBACK=1 to accept it)"
fi
# (--vet accepts the image this host already runs: a stack that only moves)
if (( floor > 0 && cand <= floor )) && ! { (( vet )) && [[ "$newest" == "$want" || "$have" == "$want" ]]; } && [[ "${ALLOW_ROLLBACK:-0}" != 1 ]]; then
  die "REFUSING ROLLBACK: $IMAGE:$TAG now points at $want, scanned $(date -u -d "@$cand" +%F), older than the image already deployed here ($(date -u -d "@$floor" +%F)). The tag may have been moved back. The deployment was not changed (set ALLOW_ROLLBACK=1 for a deliberate rollback)"
fi

# 5. Give a new build time to be noticed before it lands.
age_h=$(( (now_s - cand) / 3600 ))
if (( cand > now_s + 3600 )); then
  die "the signed scan time of $want is in the future ($(date -u -d "@$cand" +%FT%RZ)); check this host's clock. The deployment was not changed"
fi
if (( vet )); then echo "vetted $want"; exit 0; fi
if (( now_s - cand < MIN_RELEASE_AGE_HOURS * 3600 )); then
  log "verified, but only ${age_h} h old; it is due once it is ${MIN_RELEASE_AGE_HOURS} h old (MIN_RELEASE_AGE_HOURS)"
  exit 0
fi

if (( dry_run )); then
  log "verified update available: $IMAGE@$want (running $have)"
  exit 0
fi
if [[ "$MODE" == notify ]]; then
  notify_once available "$want" "verified update available: $IMAGE@$want (running $have)"
  exit 0
fi

# 6. Update, wait for healthy, roll back if it isn't.
# A proxy that can't reach Tor now would fail the same way on any image.
if [[ "${FORCE:-0}" != 1 ]] && ! proxy_works_within 120; then
  die "the running proxy does not reach the Tor network, so a new image could not be judged. Not updating (FORCE=1 updates anyway)"
fi
writable || die "cannot write $COMPOSE_FILE or its folder; the deployment was not changed"
# Pull first, so a failed download changes nothing.
docker pull -q "$IMAGE@$want" >/dev/null || die "cannot pull $IMAGE@$want; the deployment was not changed"
echo "$cand $want $have" > "$pending"
sync "$pending"
switch "$have" "$want" || roll_back "$cand" "$want" "$have" "could not be deployed"
settle "$cand" "$want" "$have"
