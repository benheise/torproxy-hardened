#!/usr/bin/env bash
# Keep a torproxy deployment on the newest *verified* image.
#
#   torproxy-update.sh            check, verify, and update (or notify, see MODE)
#   torproxy-update.sh --dry-run  check and verify only; change and send nothing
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
#      cosign signature, SBOM and vulnerability attestations and GitHub build
#      provenance, all made by this repository's build workflow on main;
#   4. refuses a rollback: the new image's signed scan time must be later
#      than the newest one this host has deployed (by this script, or by hand
#      as this script finds it running). A valid signature only proves an image
#      was built by the pipeline at some point, so without this check a registry
#      or tag compromise could move `latest` back to an old, signed, vulnerable
#      image and this updater would install it;
#      When the running image has no scan time that verifies, the new one must
#      be at most 21 days old instead.
#      The image must also be the variant this deployment follows (default
#      for TAG=latest, bridges for TAG=bridges);
#   5. waits until the image is MIN_RELEASE_AGE_HOURS old, counted from its
#      first signed scan, which leaves time to notice an unexpected or bad
#      build before it lands here;
#   6. MODE=update: checks that the running proxy reaches Tor (so a Tor or
#      network outage is not blamed on the new image), pulls the image,
#      rewrites the digest and redeploys, waits for the container to report
#      healthy, and rolls back to the previous digest if it doesn't. An image
#      that failed while the previous one still works is not tried again on
#      this host. A run cut short after the switch (Ctrl-C, power loss, reboot)
#      is finished by the next run.
#      MODE=notify: only reports.
# A run that installs nothing also checks the running proxy, and fails if it
# does not reach Tor. It warns when the running image is older than STALE_DAYS,
# which is how a stalled pipeline (or a registry that keeps serving an old tag)
# shows up on the host.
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
#   MIN_RELEASE_AGE_HOURS  install an image only once its first signed scan is
#                      this old (default 48; 0 = at once, for an urgent fix)
#   ALLOW_ROLLBACK     1 to accept an older image once (a deliberate rollback)
#   FORCE              1 to update even though the running proxy is not working
#   NOTIFY_URL         optional: POST a one-line message here (e.g. an ntfy topic)
#   PING_URL           optional dead-man's switch such as healthchecks.io: pinged
#                      after every successful run, "<url>/fail" after a failed
#                      one, and it alerts when the pings stop
#   HEALTH_TIMEOUT     seconds to wait for "healthy" after an update (default 600)
#
# State, in STATE_DIR: deployed-, previous-, skip-, checked-, pending- and
# told-* files, one set per CONTAINER. Delete skip-<container> to try a failed
# image again.
#
# Needs: bash, curl, jq, flock and setsid (util-linux), docker (buildx, compose), cosign 3.x.
set -Eeuo pipefail

dry_run=0 vet=0 vet_have="" check_only=0 quiet=0   # quiet: send no message and no ping
case "${1:-}" in
  '') ;;
  --dry-run) dry_run=1 quiet=1 ;;
  --check) check_only=1 quiet=1 ;;
  --vet) vet=1 dry_run=1 quiet=1 vet_have=${2:-} ;;
  *) echo "usage: torproxy-update.sh [--dry-run | --check | --vet [DIGEST]]" >&2; exit 2 ;;
esac

# --- settings -----------------------------------------------------------------
# KEY=VALUE lines, read as data (never executed). The last line for a key
# counts, and the environment wins over the file.
declare -A from_file=()
bad_line="" line_no=0
CONFIG=${CONFIG:-/etc/torproxy-updater.env}
if [[ -r "$CONFIG" ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    line_no=$((line_no + 1))
    if ! [[ "$line" =~ ^[[:space:]]*([A-Z_]+)=(.*)$ ]]; then
      [[ "$line" =~ ^[[:space:]]*(#|$) ]] || bad_line=${bad_line:-$line_no}
      continue
    fi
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
# How old an image may be when this host has no scan time to compare it with.
FIRST_IMAGE_DAYS=21

# --- messages and the way out -------------------------------------------------
log() { echo "torproxy-update: $*"; }
send() { # URL CURL-OPTION...
  # Whoever knows such a URL can use it, and every local user can read a command
  # line, so it goes in as a line of curl's configuration.
  local url=${1//\\/\\\\}
  printf 'url = "%s"\n' "${url//\"/\\\"}" | curl -fsS --max-time 20 -o /dev/null -K - "${@:2}"
}
notify() {
  log "$*"
  if (( ! quiet )) && [[ -n "${NOTIFY_URL:-}" ]]; then
    send "$NOTIFY_URL" -d "torproxy-update: $*" || log "notification failed"
  fi
}
die() { trap - ERR; notify "ERROR: $*"; exit 1; }
ping_url() { # [/fail]
  if (( ! quiet )) && [[ -n "${PING_URL:-}" ]]; then
    send "${PING_URL%/}${1:-}" --retry 2 2>/dev/null || log "could not reach PING_URL"
  fi
}
work=""
# shellcheck disable=SC2329  # called by the EXIT trap
on_exit() {
  local rc=$?
  trap - ERR
  [[ -z "$work" ]] || rm -rf "$work"
  if (( rc == 0 )); then ping_url; else ping_url /fail; fi
}
trap on_exit EXIT
# Anything that fails without its own message (a full disk, a missing tool)
# must still be reported, not just end the unit quietly. -E lets functions
# inherit the trap; a failure in a subshell is reported once, by the caller.
trap '[[ $BASHPID != "$$" ]] || notify "ERROR: unexpected failure at line $LINENO; nothing more was done"' ERR
trap 'die "stopped before it finished (a timeout or a shutdown); the next run picks it up"' TERM INT HUP

for n in STALE_DAYS MIN_RELEASE_AGE_HOURS HEALTH_TIMEOUT; do
  [[ "${!n}" =~ ^(0|[1-9][0-9]{0,5})$ ]] || die "$n must be a whole number"
done
(( HEALTH_TIMEOUT > 0 )) || die "HEALTH_TIMEOUT must be at least 1"
[[ "$MODE" == update || "$MODE" == notify ]] || die "unknown MODE $MODE (update or notify)"
# Not just a warning: the line may be the one that says MODE=notify. (It is not
# quoted, because it may hold a key.)
[[ -z "$bad_line" ]] || die "line $bad_line of $CONFIG is not KEY=VALUE (capitals, no spaces around the =); nothing was done"

# --- the running container ----------------------------------------------------
running_image() { # what CONTAINER was created from; nothing if there is no such container
  docker container inspect "$CONTAINER" --format '{{.Config.Image}}' 2>"$work/docker.err" || grep -qi 'no such container' "$work/docker.err"
}
proxy_works() { timeout 45 docker exec "$CONTAINER" /usr/bin/healthcheck >/dev/null 2>&1; }
runs_and_works() { # DIGEST
  # A manager may answer before the old container is replaced.
  [[ "$(running_image)" == "$IMAGE@$1" ]] && proxy_works
}
# Runs the image's own check instead of waiting for Docker's verdict: the image
# checks every 15 s only while starting (and Docker older than 25 ignores that
# setting), then every 15 minutes, so Docker's status can stay "starting" long
# after the proxy works.
wait_until() { # SECONDS COMMAND...: try COMMAND until it succeeds, at least once
  local deadline=$((SECONDS + $1)); shift
  until "$@"; do
    (( SECONDS < deadline )) || return 1
    sleep 5
  done
}
if (( check_only )); then
  if wait_until "$HEALTH_TIMEOUT" proxy_works; then log "$CONTAINER reaches the Tor network"; exit 0; fi
  log "$CONTAINER did not reach the Tor network within ${HEALTH_TIMEOUT}s"
  exit 1
fi
# A proxy that worked before this run needs no HEALTH_TIMEOUT to show it.
patience=$(( HEALTH_TIMEOUT < 120 ? HEALTH_TIMEOUT : 120 ))
finish() { # nothing (more) to install in this run; the proxy has to work all the same
  (( dry_run )) || wait_until "$patience" proxy_works || die "the running proxy does not reach the Tor network"
  exit 0
}

# --- state --------------------------------------------------------------------
{ mkdir -p "$STATE_DIR" && [[ -w "$STATE_DIR" ]]; } || die "cannot write $STATE_DIR (this needs root)"
state=$STATE_DIR/deployed-$CONTAINER    # "<epoch> <digest> [<digest>]": the newest image deployed, and one that is not newer
previous=$STATE_DIR/previous-$CONTAINER # digest before that; its image is kept for a manual rollback
skip=$STATE_DIR/skip-$CONTAINER         # digest that failed here
checked=$STATE_DIR/checked-$CONTAINER   # "<epoch of its first scan> <digest>" of an image that passed steps 3 and 4
pending=$STATE_DIR/pending-$CONTAINER   # "<epoch> <new digest> <old digest> [failed|refused]" while a switch is unfinished (also one by install.sh, with epoch 0)

# One run at a time: the timer and a run by hand must not both redeploy.
exec 9>"$STATE_DIR/lock-$CONTAINER"
# (The other run sends the ping. install.sh holds the lock when it asks for a --vet.)
(( vet )) || flock -n 9 || { log "another run is in progress; nothing done"; quiet=1; exit 0; }
work=$(mktemp -d)

try_put() { # FILE TEXT: in one step, so a power loss leaves the old text or the new one
  echo "$2" > "$1.tmp" && sync "$1.tmp" && mv "$1.tmp" "$1"
}
put() { try_put "$@" || die "cannot write $1"; }
# Send a standing message at most once per VALUE, so a daily timer does not
# repeat it every day; it still goes to the log.
told() { cat "$STATE_DIR/told-$1-$CONTAINER" 2>/dev/null || true; } # KEY
notify_once() { # KEY VALUE MESSAGE
  if [[ "$(told "$1")" == "$2" ]]; then log "$3"; return 0; fi
  notify "$3"
  (( dry_run )) || put "$STATE_DIR/told-$1-$CONTAINER" "$2"
}

# --- backends: read the deployment's compose text, and deploy a new one -------
(( ! vet )) || BACKEND=none
case $BACKEND in
  none) ;;
  compose)
    [[ -f "$COMPOSE_FILE" ]] || die "no compose file at $COMPOSE_FILE"
    deployment=$COMPOSE_FILE redeploy="docker compose -p $COMPOSE_PROJECT -f $COMPOSE_FILE up -d --force-recreate </dev/null, or from its manager"
    read_file() { cat "$COMPOSE_FILE"; }
    write_and_deploy() { # NEW-CONTENT
      # Every step is chained: callers test the result, which turns set -e off
      # in here. Written in place, so the file keeps its owner and mode (a
      # manager such as Arcane may need to keep editing it). The saved copy is
      # complete before the original changes: a failed write puts it back, and
      # step 0 does after a power loss.
      if [[ "$1" != "$(read_file)" ]]; then
        # (A rollback goes back to that copy. So it needs no new one, and no disk space.)
        if [[ "$1" != "$(cat "$COMPOSE_FILE.previous" 2>/dev/null)" ]]; then
          cp -p "$COMPOSE_FILE" "$COMPOSE_FILE.previous.tmp" \
            && sync "$COMPOSE_FILE.previous.tmp" \
            && mv "$COMPOSE_FILE.previous.tmp" "$COMPOSE_FILE.previous" || return 1
        fi
        if ! { printf '%s\n' "$1" > "$COMPOSE_FILE" && sync "$COMPOSE_FILE"; }; then
          cat "$COMPOSE_FILE.previous" > "$COMPOSE_FILE"
          return 1
        fi
      fi
      # Not from the terminal, where Compose may ask if it can delete a volume whose
      # settings changed, and wait. Without an answer it keeps the volume. And out of the
      # reach of a Ctrl-C there, which would stop it when the old container is gone and
      # the new one does not run yet.
      setsid docker compose -p "$COMPOSE_PROJECT" -f "$COMPOSE_FILE" up -d >/dev/null </dev/null
    }
    ;;
  portainer)
    [[ -n "${PORTAINER_URL:-}" && -n "${PORTAINER_API_KEY:-}" ]] || die "BACKEND=portainer needs PORTAINER_URL and PORTAINER_API_KEY"
    deployment="the Portainer stack $STACK_NAME" redeploy="\"Update the stack\" in Portainer"
    # From a file (in a folder only root can read), not the command line, which
    # every local user can see.
    printf 'X-API-Key: %s\n' "$PORTAINER_API_KEY" > "$work/header"
    # Portainer answers a PUT once the stack is redeployed.
    curl_opts=(-fsS --connect-timeout 20 --max-time 300 -H "@$work/header")
    [[ "${PORTAINER_INSECURE:-0}" != 1 ]] || curl_opts+=(-k)
    api() { # METHOD PATH [JSON-BODY-FILE]
      if [[ -n "${3:-}" ]]; then
        curl "${curl_opts[@]}" -X "$1" -H 'Content-Type: application/json' --data-binary "@$3" "$PORTAINER_URL/api$2"
      else
        curl "${curl_opts[@]}" -X "$1" "$PORTAINER_URL/api$2"
      fi
    }
    stack=$(api GET /stacks | jq -c --arg n "$STACK_NAME" '[.[] | select(.Name == $n)] | first // empty') \
      || die "cannot list the stacks in Portainer at $PORTAINER_URL (not reachable, or it refuses the key)"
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
writable() { [[ "$BACKEND" != compose ]] || [[ -w "$COMPOSE_FILE" && -w "$(dirname "$COMPOSE_FILE")" ]]; }

image_re="${IMAGE//./\\.}@sha256:[0-9a-f]{64}"
pinned_digest() { # COMPOSE-TEXT; fails unless it has exactly one reference
  local refs
  mapfile -t refs < <(grep -v '^[[:space:]]*#' <<<"$1" | grep -oE "$image_re" | sort -u)
  [[ ${#refs[@]} -eq 1 ]] || return 1
  echo "${refs[0]#*@}"
}
switch() { # FROM TO: put the TO digest in the deployment and redeploy
  local text half
  text=$(read_file) || return 1
  # Compose makes the new container as <id>_$CONTAINER, removes the old one and
  # renames the new one. Cut short in between, it never does the rest by itself.
  for half in $(docker ps -aq --filter "name=^[0-9a-f]{12}_$CONTAINER\$"); do
    docker rename "$half" "$CONTAINER" 2>/dev/null || docker rm -f "$half" >/dev/null || return 1
  done
  write_and_deploy "${text//"$IMAGE@$1"/"$IMAGE@$2"}"
}

# --- verification -------------------------------------------------------------
# Verify IMAGE@DIGEST (once per run) and print two times from its signed
# vulnerability scans, in epoch seconds:
#   newest  says which of two images is the later one
#   first   when the image was new: a rebuild that changes nothing produces the
#           same digest, and that is scanned and attested again
# Each platform image is scanned on its own. The least favourable counts, so
# that a fresh image for one platform can't vouch for an old one for another.
signed_times() { # DIGEST
  local dir=$work/${1#sha256:} f a b newest="" first=""
  if [[ ! -s "$dir.times" ]]; then
    if ! "$VERIFY_SCRIPT" "$IMAGE@$1" "$dir" >"$dir.log" 2>&1; then
      cat "$dir.log" >&2
      { sed -n 's/^  FAIL  //p' "$dir.log"; tail -n 1 "$dir.log"; } | sed -n 1p > "$work/why"
      return 1
    fi
    for f in "$dir"/scans-*.txt; do
      if ! { [[ -s "$f" ]] && a=$(date -u -d "$(sed -n 1p "$f")" +%s) && b=$(date -u -d "$(sed -n '$p' "$f")" +%s); }; then
        echo "no signed scan time in ${f##*/}, or $VERIFY_SCRIPT is older than this script" | tee "$work/why" >&2
        return 1
      fi
      if [[ -z "$first" ]] || (( a > first )); then first=$a; fi
      if [[ -z "$newest" ]] || (( b < newest )); then newest=$b; fi
    done
    echo "$newest $first" > "$dir.times"
  fi
  cat "$dir.times"
}

# --- step 6, and its way back -------------------------------------------------
# Check the image the deployment was just switched to, and go back if it does
# not work. Also finishes, on the next run, a switch that was cut short.
settle() { # SCAN-TIME NEW OLD
  local older top=0
  wait_until "$HEALTH_TIMEOUT" runs_and_works "$2" || roll_back "$1" "$2" "$3" "did not reach the Tor network within ${HEALTH_TIMEOUT}s"
  # Keep the image just left, so a rollback by hand needs no download, and
  # remove the one before it. Other images are not touched.
  older=$(cat "$previous" 2>/dev/null || true)
  if [[ -n "$older" && "$older" != "$2" && "$older" != "$3" ]]; then docker image rm "$IMAGE@$older" >/dev/null 2>&1 || true; fi
  put "$previous" "$3"
  rm -f "$skip" "$checked"
  # Last, and in one step: the marker of the unfinished switch becomes the
  # record of what is deployed. That record keeps the newest image ever deployed
  # here, also when an older one was accepted with ALLOW_ROLLBACK=1.
  [[ ! -s "$state" ]] || read -r top _ < "$state" || true
  if (( $1 > top )); then mv "$pending" "$state"; else rm -f "$pending"; fi
  notify "updated to $IMAGE@$2 (was $3)"
}
roll_back() { # SCAN-TIME NEW OLD REASON [failed|refused]; never returns
  local how=${5:-refused} outcome
  # "failed": the new image ran, so it can be judged. "refused": no container of
  # it was ever made, which says something about this host, not about the image.
  if [[ -z "${5:-}" && "$(running_image)" == "$IMAGE@$2" ]]; then how=failed; fi
  log "$2 $4; rolling back to $3"
  # Until the old image is back the marker stays, so a run cut short here is
  # picked up again, and it says what is known about the new image.
  try_put "$pending" "$1 $2 $3 $how" || log "cannot write $pending; rolling back all the same"
  switch "$2" "$3" || die "$2 $4 AND the rollback to $3 failed; look at the deployment now"
  if ! wait_until "$HEALTH_TIMEOUT" runs_and_works "$3"; then
    outcome="which does not reach Tor either. That points at the network or Tor, so the update will be tried again"
  elif [[ "$how" == refused ]]; then
    outcome="which works. The new image never ran here, so the update will be tried again"
  else
    outcome="which works. The new image will not be tried again on this host (delete $skip to retry it)"
    try_put "$skip" "$2" || outcome="which works. The new image will be tried again, because $skip can't be written"
  fi
  rm -f "$pending"
  docker image rm "$IMAGE@$2" >/dev/null 2>&1 || true
  die "$2 $4; rolled back to $3, $outcome"
}

# 0. A switch that never got its checks: finish it before anything new.
if [[ -s "$pending" ]] && (( dry_run && ! vet )); then
  log "the last update was cut short; the next run without --dry-run finishes it first"
elif [[ -s "$pending" ]] && (( ! vet )); then
  writable || die "cannot write $COMPOSE_FILE or its folder, and the last update is unfinished"
  read -r p_scan p_new p_old p_how < "$pending" || true
  [[ "$p_scan $p_new $p_old" =~ ^[0-9]+\ sha256:[0-9a-f]{64}\ sha256:[0-9a-f]{64}$ ]] || die "corrupt state file $pending"
  text=$(read_file) || die "cannot read $deployment"
  if ! now=$(pinned_digest "$text"); then
    # Power was lost while the file was being written: take the saved copy.
    [[ "$BACKEND" == compose ]] && saved=$(cat "$COMPOSE_FILE.previous" 2>/dev/null) && now=$(pinned_digest "$saved") \
      && [[ "$now" == "$p_new" || "$now" == "$p_old" ]] || die "the last update was cut short and $deployment is damaged; restore it by hand"
    log "the compose file was damaged by the interruption; restoring the saved copy"
    printf '%s\n' "$saved" > "$COMPOSE_FILE"
  fi
  if [[ -n "$p_how" ]] && [[ "$now" == "$p_new" || "$now" == "$p_old" ]]; then
    roll_back "$p_scan" "$p_new" "$p_old" "failed before the last run was cut short" "$p_how"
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
  text=$(read_file) || die "cannot read $deployment"
  have=$(pinned_digest "$text") || die "expected exactly one $IMAGE@sha256:<digest> reference in $deployment"
  if (( ! dry_run )) && [[ "${FORCE:-0}" != 1 ]]; then
    runs=$(running_image) || die "docker does not answer: $(tail -n 1 "$work/docker.err")"
    [[ "$runs" == "$IMAGE@$have" ]] || die "$deployment pins $have, but the container $CONTAINER runs ${runs:-nothing}. Redeploy it ($redeploy)"
  fi
fi

# The newest image this host has deployed: from the state file, and from the
# running image's own attestations when that one is not in there (on the first
# run, and when it was deployed by hand).
floor=0 newest="" older="" undated=0
if [[ -s "$state" ]]; then
  read -r floor newest older _ < "$state" || true
  [[ "$floor" =~ ^[0-9]+$ ]] || die "corrupt state file $state"
elif [[ -z "$have" ]]; then
  undated=1
fi
if [[ -n "$have" && "$have" != "$newest" && "$have" != "$older" ]]; then
  if times=$(signed_times "$have"); then
    if (( ${times% *} > floor )); then floor=${times% *} older=$newest newest=$have; else older=$have; fi
    (( dry_run )) || put "$state" "$floor $newest${older:+ $older}"
  else
    undated=1
  fi
fi
(( ! undated )) || log "no signed scan time for the running image (${have:-none}); accepting only an image at most $FIRST_IMAGE_DAYS days old"

now_s=$(date -u +%s)
if (( STALE_DAYS > 0 && floor > 0 )); then
  week=$(( now_s / 604800 ))   # the warning goes out once a week while it lasts
  age=$(( (now_s - floor) / 86400 ))
  # A rebuild with nothing new produces the same digest and attests it again,
  # so look at the newest signed scan before calling the image old.
  if (( age > STALE_DAYS )) && [[ "$have" == "$want" && "$(told stale)" != "$week" ]] && times=$(signed_times "$have") && (( ${times% *} > floor )); then
    floor=${times% *}
    (( dry_run )) || put "$state" "$floor $have"
    age=$(( (now_s - floor) / 86400 ))
  fi
  if (( age > STALE_DAYS )); then
    notify_once stale "$week" "WARNING: the newest image deployed here was built $age days ago (limit $STALE_DAYS); check that the build pipeline is still publishing"
  fi
fi

if (( ! vet )) && [[ "$have" == "$want" ]]; then
  log "up to date: $IMAGE:$TAG = $want"
  finish
fi
log "$IMAGE:$TAG is $want; the deployment runs ${have:-nothing yet}"
if (( ! vet )) && [[ "$newest" == "$want" ]] && [[ "${ALLOW_ROLLBACK:-0}" != 1 ]]; then
  log "not installing it: this host already ran it and was moved back to $have by hand. The next newer image will be installed (ALLOW_ROLLBACK=1 reinstalls this one)"
  finish
fi
if (( ! vet )) && [[ "$(cat "$skip" 2>/dev/null)" == "$want" ]]; then
  log "not installing it: it failed here before while the current image worked. Delete $skip to try it again"
  finish
fi

still_young() { (( now_s - $1 < MIN_RELEASE_AGE_HOURS * 3600 )); } # EPOCH OF ITS FIRST SCAN
wait_for_age() { # EPOCH OF ITS FIRST SCAN
  log "verified, but only $(( (now_s - $1) / 3600 )) h old; it is due once it is ${MIN_RELEASE_AGE_HOURS} h old (MIN_RELEASE_AGE_HOURS)"
  finish
}
report() {
  notify_once available "$want" "verified update available: $IMAGE@$want (running $have)"
  finish
}
# An image that passed steps 3 and 4 before, and that this run would not
# install either, is not verified again: that is some 25 MB of downloads a day.
# The run that installs it always verifies it.
if (( ! dry_run )) && [[ -s "$checked" ]]; then
  read -r first digest _ < "$checked" || true
  if [[ "$digest" == "$want" && "$first" =~ ^[0-9]+$ ]]; then
    ! still_young "$first" || wait_for_age "$first"
    [[ "$MODE" != notify || "$(told available)" != "$want" ]] || report
  fi
fi

# 3. Verify before anything else happens.
times=$(signed_times "$want") \
  || die "verification FAILED for $IMAGE@$want ($(cat "$work/why")); the deployment was not changed"
cand=${times% *} first=${times#* }

# The verified image must be the variant this deployment follows: `latest`
# pointed at the bridges image (or the reverse) is validly signed too.
got_variant=$(docker buildx imagetools inspect "$IMAGE@$want" --format '{{json .Image}}' \
  | jq -r '[.. | objects | .Labels? // empty | ."dev.torproxy.variant" // empty] | unique | join(",")') \
  || die "cannot read the labels of $IMAGE@$want; the deployment was not changed"
[[ "$got_variant" == "$VARIANT" ]] \
  || die "$IMAGE@$want is the '${got_variant:-unlabelled}' variant, but this deployment follows '$VARIANT'; the deployment was not changed"

# 4. Never go backwards.
if (( undated && cand < now_s - FIRST_IMAGE_DAYS * 86400 )) && [[ "${ALLOW_ROLLBACK:-0}" != 1 ]]; then
  die "REFUSING $want: it was scanned $(date -u -d "@$cand" +%F), more than $FIRST_IMAGE_DAYS days ago, and there is no signed scan time of a running image to compare it with. The tag may have been moved back, or the pipeline has stopped (set ALLOW_ROLLBACK=1 to accept it)"
fi
# (--vet accepts the image this host already runs: a stack that only moves)
if (( floor > 0 && cand <= floor )) && ! { (( vet )) && [[ "$newest" == "$want" || "$have" == "$want" ]]; } && [[ "${ALLOW_ROLLBACK:-0}" != 1 ]]; then
  die "REFUSING ROLLBACK: $IMAGE:$TAG now points at $want, scanned $(date -u -d "@$cand" +%F), older than the image already deployed here ($(date -u -d "@$floor" +%F)). The tag may have been moved back. The deployment was not changed (set ALLOW_ROLLBACK=1 for a deliberate rollback)"
fi
if (( cand > now_s + 3600 )); then
  die "the signed scan time of $want is in the future ($(date -u -d "@$cand" +%FT%RZ)); check this host's clock. The deployment was not changed"
fi
if (( vet )); then echo "vetted $want"; exit 0; fi

# 5. Give a new build time to be noticed before it lands.
(( dry_run )) || [[ "${ALLOW_ROLLBACK:-0}" == 1 ]] || put "$checked" "$first $want"
! still_young "$first" || wait_for_age "$first"

if (( dry_run )); then
  log "verified update available: $IMAGE@$want (running $have)"
  finish
fi
[[ "$MODE" != notify ]] || report

# 6. Update, wait for healthy, roll back if it isn't.
# A proxy that can't reach Tor now would fail the same way on any image.
if [[ "${FORCE:-0}" != 1 ]] && ! wait_until "$patience" proxy_works; then
  die "the running proxy does not reach the Tor network, so a new image could not be judged. Not updating (FORCE=1 updates anyway)"
fi
writable || die "cannot write $COMPOSE_FILE or its folder; the deployment was not changed"
# Pull first, so a failed download changes nothing.
docker pull -q "$IMAGE@$want" >/dev/null || die "cannot pull $IMAGE@$want; the deployment was not changed"
put "$pending" "$cand $want $have"
switch "$have" "$want" || roll_back "$cand" "$want" "$have" "could not be deployed"
settle "$cand" "$want" "$have"
