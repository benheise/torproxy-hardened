#!/usr/bin/env bash
# Test deploy/pi-updater/torproxy-update.sh against a stand-in for docker,
# curl and verify-image.sh: no daemon, network or registry. Each case starts
# from a deployment that runs image A while the tag points at image B.
#
#   ci/test-updater.sh
set -euo pipefail
cd "$(dirname "$0")/.."
script=$PWD/deploy/pi-updater/torproxy-update.sh
top=$(mktemp -d)
trap 'rm -rf "$top"' EXIT
A=sha256:$(printf 'a%.0s' {1..64}) B=sha256:$(printf 'b%.0s' {1..64}) C=sha256:$(printf 'c%.0s' {1..64})
img=ghcr.io/benheise/torproxy-hardened

mkdir "$top/bin"
# Stand-in docker. State in $T: tag, running, variant, calls, bad (digests that
# never work), half (the image of a container that Compose left half made: as
# long as it is there, "up" changes nothing). A file that exists makes that thing
# fail: down (nothing reaches Tor), no-daemon, no-registry, no-labels, no-pull.
# "refused" and "broken" hold a digest whose container can't be made, or is made
# but does not start; "ignored" one that a manager says it deployed, but did not.
cat > "$top/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$T/calls"
fails() { [[ ! -e "$T/$1" ]] || { echo "$2" >&2; exit 1; }; }
running() { cat "$T/running"; }
case "$*" in
  "buildx imagetools inspect"*Manifest*)
    fails no-registry "ERROR: failed to do request: 503 Service Unavailable"
    echo "{\"digest\":\"$(cat "$T/tag")\"}" ;;
  "buildx imagetools inspect"*Image*)
    fails no-labels "ERROR: failed to do request: 503 Service Unavailable"
    echo "{\"linux/arm64\":{\"config\":{\"Labels\":{\"dev.torproxy.variant\":\"$(cat "$T/variant")\"}}}}" ;;
  "container inspect"*Config.Image*)
    fails no-daemon "Cannot connect to the Docker daemon at unix:///var/run/docker.sock"
    [[ -s "$T/running" ]] || { echo "Error response from daemon: No such container: torproxy" >&2; exit 1; }
    running ;;
  exec*healthcheck) [[ ! -e "$T/down" ]] && ! grep -qF "$(running | cut -d@ -f2)" "$T/bad" ;;
  pull*) fails no-pull "Error response from daemon: unexpected EOF" ;;
  compose*up*) [[ ! -s "$T/half" ]] || exit 0; exec "$T/../deploy" ;;
  "ps -aq --filter name=^[0-9a-f]{12}_torproxy$") [[ ! -s "$T/half" ]] || echo 0123456789ab ;;
  "rename 0123456789ab torproxy")
    [[ ! -s "$T/running" ]] || { echo "Error response from daemon: Conflict. The container name is already in use" >&2; exit 1; }
    mv "$T/half" "$T/running" ;;
  "rm -f 0123456789ab") rm "$T/half" ;;
  "image rm"*) ;;
  *) echo "stub docker: unexpected: $*" >&2; exit 99 ;;
esac
STUB
# What "docker compose up" or Portainer do with the compose text.
cat > "$top/deploy" <<'STUB'
#!/usr/bin/env bash
new=$(grep -v '^ *#' "$T/compose.yaml" | grep -oE 'ghcr.io/[^ ]+@sha256:[0-9a-f]{64}')
grep -qsF "${new#*@}" "$T/refused" && { echo "stub: no container for you" >&2; exit 1; }
grep -qsF "${new#*@}" "$T/ignored" && exit 0
echo "$new" > "$T/running"
grep -qsF "${new#*@}" "$T/broken" && { echo "stub: it does not start" >&2; exit 1; }
[[ ! -e "$T/kill" ]] || { rm "$T/kill"; kill -9 "$PPID"; }
[[ ! -e "$T/fill-disk" ]] || mv "$T/fill-disk" "$T/no-write"
exit 0
STUB
# curl: a notification, a ping, or Portainer's API at http://portainer.
cat > "$top/bin/curl" <<'STUB'
#!/usr/bin/env bash
url=${*: -1}
[[ " $* " != *" -K - "* ]] || url=$(sed -n 's/^url = "\(.*\)"$/\1/p')
echo "$url | $*" >> "$T/http"
[[ ! -e "$T/no-http" ]] || { echo "curl: (7) Failed to connect to server" >&2; exit 7; }
case $url in
  http://portainer/api/stacks)
    echo '[{"Id":3,"Name":"other","EndpointId":1},{"Id":7,"Name":"torproxy","EndpointId":2,"Env":[{"name":"TORPROXY_LAN_IP","value":"192.0.2.3"}]}]' ;;
  http://portainer/api/stacks/7/file) jq -Rs '{StackFileContent: .}' "$T/compose.yaml" ;;
  "http://portainer/api/stacks/7?endpointId=2")
    body=${*: -2:1}; cp "${body#@}" "$T/put.json"
    jq -r .stackFileContent "$T/put.json" > "$T/compose.yaml"
    "$T/../deploy" || { echo "curl: (22) The requested URL returned error: 500" >&2; exit 22; } ;;
esac
STUB
printf '#!/bin/sh\nexec /bin/sleep 0.05\n' > "$top/bin/sleep"
# no-write lists files that can't be written; fill-disk becomes that list once an image was deployed.
printf '#!/bin/sh\n! grep -qsxF "$1" "$T/no-write" || { echo "sync: $1: No space left on device" >&2; exit 1; }\nexec /bin/sync "$@"\n' > "$top/bin/sync"
# verify-image.sh: writes the scan times in scan-<x>, or for amd64 scan-<x>-amd64.
cat > "$top/verify" <<'STUB'
#!/usr/bin/env bash
echo "verify $1" >> "$T/calls"
x=${1#*@sha256:}; x=${x:0:1}
[[ ! -e "$T/unsigned" ]] || { echo "  FAIL  cosign signature: no signatures found"; echo "verify-image.sh: 1 check(s) failed"; exit 1; }
mkdir -p "$2"
cp "$T/scan-$x" "$2/scans-arm64.txt"
cp "$T/scan-$x-amd64" "$2/scans-amd64.txt" 2>/dev/null || cp "$T/scan-$x" "$2/scans-amd64.txt"
STUB
chmod +x "$top/bin/"* "$top/verify" "$top/deploy"

failed=0 name=""
ago() { local t; for t in "$@"; do date -u -d "$t ago" +%FT%TZ; done; }
start() { # NAME: a fresh deployment on A, tag at B
  name=$1 T=$(mktemp -d "$top/XXXXXX")
  mkdir "$T/state"
  export T
  echo "$B" > "$T/tag"; echo default > "$T/variant"; echo "$img@$A" > "$T/running"; : > "$T/bad"; : > "$T/calls"; : > "$T/http"
  ago "10 days" > "$T/scan-a"; ago "3 days" > "$T/scan-b"; ago "20 days" > "$T/scan-c"
  printf 'services:\n  torproxy:\n    # e.g. %s@%s\n    image: %s@%s\n' "$img" "$C" "$img" "$A" > "$T/compose.yaml"
  sed -i "s/@$C/@sha256:0123/" "$T/compose.yaml"
  printf 'MODE=update\nCOMPOSE_FILE="%s"\nHEALTH_TIMEOUT=1\nNOTIFY_URL=http://notify\nPING_URL=http://ping\n' "$T/compose.yaml" > "$T/conf"
}
updater() { # [VAR=VALUE...] [--FLAG [ARGUMENT]]
  local env=()
  while [[ $# -gt 0 && "$1" != --* ]]; do env+=("$1"); shift; done
  exec env --default-signal=TERM,HUP PATH="$top/bin:$PATH" TMPDIR="$T" CONFIG="$T/conf" STATE_DIR="$T/state" VERIFY_SCRIPT="$top/verify" "${env[@]}" "$script" "$@"
}
run() { rc=0; out=$(updater "$@" 2>&1) || rc=$?; } # sets rc and out
expect() { # RC PINNED-DIGEST TEXT
  local pin
  pin=$(sed -n 's/^    image: .*@//p' "$T/compose.yaml")
  if [[ "$rc" == "$1" && "$pin" == "$2" && "$(cut -d@ -f2 "$T/running")" == "$2" && "$out" == *"$3"* ]]; then
    echo "ok    $name"
  else
    failed=$((failed + 1))
    printf 'FAIL  %s: rc %s (want %s), pinned %.12s (want %.12s), looked for "%s" in:\n%s\n' "$name" "$rc" "$1" "$pin" "$2" "$3" "$out"
  fi
}
claim() { # DESCRIPTION COMMAND...
  local what=$1; shift
  if "$@"; then echo "ok      $what"; else failed=$((failed + 1)); echo "FAIL    $what"; fi
}
absent() { ! grep -q "$@"; }
says() { grep -q "$@" <<<"$out"; }
sent() { grep -q "^http://notify .*$1" "$T/http"; }           # a message with this text
verified() { grep -c "^verify .*$1" "$T/calls" || true; }     # how often DIGEST was verified

updates() {
  start "updates to a verified image"; run; expect 0 "$B" "updated to"
  claim "keeps the saved copy" grep -q "$A" "$T/compose.yaml.previous"
  claim "leaves no unfinished marker" test ! -e "$T/state/pending-torproxy"
  claim "sends a message and a ping" grep -q '^http://ping |' "$T/http"
  run; expect 0 "$B" "up to date"
  echo "$C" > "$T/tag"; ago "2 days" > "$T/scan-c"; run; expect 0 "$C" "updated to"
  claim "removes the image before the previous one" grep -q "^image rm $img@$A" "$T/calls"
  claim "leaves no work folder" test -z "$(find "$T" -maxdepth 1 -name 'tmp.*')"

  start "dry run changes nothing"; run --dry-run; expect 0 "$A" "verified update available"
  touch "$T/unsigned"; run --dry-run; expect 1 "$A" "verification FAILED"; rm "$T/unsigned"
  run HEALTH_TIMEOUT=0 --dry-run; expect 1 "$A" "at least 1"
  echo "$A" > "$T/tag"; ago "40 days" > "$T/scan-a"; run --dry-run; expect 0 "$A" "40 days ago"
  claim "and stays silent, whatever it finds" test ! -s "$T/http"
  claim "and writes no state" test "$(ls "$T/state")" = lock-torproxy

  start "notify mode only reports"; run MODE=notify; expect 0 "$A" "verified update available"
  run MODE=notify; run MODE=notify; expect 0 "$A" "verified update available"
  claim "and reports once per image" test "$(grep -c '^http://notify' "$T/http")" = 1
  claim "and verifies it once" test "$(verified "$B")" = 1
}
refusals() {
  start "bad signature is refused"; touch "$T/unsigned"; run; expect 1 "$A" "verification FAILED"
  claim "pings the failure" grep -q '^http://ping/fail' "$T/http"
  claim "the message says why" sent "no signatures found"

  start "moved-back tag is refused"; echo "$C" > "$T/tag"; run; expect 1 "$A" "REFUSING ROLLBACK"
  run ALLOW_ROLLBACK=1; expect 0 "$C" "updated to"
  claim "an accepted rollback does not lower the floor" grep -q "^[0-9]* $A" "$T/state/deployed-torproxy"
  run; n=$(verified "$C"); run; expect 0 "$C" "up to date"; claim "and is not verified again every day" test "$(verified "$C")" = "$n"

  start "an image installed by hand counts too"; echo "$A" > "$T/tag"; run
  sed -i "s/$A/$B/" "$T/compose.yaml"; echo "$img@$B" > "$T/running"; echo "$C" > "$T/tag"; ago "7 days" > "$T/scan-c"
  run --dry-run; expect 1 "$B" "REFUSING ROLLBACK"; run; expect 1 "$B" "REFUSING ROLLBACK"
  start "also when it has no scan time that verifies"; echo "$A" > "$T/tag"; run
  sed -i "s/$A/$B/" "$T/compose.yaml"; echo "$img@$B" > "$T/running"; echo "$C" > "$T/tag"; : > "$T/scan-b"; ago "30 days" > "$T/scan-a"; ago "25 days" > "$T/scan-c"
  sed -i "s/^[0-9]*/$(date -d "$(cat "$T/scan-a")" +%s)/" "$T/state/deployed-torproxy"; run; expect 1 "$B" "more than 21 days ago"

  start "an image scanned at the same time is not newer"; echo "$C" > "$T/tag"; cp "$T/scan-a" "$T/scan-c"; run; expect 1 "$A" "REFUSING ROLLBACK"
  start "a fresh image for another platform does not vouch for an old one"
  echo "$C" > "$T/tag"; ago "60 days" > "$T/scan-c"; ago "3 days" > "$T/scan-c-amd64"; run; expect 1 "$A" "REFUSING ROLLBACK"

  start "moved-back tag is refused when the running image has no scan time"
  echo "$C" > "$T/tag"; ago "90 days" > "$T/scan-c"; : > "$T/scan-a"; run; expect 1 "$A" "more than 21 days ago"
  echo "$B" > "$T/tag"; run; expect 0 "$B" "updated to"
  start "and accepted when asked for"; echo "$C" > "$T/tag"; ago "90 days" > "$T/scan-c"; : > "$T/scan-a"; run ALLOW_ROLLBACK=1; expect 0 "$C" "updated to"

  start "vet applies the same checks for the installer"
  run --vet; claim "accepts a recent image with nothing running" says -x "vetted $B"
  echo "$C" > "$T/tag"; ago "90 days" > "$T/scan-c"; run --vet; claim "refuses an old one" test "$rc" = 1
  echo "$B" > "$T/tag"; ago "2 days" > "$T/scan-a"; run --vet "$A"; claim "refuses one older than the running image" says "REFUSING ROLLBACK"
  echo "$A" > "$T/tag"; run --vet "$A"; claim "accepts the running image itself" says -x "vetted $A"
  claim "and never touches the deployment" absent '^compose' "$T/calls"

  start "the last line for a setting counts"; echo MODE=notify >> "$T/conf"; run; expect 0 "$A" "verified update available"
  run MODE=update; expect 0 "$B" "updated to"
}
settings() {
  start "container that is not on the pinned digest is reported"; echo "$img@$C" > "$T/running"; run
  claim "$name" says "but the container torproxy runs $img@$C. Redeploy it (docker compose .* up -d --force-recreate </dev/null, or"   # (without a terminal: Compose could ask there to delete the volume)
  run FORCE=1; expect 0 "$B" "updated to"
  start "a missing container is reported"; : > "$T/running"; run; claim "$name" says "but the container torproxy runs nothing"
  start "a docker daemon that does not answer is reported as that"; touch "$T/no-daemon"; run; expect 1 "$A" "docker does not answer: Cannot connect"

  start "bad settings are reported"; run HEALTH_TIMEOUT=0; expect 1 "$A" "at least 1"
  claim "with a failure ping" grep -q '^http://ping/fail' "$T/http"
  run STALE_DAYS=soon; expect 1 "$A" "STALE_DAYS must be a whole number"
  run MODE=notfy; expect 1 "$A" "unknown MODE"
  run BACKEND=podman; expect 1 "$A" "unknown BACKEND"
  run COMPOSE_FILE=/nowhere/compose.yaml; expect 1 "$A" "no compose file at /nowhere/compose.yaml"
  for line in 'MODE = notify' 'mode=notify' 'export MODE=notify' 'MODE: notify'; do
    start "a settings line that says nothing stops it: $line"
    sed -i '/^MODE=/d' "$T/conf"; printf '\n  # a comment\n%s\n' "$line" >> "$T/conf"; run; expect 1 "$A" "line 7 of $T/conf is not KEY=VALUE"
  done

  start "wrong variant is refused"; echo bridges > "$T/variant"; run; expect 1 "$A" "'bridges' variant"
  run TAG=bridges; expect 0 "$B" "updated to"
  start "labels that can't be read are reported"; touch "$T/no-labels"; run; expect 1 "$A" "cannot read the labels"
  start "a registry that does not answer is reported"; touch "$T/no-registry"; run; expect 1 "$A" "cannot resolve $img:latest"
}
waiting() {
  start "young image waits"; ago "5 hours" > "$T/scan-b"; run; expect 0 "$A" "only 5 h old"
  run; expect 0 "$A" "only 5 h old"; claim "without verifying it again every day" test "$(verified "$B")" = 1
  run MIN_RELEASE_AGE_HOURS=0; expect 0 "$B" "updated to"; claim "but again before installing it" test "$(verified "$B")" = 2
  start "also when one platform's image is older"; ago "5 hours" > "$T/scan-b-amd64"; run; expect 0 "$A" "only 5 h old"
  start "a rebuild with the same digest does not restart the wait"; ago "50 hours" "3 hours" > "$T/scan-b"; run; expect 0 "$B" "updated to"

  start "scan time in the future is refused"; date -u -d "2 days" +%FT%TZ > "$T/scan-b"; run; expect 1 "$A" "in the future"
}
outages() {
  start "a dead proxy is reported while an image waits"; touch "$T/down"; ago "5 hours" > "$T/scan-b"; run; expect 1 "$A" "only 5 h old"
  claim "by message" sent "does not reach the Tor network"
  claim "and by ping" grep -q '^http://ping/fail' "$T/http"
  start "and when an update is only reported"; touch "$T/down"; run MODE=notify; expect 1 "$A" "does not reach the Tor network"
  start "and when the image is skipped"; touch "$T/down"; echo "$B" > "$T/state/skip-torproxy"; run; expect 1 "$A" "does not reach the Tor network"
  start "and when it is up to date"; touch "$T/down"; echo "$A" > "$T/tag"; run; expect 1 "$A" "does not reach the Tor network"
  start "and before an update, which then waits"; touch "$T/down"; run; expect 1 "$A" "could not be judged"
  claim "compose was not called" absent '^compose' "$T/calls"

  start "check only asks the running proxy"; run --check; expect 0 "$A" "reaches the Tor network"
  touch "$T/down"; run --check; expect 1 "$A" "did not reach the Tor network"
  claim "and stays silent" test ! -s "$T/http"
}
rollbacks() {
  start "failed image is rolled back"; echo "$B" > "$T/bad"; run; expect 1 "$A" "rolled back to $A, which works"
  claim "and removed" grep -q "^image rm $img@$B" "$T/calls"
  run; expect 0 "$A" "failed here before"
  start "an image that does not start is rolled back"; echo "$B" > "$T/broken"; run; expect 1 "$A" "will not be tried again"
  start "rollback killed halfway still marks the image"; echo "$B" > "$T/bad"
  echo "1 $B $A failed" > "$T/state/pending-torproxy"; run; expect 1 "$A" "rolled back to $A, which works"
  run; expect 0 "$A" "failed here before"
  start "a rollback that fails is reported"; printf '%s\n%s\n' "$A" "$B" > "$T/refused"; run
  claim "$name" sent "AND the rollback to $A failed"
  rm "$T/refused"; run; expect 1 "$A" "rolled back to $A, which works"

  start "a disk that fills up does not keep a bad image"; echo "$B" > "$T/bad"
  printf '%s\n' "$T/state/pending-torproxy.tmp" "$T/state/skip-torproxy.tmp" "$T/compose.yaml.previous.tmp" > "$T/fill-disk"; run; expect 1 "$A" "rolled back to $A, which works"
  claim "and says that it will be back" sent "will be tried again, because"

  start "outage during the update does not blame the image"
  printf '%s\n%s\n' "$A" "$B" > "$T/bad"; run FORCE=1; expect 1 "$A" "does not reach Tor either"
  : > "$T/bad"; run; expect 0 "$B" "updated to"

  start "refused deployment is rolled back"; echo "$B" > "$T/refused"; run; expect 1 "$A" "could not be deployed"
  claim "without blaming an image that never ran" sent "will be tried again"
  rm "$T/refused"; run; expect 0 "$B" "updated to"

  start "a deployment that does nothing is noticed"; echo "$B" > "$T/ignored"; run; expect 1 "$A" "did not reach the Tor network within 1s"
  claim "without blaming the image" sent "will be tried again"

  start "failed pull changes nothing"; touch "$T/no-pull"; run; expect 1 "$A" "cannot pull"
  claim "compose was not called" absent '^compose' "$T/calls"
  start "a compose file that can't be written is put back"; echo "$T/compose.yaml" > "$T/no-write"; run; expect 1 "$A" "could not be deployed; rolled back to $A, which works"
  start "nothing is written without a saved copy"; echo "$T/compose.yaml.previous.tmp" > "$T/no-write"; run; expect 1 "$A" "could not be deployed; rolled back to $A, which works"
  if [[ $EUID != 0 ]]; then # (root can write anywhere)
    start "a compose file it may not write stops it first"; chmod a-w "$T/compose.yaml"; run; expect 1 "$A" "cannot write $T/compose.yaml"
  fi
}
cut_short() {
  start "killed after the switch: next run finishes"; touch "$T/kill"; run
  claim "leaves an unfinished marker" test -s "$T/state/pending-torproxy"
  run --dry-run; claim "a dry run says so" says "was cut short"
  run; expect 0 "$B" "cut short before its checks"
  start "killed after the switch to a bad image: next run rolls back"; touch "$T/kill"; echo "$B" > "$T/bad"; run
  run; expect 1 "$A" "rolled back to $A, which works"
  start "killed after the switch, then not deployable: next run rolls back"; touch "$T/kill"; run
  echo "$B" > "$T/refused"; run; expect 1 "$A" "could not be deployed"
  start "killed before the switch: next run starts over"; echo "1 $B $A" > "$T/state/pending-torproxy"; run; expect 0 "$B" "cut short before the switch"
  start "changed by hand after a kill: that counts"; echo "1 $B $C" > "$T/state/pending-torproxy"; run; expect 0 "$B" "changed by hand"
  start "a cut between the checks and the marker, then an outage: tried again"; touch "$T/kill"; run
  echo "$(date -d "$(cat "$T/scan-b")" +%s) $B" > "$T/state/deployed-torproxy.tmp"; touch "$T/down"; run; expect 1 "$A" "does not reach Tor either"
  rm "$T/down"; run; expect 0 "$B" "updated to"

  # Compose, killed between two steps: the new container is there under another name.
  start "a swap killed before the old container went is done again"; echo "1 $B $A" > "$T/state/pending-torproxy"; sed -i "s/$A/$B/" "$T/compose.yaml"
  echo "$img@$B" > "$T/half"; run; expect 0 "$B" "cut short before its checks"
  start "a swap killed after the old container went is finished"; echo "1 $B $A failed" > "$T/state/pending-torproxy"
  : > "$T/running"; echo "$img@$A" > "$T/half"; run; expect 1 "$A" "rolled back to $A, which works"
  claim "with the container it made, which may hold a volume without a name" absent '^rm ' "$T/calls"

  for signal in TERM HUP; do
    start "stopped by SIG$signal while it waits for the new image: next run finishes"; echo "$B" > "$T/bad"
    (updater HEALTH_TIMEOUT=30 > "$T/out" 2>&1) & pid=$!
    until grep -q '^compose' "$T/calls"; do /bin/sleep 0.05; done
    kill "-$signal" "$pid"; rc=0; wait "$pid" || rc=$?; out=$(cat "$T/out")
    expect 1 "$B" "stopped before it finished"
    claim "says so" sent "stopped before it finished"
    : > "$T/bad"; run; expect 0 "$B" "cut short before its checks"
  done
}
state() {
  start "torn compose file is restored"; run; cp "$T/compose.yaml.previous" "$T/saved"
  echo "1 $B $A" > "$T/state/pending-torproxy"; head -c 20 "$T/saved" > "$T/compose.yaml"; echo "$img@$A" > "$T/running"
  run; expect 0 "$A" "restoring the saved copy"
  start "a torn compose file without a saved copy is reported"; echo "1 $B $A" > "$T/state/pending-torproxy"; : > "$T/compose.yaml"; run
  claim "$name" says "restore it by hand"
  start "damaged state is reported"; echo "x" > "$T/state/deployed-torproxy"; run; expect 1 "$A" "corrupt state file $T/state/deployed-torproxy"
  echo "1 x" > "$T/state/pending-torproxy"; run; expect 1 "$A" "corrupt state file $T/state/pending-torproxy"
  start "state that can't be written is reported"; echo "$T/state/previous-torproxy.tmp" > "$T/no-write"; run; expect 1 "$B" "cannot write $T/state/previous-torproxy"
  claim "by message" sent "cannot write"
  rm "$T/no-write"; run; expect 0 "$B" "updated to"

  start "image left by hand is not reinstalled"; run
  sed -i "s/$B/$A/" "$T/compose.yaml"; echo "$img@$A" > "$T/running"; run; expect 0 "$A" "moved back to"
  run ALLOW_ROLLBACK=1; expect 0 "$B" "updated to"

  start "stale pipeline warns"; echo "$A" > "$T/tag"; ago "40 days" > "$T/scan-a"; run; run; expect 0 "$A" "40 days ago"
  claim "once a week" test "$(grep -c '^http://notify' "$T/http")" = 1
  claim "and looks for a newer scan as often" test "$(verified "$A")" = 1
  ago "40 days" "1 day" > "$T/scan-a"; rm "$T/state/told-stale-torproxy"; run
  claim "a fresh scan of the same digest clears it" test "$(cut -d' ' -f1 "$T/state/deployed-torproxy")" -gt "$(date -d '2 days ago' +%s)"

  start "a failure without a message of its own is reported too"; run TMPDIR=/nowhere; expect 1 "$A" "unexpected failure at line"; claim "by message" sent "unexpected failure"

  start "two references are refused"; printf '  other:\n    image: %s@%s\n' "$img" "$C" >> "$T/compose.yaml"; run
  claim "$name" says "exactly one"

  start "settings are data, not code"; printf 'STACK_NAME=$(touch %s/pwned)\nPATH=/nowhere\n' "$T" >> "$T/conf"; run; expect 0 "$B" "ignoring unknown setting PATH"
  claim "nothing was executed" test ! -e "$T/pwned"

  start "a second run at the same time does nothing"
  exec 8>"$T/state/lock-torproxy"; flock 8; run; expect 0 "$A" "another run is in progress"; exec 8>&-
  claim "and leaves the ping to the other" test ! -s "$T/http"

  start "messages that can't be sent don't stop an update"; touch "$T/no-http"; run; expect 0 "$B" "notification failed"
  claim "and are logged" says "could not reach PING_URL"
  start "whoever can list processes does not see the URLs"; run 'NOTIFY_URL=http://notify/a"b\c'; expect 0 "$B" "updated to"
  claim "$name" absent '|.*http://' "$T/http"; claim "and they arrive as they were" grep -qF 'http://notify/a\"b\\c |' "$T/http"
}
on_portainer() { start "portainer: $1"; printf 'BACKEND=portainer\nPORTAINER_URL=http://portainer\nPORTAINER_API_KEY=ptr_secret\n' >> "$T/conf"; }
portainer() {
  on_portainer "updates the stack"; run; expect 0 "$B" "updated to"
  claim "keeps its environment variables" grep -q '"value": "192.0.2.3"' "$T/put.json"
  claim "keeps the key off the command line" absent ptr_secret "$T/http"
  on_portainer "failed image is rolled back"; echo "$B" > "$T/bad"; run; expect 1 "$A" "rolled back to $A, which works"
  on_portainer "refused deployment is rolled back"; echo "$B" > "$T/refused"; run; expect 1 "$A" "could not be deployed"
  on_portainer "an API that does not answer is reported"; touch "$T/no-http"; run; expect 1 "$A" "cannot list the stacks in Portainer at http://portainer"
  on_portainer "a missing stack is reported"; run STACK_NAME=tor; expect 1 "$A" "no Portainer stack named tor"
  on_portainer "missing settings are reported"; run PORTAINER_API_KEY=; expect 1 "$A" "needs PORTAINER_URL and PORTAINER_API_KEY"
  on_portainer "a container off the pinned digest is reported"; echo "$img@$C" > "$T/running"; run
  claim "$name" says "the Portainer stack torproxy pins .* in Portainer"
}

# The groups share nothing, so they run at the same time.
groups=(updates refusals settings waiting outages rollbacks cut_short state portainer) pids=()
for g in "${groups[@]}"; do
  ( "$g"; exit "$(( failed > 0 ))" ) > "$top/$g.out" 2>&1 & pids+=("$!")
done
failed=0
for i in "${!groups[@]}"; do
  wait "${pids[i]}" || { failed=$((failed + 1)); echo "FAIL  group ${groups[i]}" >> "$top/${groups[i]}.out"; }
  cat "$top/${groups[i]}.out"
done
if (( failed )); then echo "test-updater.sh: failed"; exit 1; fi
echo "test-updater.sh: all passed"
