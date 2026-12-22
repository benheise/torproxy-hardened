#!/usr/bin/env bash
# Test deploy/pi-updater/torproxy-update.sh against a stand-in for docker and
# verify-image.sh: no daemon, network or registry. Each case starts from a
# deployment that runs image A while the tag points at image B.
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
# Stand-in docker. State in $T: tag, running, bad (digests that never work),
# down (nothing works), nopull, noup, variant, calls.
cat > "$top/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$T/calls"
running() { cat "$T/running"; }
case "$*" in
  "buildx imagetools inspect"*Manifest*) echo "{\"digest\":\"$(cat "$T/tag")\"}" ;;
  "buildx imagetools inspect"*Image*) echo "{\"linux/arm64\":{\"config\":{\"Labels\":{\"dev.torproxy.variant\":\"$(cat "$T/variant")\"}}}}" ;;
  inspect*Config.Image*) running ;;
  exec*healthcheck) [[ ! -e "$T/down" ]] && ! grep -qF "$(running | cut -d@ -f2)" "$T/bad" ;;
  pull*) [[ ! -e "$T/nopull" ]] ;;
  compose*up*)
    new=$(grep -oE 'ghcr.io/[^ ]+@sha256:[0-9a-f]{64}' "$T/compose.yaml")
    [[ -e "$T/noup" ]] && grep -qF "${new#*@}" "$T/noup" && exit 1
    echo "$new" > "$T/running"
    [[ ! -e "$T/kill" ]] || { rm "$T/kill"; kill -9 "$PPID"; } ;;
  "image rm"*) ;;
  *) echo "stub docker: unexpected: $*" >&2; exit 99 ;;
esac
STUB
cat > "$top/bin/curl" <<'STUB'
#!/usr/bin/env bash
echo "${*: -1} | $*" >> "$T/http"
STUB
cat > "$top/verify" <<'STUB'
#!/usr/bin/env bash
echo "verify $1" >> "$T/calls"
d=${1#*@}
[[ ! -e "$T/unsigned" ]] || { echo "FAIL signature"; exit 1; }
mkdir -p "$2"
echo "{\"metadata\":{\"scanFinishedOn\":\"$(cat "$T/scan-${d:7:1}")\"}}" > "$2/vuln-arm64.json"
STUB
chmod +x "$top/bin/"* "$top/verify"

failed=0 name=""
ago() { date -u -d "$1 ago" +%FT%TZ; }
start() { # NAME: a fresh deployment on A, tag at B
  name=$1 T=$top/$RANDOM$RANDOM
  mkdir -p "$T/state"
  export T
  echo "$B" > "$T/tag"; echo default > "$T/variant"; echo "$img@$A" > "$T/running"; : > "$T/bad"; : > "$T/calls"; : > "$T/http"
  ago "10 days" > "$T/scan-a"; ago "3 days" > "$T/scan-b"; ago "20 days" > "$T/scan-c"
  printf 'services:\n  torproxy:\n    # e.g. %s@%s\n    image: %s@%s\n' "$img" "$C" "$img" "$A" > "$T/compose.yaml"
  sed -i "s/@$C/@sha256:0123/" "$T/compose.yaml"
  printf 'MODE=update\nCOMPOSE_FILE="%s"\nHEALTH_TIMEOUT=2\nNOTIFY_URL=http://notify\nPING_URL=http://ping\n' "$T/compose.yaml" > "$T/conf"
}
run() { # [VAR=VALUE...] [--flag]: sets rc and out
  local env=() flags=() a
  for a in "$@"; do case $a in --*) flags+=("$a") ;; *) env+=("$a") ;; esac; done
  rc=0
  out=$(env PATH="$top/bin:$PATH" CONFIG="$T/conf" STATE_DIR="$T/state" VERIFY_SCRIPT="$top/verify" "${env[@]}" "$script" "${flags[@]}" 2>&1) || rc=$?
}
expect() { # RC PINNED-DIGEST TEXT
  local pin
  pin=$(sed -n 's/^    image: .*@//p' "$T/compose.yaml")
  if [[ "$rc" == "$1" && "$pin" == "$2" && "$(cut -d@ -f2 "$T/running")" == "$2" && "$out" == *"$3"* ]]; then
    echo "ok    $name"
  else
    failed=$((failed + 1))
    printf 'FAIL  %s: rc %s (want %s), pinned %.12s (want %.12s)\n%s\n' "$name" "$rc" "$1" "$pin" "$2" "$out"
  fi
}
claim() { # DESCRIPTION COMMAND...
  local what=$1; shift
  if "$@"; then echo "ok      $what"; else failed=$((failed + 1)); echo "FAIL    $what"; fi
}
absent() { ! grep -q "$@"; }

start "updates to a verified image"; run; expect 0 "$B" "updated to"
claim "keeps the saved copy" grep -q "$A" "$T/compose.yaml.previous"
claim "leaves no unfinished marker" test ! -e "$T/state/pending-torproxy"
claim "sends a message and a ping" grep -q '^http://ping |' "$T/http"
run; expect 0 "$B" "up to date"
echo "$C" > "$T/tag"; ago "2 days" > "$T/scan-c"; run; expect 0 "$C" "updated to"
claim "removes the image before the previous one" grep -q "^image rm $img@$A" "$T/calls"

start "dry run changes nothing"; run --dry-run; expect 0 "$A" "verified update available"
claim "and stays silent" test ! -s "$T/http"

start "notify mode only reports"; run MODE=notify; expect 0 "$A" "verified update available"
run MODE=notify
claim "and reports once per image" test "$(grep -c '^http://notify' "$T/http")" = 1

start "bad signature is refused"; touch "$T/unsigned"; run; expect 1 "$A" "verification FAILED"
claim "pings the failure" grep -q '^http://ping/fail' "$T/http"

start "moved-back tag is refused"; echo "$C" > "$T/tag"; run; expect 1 "$A" "REFUSING ROLLBACK"
run ALLOW_ROLLBACK=1; expect 0 "$C" "updated to"
claim "an accepted rollback does not lower the floor" grep -q "$A" "$T/state/deployed-torproxy"

start "moved-back tag is refused when the running image has no scan time"
echo "$C" > "$T/tag"; ago "90 days" > "$T/scan-c"; echo null > "$T/scan-a"; run; expect 1 "$A" "more than 21 days ago"
echo "$B" > "$T/tag"; run; expect 0 "$B" "updated to"

start "vet applies the same checks for the installer"
run --vet; claim "accepts a recent image with nothing running" grep -qx "vetted $B" <<<"$out"
echo "$C" > "$T/tag"; ago "90 days" > "$T/scan-c"; run --vet; claim "refuses an old one" test "$rc" = 1
echo "$B" > "$T/tag"; ago "2 days" > "$T/scan-a"
rc=0; out=$(PATH="$top/bin:$PATH" CONFIG="$T/conf" STATE_DIR="$T/state" VERIFY_SCRIPT="$top/verify" "$script" --vet "$A" 2>&1) || rc=$?
claim "refuses one older than the running image" grep -q "REFUSING ROLLBACK" <<<"$out"
claim "and never touches the deployment" absent '^compose' "$T/calls"

start "the last line for a setting counts"; echo MODE=notify >> "$T/conf"; run; expect 0 "$A" "verified update available"
run MODE=update; expect 0 "$B" "updated to"

start "container that is not on the pinned digest is reported"; echo "$img@$C" > "$T/running"; run
claim "$name" grep -q "but the container torproxy runs $img@$C" <<<"$out"

start "bad settings are reported"; run HEALTH_TIMEOUT=0; expect 1 "$A" "at least 1"
claim "with a failure ping" grep -q '^http://ping/fail' "$T/http"

start "rollback killed halfway still marks the image"; echo "$B" > "$T/bad"
echo "1 $B $A failed" > "$T/state/pending-torproxy"; run; expect 1 "$A" "rolled back to $A, which works"
run; expect 0 "$A" "failed here before"

start "wrong variant is refused"; echo bridges > "$T/variant"; run; expect 1 "$A" "'bridges' variant"

start "young image waits"; ago "5 hours" > "$T/scan-b"; run; expect 0 "$A" "only 5 h old"
run MIN_RELEASE_AGE_HOURS=0; expect 0 "$B" "updated to"

start "scan time in the future is refused"; date -u -d "2 days" +%FT%TZ > "$T/scan-b"; run; expect 1 "$A" "in the future"

start "failed image is rolled back"; echo "$B" > "$T/bad"; run; expect 1 "$A" "rolled back to $A, which works"
run; expect 0 "$A" "failed here before"

start "outage during the update does not blame the image"
printf '%s\n%s\n' "$A" "$B" > "$T/bad"; run FORCE=1; expect 1 "$A" "does not reach Tor either"
: > "$T/bad"; run; expect 0 "$B" "updated to"

start "refused deployment is rolled back"; echo "$B" > "$T/noup"; run; expect 1 "$A" "could not be deployed"

start "failed pull changes nothing"; touch "$T/nopull"; run; expect 1 "$A" "cannot pull"
claim "compose was not called" absent '^compose' "$T/calls"

start "killed after the switch: next run finishes"; touch "$T/kill"; run
claim "leaves an unfinished marker" test -s "$T/state/pending-torproxy"
run; expect 0 "$B" "cut short before its checks"

start "killed after the switch to a bad image: next run rolls back"; touch "$T/kill"; echo "$B" > "$T/bad"; run
run; expect 1 "$A" "rolled back to $A, which works"

start "torn compose file is restored"; run; cp "$T/compose.yaml.previous" "$T/saved"
echo "1 $B $A" > "$T/state/pending-torproxy"; head -c 20 "$T/saved" > "$T/compose.yaml"; echo "$img@$A" > "$T/running"
run; expect 0 "$A" "restoring the saved copy"

start "image left by hand is not reinstalled"; run
sed -i "s/$B/$A/" "$T/compose.yaml"; echo "$img@$A" > "$T/running"; run; expect 0 "$A" "moved back to"

start "stale pipeline warns"; echo "$A" > "$T/tag"; ago "40 days" > "$T/scan-a"; run; expect 0 "$A" "40 days ago"
ago "1 day" > "$T/scan-a"; run
claim "a fresh scan of the same digest clears it" test "$(cut -d' ' -f1 "$T/state/deployed-torproxy")" -gt "$(date -d '2 days ago' +%s)"

start "two references are refused"; printf '  other:\n    image: %s@%s\n' "$img" "$C" >> "$T/compose.yaml"; run
claim "$name" grep -q "exactly one" <<<"$out"

start "settings are data, not code"; printf 'STACK_NAME=$(touch %s/pwned)\nPATH=/nowhere\n' "$T" >> "$T/conf"; run; expect 0 "$B" "ignoring unknown setting PATH"
claim "nothing was executed" test ! -e "$T/pwned"

start "a second run at the same time does nothing"
exec 8>"$T/state/lock-torproxy"; flock 8; run; expect 0 "$A" "another run is in progress"; exec 8>&-

if (( failed )); then echo "test-updater.sh: $failed failed"; exit 1; fi
echo "test-updater.sh: all passed"
