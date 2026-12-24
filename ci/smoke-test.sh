#!/usr/bin/env bash
# Smoke test for the torproxy image, run with the same hardening as compose.yaml.
#
#   ci/smoke-test.sh IMAGE
#
#   REQUIRE_TOR=1     also require a live Tor bootstrap: the healthcheck must
#                     pass and check.torproject.org must report IsTor through
#                     the published SOCKS5 port (CI sets this)
#   TOR_TIMEOUT=300   seconds to wait for the bootstrap
#   HOST_ATTEMPTS=3   tries for the host-side IsTor check, each on a new circuit
set -euo pipefail
# Pipelines here never end in a reader that can exit early (head, grep -q):
# under pipefail the writer's SIGPIPE (status 141) would fail the pipeline,
# depending only on timing. Use sed -n 1p, or capture output and match it.

image=${1:?usage: smoke-test.sh IMAGE}
require_tor=${REQUIRE_TOR:-0}
tor_timeout=${TOR_TIMEOUT:-300}

suffix="$$-$RANDOM"
main="torproxy-smoke-$suffix"
bridge="torproxy-smoke-br-$suffix"
vol="torproxy-smoke-$suffix"
helper=""
tmp=$(mktemp -d)
failures=0

cleanup() {
  docker rm -fv "$main" "$bridge" $helper >/dev/null 2>&1 || true
  docker volume rm "$vol" "$vol-br" "$vol-cfg" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; failures=$((failures + 1)); }
# Same limits as compose.yaml and the Portainer stack, so CI proves Arti
# bootstraps inside them.
hardened=(--read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 128
  --memory 512m --memory-swap 512m --cpus 2 --oom-score-adj 500)

# Wait until Arti answers a SOCKS5 greeting, for up to a minute and as long as
# the container runs. Sets port, and greeting to the answer.
wait_socks() { # CONTAINER
  local end=$((SECONDS + 60))
  greeting="no answer"
  while (( SECONDS < end )) && [[ "$(docker inspect "$1" --format '{{.State.Status}}')" == running ]]; do
    port=$(docker port "$1" 9050/tcp | sed -n '1s/.*://p')
    if greeting=$(python3 - "$port" 2>/dev/null <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 5)
s.sendall(b"\x05\x01\x00")          # SOCKS5, one method: no authentication
answer = s.recv(2)                 # empty if only Docker's own proxy is there
print(answer.hex() or sys.exit(1))
PY
    ); then return 0; fi
    greeting="no answer"
    sleep 0.5
  done
  return 1
}

# A crash soon after that is one too, so it has to run for at least 5 seconds.
stays_up() { # CONTAINER WHEN-IT-WAS-STARTED
  while [[ "$(docker inspect "$1" --format '{{.State.Status}}')" == running ]]; do
    (( SECONDS <= $2 + 5 )) || return 0
    sleep 0.5
  done
  return 1
}

# --- image metadata -----------------------------------------------------------
user=$(docker image inspect "$image" --format '{{.Config.User}}')
if [[ "$user" == "65532:65532" ]]; then pass "image user is 65532:65532"; else fail "image user is '$user'"; fi

stopsig=$(docker image inspect "$image" --format '{{.Config.StopSignal}}')
if [[ "$stopsig" == "SIGINT" ]]; then pass "stop signal is SIGINT"; else fail "stop signal is '$stopsig'"; fi

if docker run --rm --entrypoint /bin/sh "$image" -c true >/dev/null 2>&1; then
  fail "image contains a working /bin/sh"
else
  pass "no shell in the image"
fi

label=$(docker image inspect "$image" --format '{{index .Config.Labels "dev.torproxy.arti.version"}}')
ver=$(docker run --rm --entrypoint /usr/bin/arti "$image" --version 2>/dev/null | sed -n 's/^Arti //p' | sed -n 1p || true)
if [[ -n "$label" && "$ver" == "$label" ]]; then pass "arti $ver matches the image label"; else fail "arti '$ver' does not match label '$label'"; fi

# --- hardened start -----------------------------------------------------------
started=$SECONDS
if ! docker run -d --name "$main" "${hardened[@]}" -v "$vol:/var/lib/arti" -p 127.0.0.1::9050 "$image" >/dev/null; then
  fail "container did not start"
  exit 1
fi
if wait_socks "$main"; then
  pass "runs with a read-only rootfs, no capabilities, no-new-privileges and a 512m limit"
else
  fail "container is '$(docker inspect "$main" --format '{{.State.Status}}')' and does not answer on 9050"
  docker logs --tail 30 "$main" || true
  exit 1
fi
if [[ "$greeting" == 0500 ]]; then pass "SOCKS5 handshake on 9050"; else fail "SOCKS5 handshake returned '$greeting'"; fi

# Not only /bin/sh: nothing that could run a script or install a package.
tools=$(docker export "$main" | tar -t | sed -nE '\#(^|/)s?bin/(sh|ash|bash|dash|zsh|busybox|apk)$#p')
if [[ -z "$tools" ]]; then pass "no shell, busybox or apk among the files"; else fail "image contains ${tools//$'\n'/ }"; fi

quota=$(docker logs "$main" 2>&1 | sed -n 's/.*Memory quota tracking initialised \(max=[^ ]*\).*/\1/p' | sed -n 1p || true)
if [[ "$quota" == "max=256" ]]; then pass "Arti memory quota max=256 MiB"; else fail "Arti memory quota is '${quota:-not logged}', expected max=256 MiB"; fi

puser=$(docker top "$main" -o pid,user,args 2>/dev/null | awk 'NR > 1 && $3 ~ /arti$/ {print $2}' | sed -n 1p || true)
if [[ "$puser" == 65532 ]]; then pass "arti runs as UID 65532"; else fail "arti runs as '$puser'"; fi

# --- live Tor -----------------------------------------------------------------
if [[ "$require_tor" == 1 ]]; then
  deadline=$((SECONDS + tor_timeout)); hc=""
  until hc=$(docker exec "$main" /usr/bin/healthcheck 2>&1); do
    if (( SECONDS >= deadline )); then break; fi
    sleep 10
  done
  if [[ "$hc" == healthy:* ]]; then
    pass "Tor bootstrap and in-container healthcheck ($hc, ${SECONDS}s)"
    # One bad exit or a dropped circuit is not an image defect, so the host
    # client gets up to HOST_ATTEMPTS tries. Each try uses a new SOCKS username:
    # Arti isolates streams by credentials, so every attempt builds a fresh
    # circuit (and usually a different exit). A broken image fails all of them.
    attempts=${HOST_ATTEMPTS:-3}; istor=""; tries=0
    for ((i = 1; i <= attempts; i++)); do
      tries=$i
      body=$(curl -sS --max-time 60 -x "socks5h://smoke-$suffix-$i:x@127.0.0.1:$port" \
        https://check.torproject.org/api/ip 2>"$tmp/curl.err") || true
      istor=$(jq -r '.IsTor' <<<"$body" 2>/dev/null || true)
      if [[ "$istor" == true ]]; then break; fi
      echo "      attempt $i/$attempts failed: $(tr '\n' ' ' < "$tmp/curl.err" | cut -c1-200) ${body:0:200}"
      if (( i < attempts )); then sleep 5; fi
    done
    if [[ "$istor" == true ]]; then
      pass "host client via socks5h reports IsTor=true (attempt $tries/$attempts)"
    else
      fail "host client via socks5h: IsTor='$istor' after $attempts isolated attempts"
    fi
  else
    fail "no Tor connectivity within ${tor_timeout}s: $hc"
    docker logs --tail 30 "$main" || true
  fi
else
  echo "SKIP  live Tor bootstrap (set REQUIRE_TOR=1)"
fi

# --- shutdown and restart -----------------------------------------------------
if stays_up "$main" "$started"; then pass "keeps running"; else fail "stopped by itself"; docker logs --tail 30 "$main" || true; fi
t0=$(date +%s%N)
docker stop -t 10 "$main" >/dev/null
ms=$(( ($(date +%s%N) - t0) / 1000000 ))
code=$(docker inspect "$main" --format '{{.State.ExitCode}}')
if [[ "$code" == 0 && "$ms" -lt 5000 ]]; then pass "clean stop in ${ms} ms (exit 0)"; else fail "stop took ${ms} ms, exit $code"; fi

started=$SECONDS
docker start "$main" >/dev/null
if wait_socks "$main" && stays_up "$main" "$started"; then
  pass "restarts on the existing data volume"
else
  fail "restart on the existing data volume"; docker logs --tail 20 "$main" || true
fi
docker stop -t 10 "$main" >/dev/null

# --- bridges -------------------------------------------------------------------
variant=$(docker image inspect "$image" --format '{{index .Config.Labels "dev.torproxy.variant"}}')
case $variant in
  bridges) ;;
  default)
    if docker run --rm --entrypoint /usr/bin/lyrebird "$image" -version >/dev/null 2>&1; then
      fail "default variant contains /usr/bin/lyrebird"
    else
      pass "default variant has no lyrebird"
    fi
    echo
    if (( failures )); then echo "smoke test: $failures check(s) failed"; exit 1; fi
    echo "smoke test: all checks passed (default variant)"
    exit 0
    ;;
  *) fail "unknown image variant label '$variant'"; exit 1 ;;
esac

# Bridges variant: arti launches lyrebird. TEST-NET addresses: nothing
# connects; this only proves the PT launch path.
cat > "$tmp/bridges.toml" <<'EOF'
[bridges]
enabled = true
bridges = [
  "obfs4 192.0.2.10:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=ssH+9rP8dG2NLDN2XuFw63hIO/9MNNinLmxQDpVa+7kTOa9/m+tGWT1SmSYpQ9uTBGa6Hw iat-mode=0",
]

[[bridges.transports]]
protocols = ["obfs4", "webtunnel"]
path = "/usr/bin/lyrebird"
run_on_startup = false
EOF
chmod 0644 "$tmp/bridges.toml"
# Arti only trusts config files owned by root or by its own user (65532); a
# file created with sudoedit on the host is root-owned. A file made by this
# script belongs to whoever runs it (UID 1001 on GitHub runners), so stream it
# into a volume as a tar archive with owner 0:0. docker cp -a applies the
# ownership (the image maps it to its user, 65532), no sudo needed.
docker volume create "$vol-cfg" >/dev/null
helper=$(docker create -v "$vol-cfg:/cfg" "$image")
tar --owner=0 --group=0 --numeric-owner -C "$tmp" -cf - bridges.toml | docker cp -a - "$helper:/cfg/"
docker rm -v "$helper" >/dev/null
launched=0
if ! docker run -d --name "$bridge" "${hardened[@]}" -v "$vol-br:/var/lib/arti" \
  -v "$vol-cfg:/etc/arti/arti.d:ro" "$image" >/dev/null; then
  echo "bridge test container did not start"
fi
for _ in $(seq 1 30); do
  logs=$(docker logs "$bridge" 2>&1 || true)
  if [[ "$logs" == *'Successfully launched PT'* ]]; then launched=1; break; fi
  [[ "$(docker inspect "$bridge" --format '{{.State.Status}}' 2>/dev/null)" == running ]] || break
  sleep 1
done
procs=$(docker top "$bridge" -o pid,user,args 2>/dev/null || true)
if (( launched )) && [[ "$procs" == *'/usr/bin/lyrebird'* ]]; then
  pass "bridges config starts lyrebird as a managed transport"
else
  fail "lyrebird not started for bridges"; docker logs --tail 20 "$bridge" || true
fi

echo
if (( failures )); then echo "smoke test: $failures check(s) failed"; exit 1; fi
echo "smoke test: all checks passed (bridges variant)"
