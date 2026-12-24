#!/usr/bin/env bash
# Test deploy/pi-updater/install.sh, with the updater it installs, against a
# real Docker daemon and registry. Stand-ins: the image (a small program that
# listens on port 9050 and keeps a random token where Tor keeps its guards),
# the signature check, cosign, curl and systemctl.
#
#   sudo env "PATH=$PATH" THROWAWAY_DOCKER=1 ci/test-installer.sh [ERE]
#
# With ERE, runs only the cases whose name matches it. Every container, network
# and volume of the Docker daemon is REMOVED before each case: run this in CI or
# against a daemon that is there for it, never on a host that runs anything.
#   REGISTRY_IMAGE  image of a container registry (default: the workflow's)
#   GO_IMAGE        image to compile the stand-in with (default: the host's go)
set -euo pipefail
cd "$(dirname "$0")/.."
only=${1:-.}
[[ "${THROWAWAY_DOCKER:-}" == 1 ]] || { echo "test-installer.sh: read its first lines, then set THROWAWAY_DOCKER=1" >&2; exit 2; }
[[ $EUID == 0 ]] || { echo "test-installer.sh: needs root" >&2; exit 2; }
registry=${REGISTRY_IMAGE:-$(sed -n 's/^  REGISTRY_IMAGE: //p' .github/workflows/build.yml)}
img=localhost:5000/benheise/torproxy-hardened
lan=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
vpn=10.8.0.1
top=$(mktemp -d)
REAL_DOCKER=$(command -v docker)
export top REAL_DOCKER

remove_all() { # every container but the registry, every network and every volume
  local id
  for id in $(docker ps -aq --filter "name=^torproxy|^other$|^tor$"); do docker rm -f "$id"; done
  for id in $(docker network ls -q --filter type=custom); do docker network rm "$id"; done
  for id in $(docker volume ls -q); do docker volume rm "$id"; done
}
finish() {
  remove_all >/dev/null 2>&1 || true
  docker rm -fv registry >/dev/null 2>&1 || true
  ip addr del "$vpn/32" dev lo 2>/dev/null || true
  rm -rf "$top"
}
trap finish EXIT

# --- the image, in three versions: A runs, B is published, BAD never reaches Tor
mkdir -p "$top/image/state" "$top/bin"
cat > "$top/image/main.go" <<'GO'
package main

import (
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	if strings.HasSuffix(os.Args[0], "healthcheck") {
		if os.Getenv("VERSION") == "bad" {
			os.Exit(1)
		}
		return
	}
	const guards = "/var/lib/arti/guards"
	if _, err := os.Stat(guards); err != nil {
		if err := os.WriteFile(guards, []byte(rand.Text()), 0o600); err != nil {
			panic(err)
		}
	}
	token, _ := os.ReadFile(guards)
	fmt.Println("guards", string(token))
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGUSR1)
	go func() {
		if <-signals == syscall.SIGUSR1 { // told to be slow to stop
			<-signals
			time.Sleep(3 * time.Second)
		}
		os.Exit(0)
	}()
	l, err := net.Listen("tcp", ":9050")
	if err != nil {
		panic(err)
	}
	for {
		if c, err := l.Accept(); err == nil {
			c.Close()
		}
	}
}
GO
if [[ -n "${GO_IMAGE:-}" ]]; then
  docker run --rm -v "$top/image:/src" -w /src -e CGO_ENABLED=0 --entrypoint go "$GO_IMAGE" build -o standin main.go
else
  (cd "$top/image" && CGO_ENABLED=0 go build -o standin main.go)
fi
cat > "$top/image/Dockerfile" <<'EOD'
FROM scratch
COPY standin /usr/bin/arti
COPY standin /usr/bin/healthcheck
COPY --chown=65532:65532 state /var/lib/arti
ARG VERSION
ENV VERSION=$VERSION
LABEL dev.torproxy.variant=default
USER 65532
ENTRYPOINT ["/usr/bin/arti"]
EOD
remove_all >/dev/null 2>&1 || true
docker run -d --name registry -p 127.0.0.1:5000:5000 "$registry" >/dev/null
for _ in {1..100}; do curl -fsS http://localhost:5000/v2/ >/dev/null 2>&1 && break; sleep 0.1; done
publish() { # VERSION: move the tag, in the registry (the host may have removed the image)
  local tags=http://localhost:5000/v2/${img#*/}/manifests
  curl -fsS -H "Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json" -o "$top/manifest" "$tags/$1" \
    && curl -fsS -X PUT -H "Content-Type: $(jq -r .mediaType "$top/manifest")" --data-binary "@$top/manifest" "$tags/latest"
}
for v in a b bad; do
  docker build -q --provenance=false --build-arg "VERSION=$v" -t "$img:$v" "$top/image" >/dev/null
  docker push -q "$img:$v" >/dev/null
  declare "$v=$(docker buildx imagetools inspect "$img:$v" --format '{{json .Manifest}}' | jq -r .digest)"
done
# shellcheck disable=SC2154  # set by "declare" above
A=$a B=$b
export A
ip addr add "$vpn/32" dev lo 2>/dev/null || true   # a second address, such as a VPN's

# --- the other stand-ins
cat > "$top/bin/docker" <<'STUB'
#!/usr/bin/env bash
[[ "$*" != "$(cat "$top/fail" 2>/dev/null)" ]] || { echo "stub docker: failed as told: $*" >&2; exit 1; }
exec "$REAL_DOCKER" "$@"
STUB
cat > "$top/bin/verify" <<'STUB'
#!/usr/bin/env bash
[[ ! -e "$top/unsigned" ]] || { echo "  FAIL  cosign signature: no signatures found"; exit 1; }
mkdir -p "$2"   # A was scanned before the others
if [[ "$1" == *"$A" ]]; then date -u -d "10 days ago" +%FT%TZ; else date -u -d "3 days ago" +%FT%TZ; fi > "$2/scans-amd64.txt"
STUB
cat > "$top/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$top/systemctl"
[[ "$*" != "is-active -q torproxy-lan-firewall.service" || -e "$top/firewall-is-active" ]]
STUB
cat > "$top/bin/curl" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$top/curl"
while [[ $# -gt 1 ]]; do [[ "$1" != -o ]] || echo "not cosign" > "$2"; shift; done
STUB
cat > "$top/bin/cosign" <<'STUB'
#!/usr/bin/env bash
echo "GitVersion:    v$(cat "$top/cosign-version").1.6"
STUB
chmod +x "$top/bin/"*

# --- the installer: a copy whose fixed paths and image point here
cp -R "$PWD" "$top/src"
installer=$top/src/deploy/pi-updater/install.sh
root=$top/root conf=$top/root/updater.env file=$top/stacks/torproxy/compose.yaml dotenv=$top/stacks/torproxy/.env
sed -i -e "s|^CONF=.*|CONF=$conf|; s|^UPDATER=.*|UPDATER=$root/sbin/torproxy-update.sh|; s|^LIB=.*|LIB=$root/lib|; s|^UNITS=.*|UNITS=$root/units|" \
  -e "s|^FIREWALL=.*|FIREWALL=$root/sbin/torproxy-lan-firewall.sh|; s|\[ -d /run/systemd/system \]|[ -d $root/units ]|" "$installer"
sed -i "s|ghcr.io/benheise/torproxy-hardened|$img|" "$installer" "$top/src/deploy/stack.yml" "$top/src/deploy/pi-updater/torproxy-updater.env.example"

failed=0 name=""
start() { # NAME: an empty host, B is published. False if the case is not wanted, and only then.
  name=$1
  [[ "$name" =~ $only ]] || return 1
  remove_all >/dev/null 2>&1 || true
  rm -rf "$root" "$top/stacks" "$top/other" "$top/firewall-is-active" "$top/systemctl" "$top/curl" "$top/fail" "$top/unsigned" \
    && mkdir -p "$root"/{sbin,units,state} "$top/other" && echo 3 > "$top/cosign-version" && publish b \
    || { echo "test-installer.sh: could not prepare the case \"$name\"" >&2; exit 1; }
}
environment=("PATH=$top/bin:$PATH" "CONFIG=$conf" "STATE_DIR=$root/state" "VERIFY_SCRIPT=$top/bin/verify" "TMPDIR=$top")
run() { # [OPTION...]: sets rc and out
  rc=0
  out=$(env "${environment[@]}" HEALTH_TIMEOUT=3 setsid -w bash "$installer" --dir "$top/stacks/torproxy" "$@" 2>&1 </dev/null) || rc=$?
}
at_terminal() { # [OPTION...]: the same at a terminal where nobody types
  rm -f "$top/other/keys"; mkfifo "$top/other/keys"; rc=0
  out=$(env "${environment[@]}" HEALTH_TIMEOUT=3 timeout 60 script -qec "bash $installer --dir $top/stacks/torproxy $*" /dev/null 2>&1 <>"$top/other/keys") || rc=$?
}
launch() { # [HEALTH_TIMEOUT]: "run --yes" in the background, as the process group $pid. (The shell would make it ignore SIGINT.)
  env --default-signal=INT,TERM,HUP "${environment[@]}" "HEALTH_TIMEOUT=${1:-60}" setsid bash "$installer" --yes --dir "$top/stacks/torproxy" > "$top/other/out" 2>&1 & pid=$!
}
landed() { rc=0; wait "$pid" || rc=$?; out=$(cat "$top/other/out"); }
poll() { local _; for _ in {1..600}; do ! "$@" || return 0; sleep 0.05; done; echo "FAIL  waited in vain for: $*"; failed=$((failed + 1)); }
said() { grep -q "$1" "$top/other/out"; }
sent() { grep -qx "$1" <<<"$(docker events --since "$since" --until "$(date +%s.%N)" --filter container=torproxy --filter event=kill --format '{{.Actor.Attributes.signal}}')"; }   # SIGNAL-NUMBER
by_hand() { # [OPTION...]: a container on A, started without compose
  docker run -d --name torproxy --restart unless-stopped "$@" "$img@$A" >/dev/null
  guards=$(guards_now)
}
stack() { # FILE [SED-SCRIPT]: deploy/stack.yml on A
  mkdir -p "$(dirname "$1")"
  sed "s|REPLACE_WITH_DIGEST|$A|; ${2:-}" "$top/src/deploy/stack.yml" > "$1"
}
portainer() { # [SED-SCRIPT]: a stack whose compose file is not on this host
  stack "$top/other/portainer/docker-compose.yml" "${1:-}"
  docker compose -p torproxy -f "$top/other/portainer/docker-compose.yml" up -d >/dev/null 2>&1
  rm -r "$top/other/portainer"
  guards=$(guards_now)
}
guards_now() { # the token, which the container prints when it starts
  local t
  for _ in {1..50}; do t=$(docker logs torproxy 2>&1 | sed -n 's/^guards //p' | tail -n 1); [[ -z "$t" ]] || break; sleep 0.1; done
  echo "$t"
}
claim() { # DESCRIPTION COMMAND...
  local what=$1; shift
  if "$@"; then echo "ok      $what"; else failed=$((failed + 1)); printf "FAIL    %s\n%s\n" "$what" "$out"; fi
}
expect() { # RC DIGEST TEXT: the exit code, what torproxy runs now, and what was said
  local runs
  runs=$(docker container inspect "${container:-torproxy}" 2>/dev/null | jq -r '.[0] | select(.State.Running) | .Config.Image' || true)
  if [[ "$rc" == "$1" && "${runs#*@}" == "$2" && "$out" == *"$3"* ]]; then echo "ok    $name"; else
    failed=$((failed + 1)); printf 'FAIL  %s: rc %s (want %s), runs %s (want %s), looked for "%s" in:\n%s\n' "$name" "$rc" "$1" "$runs" "$2" "$3" "$out"
  fi
}
same_guards() { [[ -n "$guards" && "$(guards_now)" == "$guards" ]]; }
published() { # what port 9050 of the container is published on
  docker container inspect torproxy | jq -r '[.[0].HostConfig.PortBindings["9050/tcp"][] | .HostIp + ":" + .HostPort] | sort | join(" ")'
}
bridge() { docker network inspect -f '{{index .Options "com.docker.network.bridge.name"}}' torproxy; }
removed_there() { # the old manager removes its stack; then the commands that "run" ended with
  docker rm -f torproxy other >/dev/null 2>&1; docker network rm torproxy >/dev/null
  bash -e <<<"$(sed -n '/^  The stack .* is still listed/,$ s/^    sudo \(docker [^(]*\).*/\1/p' <<<"$out")" >/dev/null 2>&1
}
lacks() { ! grep -q "$@"; }
gone() { ! docker container inspect "$1" >/dev/null 2>&1; }
state=(-p 127.0.0.1:9050:9050 -v arti-data:/var/lib/arti)   # "docker run" as in README.md

if start "new stack"; then
  run --yes; expect 0 "$B" "Done."
  claim "on loopback only" test "$(published)" = 127.0.0.1:9050
  claim "with settings that only root can read" test "$(stat -c %a "$conf" "$dotenv" | sort -u)" = 600
  claim "turns the timer on" grep -qx "enable torproxy-update.timer" "$top/systemctl"
  before=$(cat "$conf" "$file" "$dotenv"; docker container inspect -f '{{.Id}}' torproxy); run --yes; expect 0 "$B" "Done."
  claim "a second run changes nothing" test "$before" = "$(cat "$conf" "$file" "$dotenv"; docker container inspect -f '{{.Id}}' torproxy)"
  claim "leaves no temporary files" test -z "$(find "$top" -mindepth 1 -maxdepth 1 -name 'tmp.*')"
fi
if start "an image that the checks refuse is not installed"; then
  touch "$top/unsigned"; run --yes; expect 1 "" "the image was not accepted"; claim "and leaves no compose file" test ! -e "$file"
  portainer; run --yes; expect 1 "$A" "The running container was not touched"
fi
if start "options reach the settings"; then
  run --yes --mode notify --soak-hours 72 --notify https://ntfy.example/x --ping https://ping.example/y --no-timer; expect 0 "$B" "Done."
  claim "all of them" test "$(grep -cxE 'MODE=notify|MIN_RELEASE_AGE_HOURS=72|NOTIFY_URL=https://ntfy.example/x|PING_URL=https://ping.example/y' "$conf")" = 4
  claim "no timer" lacks enable <(cat "$top/systemctl" 2>/dev/null)
  claim "sends a test notification" grep -q "installed on" "$top/curl"; claim "without the URL in the list of processes" lacks ntfy.example "$top/curl"
  printf '  MODE=update\n' >> "$conf"; run --yes --mode notify; claim "also over an indented line" test "$(grep -c 'MODE=' "$conf")$(tail -n 1 "$conf")" = 2MODE=notify
fi
if start "on the LAN only with the allow-list"; then
  run --yes --lan-ip "$lan"; expect 1 "" "without the allow-list"
  claim "writes no compose file" test ! -e "$file"
  touch "$top/firewall-is-active"; run --yes --lan-ip "$lan"; expect 0 "$B" "Done."
  claim "published there" test "$(published)" = "$(printf '%s:9050\n' 127.0.0.1 "$lan" | sort | paste -sd' ')"
fi
if start "cosign that is not the pinned one is not installed"; then echo 2 > "$top/cosign-version"; run --yes; expect 1 "" "SHA-256 differs"; fi

if start "docker run as in README.md is replaced"; then
  by_hand "${state[@]}"; run --yes; expect 0 "$B" "Done."
  claim "with its guards" same_guards
  claim "the old container is gone" gone torproxy-replaced
fi
if start "docker run with an anonymous volume keeps its guards"; then by_hand -p 127.0.0.1:9050:9050 -v /var/lib/arti; run --yes; expect 0 "$B" "Done."; claim "the same guards" same_guards; fi
if start "docker run with a folder for its state keeps its guards"; then
  install -d -o 65532 -g 65532 "$top/other/state"; by_hand -p 127.0.0.1:9050:9050 -v "$top/other/state:/var/lib/arti"; run --yes; expect 0 "$B" "Done."
  claim "the same guards" same_guards
fi
if start "a stack from Portainer is moved"; then
  portainer; run --yes; expect 0 "$B" "Done."; claim "with its guards" same_guards; claim "with a network of its own" lacks 'external: true' "$file"
  claim "it can be removed there, and started again as told" removed_there; expect 0 "$B" ""; claim "with the same guards" same_guards
fi
if start "a LAN port is kept, on one address"; then by_hand -p 9050:9050 -v arti-data:/var/lib/arti; run --yes; expect 0 "$B" "Done."; claim "the LAN address" grep -qx "TORPROXY_LAN_IP=$lan" "$dotenv"; fi
fixed_bridge='s|^    # driver_opts:|    driver_opts:|; s|^    #   com.docker.network.bridge.name|      com.docker.network.bridge.name|'
if start "a fixed bridge name is kept"; then # deploy/lan-firewall's BRIDGE rules match it
  portainer "$fixed_bridge"; run --yes; expect 0 "$B" "Done."; claim "the same bridge" test "$(bridge)" = br-torproxy; claim "which the file names" grep -qE '^ +com.docker.network.bridge.name: br-torproxy$' "$file"
  claim "after a removal there" removed_there; claim "still" test "$(bridge)" = br-torproxy
fi
if start "also while another container uses that network"; then
  portainer "$fixed_bridge"; docker run -d --name other --network torproxy "$img@$A" >/dev/null; run --yes; expect 0 "$B" "Done."
  claim "the same bridge" test "$(bridge)" = br-torproxy
fi
subnet() { docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' torproxy; }
own_subnet='s|^    name: torproxy$|&\n    ipam: {config: [{subnet: 172.31.7.0/24}]}|' other_key='s|^      - torproxy$|      - tor|; /^networks:/,$ s|^  torproxy:$|  tor:|'
for was in "that another container uses" "under another key in the compose text"; do
  if start "a network with a subnet of its own, $was"; then
    if [[ "$was" == under* ]]; then portainer "$own_subnet; $other_key"; else portainer "$own_subnet"; docker run -d --name other --network torproxy "$img@$A" >/dev/null; fi
    run --yes; expect 0 "$B" "Done."; claim "keeps it" test "$(subnet)" = 172.31.7.0/24
    claim "after a removal there" removed_there; expect 0 "$B" ""; claim "too" test "$(subnet)" = 172.31.7.0/24
  fi
done
own_volume='/^volumes:/,$ s|^  arti-data:$|&\n    labels: {of: mine}|'
if start "a volume with settings of its own is kept, without a question that waits unseen"; then
  portainer "$own_volume"; at_terminal --yes; expect 0 "$B" "Done."; claim "with its guards" same_guards
fi

# What would be lost or opened needs a yes, which --yes is not.
if start "an extra environment variable is not dropped"; then by_hand "${state[@]}" -e RUST_LOG=debug; run --yes; expect 1 "$A" "environment variable RUST_LOG"; fi
if start "bridges are not dropped"; then by_hand "${state[@]}" -v "$top/other:/etc/arti/arti.d:ro"; run --yes; expect 1 "$A" "its own Arti configuration"; fi
if start "another published port is not dropped"; then by_hand "${state[@]}" -p 127.0.0.1:9150:9050; run --yes; expect 1 "$A" "published port 127.0.0.1:9150"; fi
if start "a second address is not dropped"; then by_hand "${state[@]}" -p "$lan:9050:9050" -p "$vpn:9050:9050"; run --yes; expect 1 "$A" "$vpn: port 9050 is kept on one LAN address only"; fi
if start "from a VPN address to the whole LAN needs the allow-list"; then by_hand "${state[@]}" -p "$vpn:9050:9050"; run --yes --lan-ip "$lan"; expect 1 "$A" "without the allow-list"; fi
if start "another service in the stack is not dropped"; then
  portainer; docker run -d --name other --label com.docker.compose.project=torproxy "$img@$A" >/dev/null; run --yes; expect 1 "$A" 'also runs: other'
fi
if start "a question needs an answer"; then
  by_hand "${state[@]}"; run; expect 1 "$A" "there is no terminal"
  rc=0; out=$(env "${environment[@]}" script -qec "bash $installer --dir $top/stacks/torproxy" /dev/null </dev/null 2>&1) || rc=$?; expect 1 "$A" "no answer given"
fi

# From the moment the old proxy stops, every way out puts it back.
if start "an image that never works: docker run"; then
  publish bad; by_hand "${state[@]}"; run --yes; expect 1 "$A" "putting the previous container back"
  claim "with its guards" same_guards; claim "under its own name" gone torproxy-replaced
fi
# The ports of a stack, in the ways that people write them.
every='s|- "127.0.0.1:9050:9050"|- "9050:9050"|' two="s|- \"127.0.0.1:9050:9050\"|&\n      - \"$lan:9050:9050\"|"
if start "an image that never works: a stack from Portainer, on every address"; then
  publish bad; portainer "$every"; ports=$(published); run --yes; expect 1 "$A" "putting the previous image back"
  claim "with its guards" same_guards; claim "and its ports" test "$(published)" = "$ports"
fi
if start "an image that never works: a stack on the LAN that was not to stay there"; then
  publish bad; portainer "$two"; ports=$(published); run --yes --lan-ip none; expect 1 "$A" "putting the previous image back"
  claim "with its ports" test "$(published)" = "$ports"
fi
if start "an image that never works: a new stack"; then publish bad; run --yes; expect 1 "" "did not reach the Tor network"; claim "keeps the file for a look" test -e "$file.failed" -a ! -e "$file"; fi
for was in "docker run" Portainer; do
  old_proxy() { if [[ "$was" == Portainer ]]; then portainer; else by_hand "${state[@]}"; fi; }
  for signal in INT TERM HUP; do
    if start "cut short by SIG$signal while it waits: $was"; then
      publish bad; old_proxy; launch; poll said "waiting for it"; kill "-$signal" -- "-$pid"; landed
      expect "$((128 + $(kill -l "$signal")))" "$A" "putting the previous"; claim "with its guards" same_guards
    fi
  done
  if start "Ctrl-C again and again: $was"; then
    publish bad; old_proxy; launch; poll said "waiting for it"; while kill -INT -- "-$pid" 2>/dev/null; do sleep 0.05; done; landed
    expect 130 "$A" "putting the previous"; claim "with its guards" same_guards
  fi
  if start "cut short while Docker is still stopping the old container: $was"; then
    old_proxy; docker kill -s USR1 torproxy >/dev/null; since=$(date +%s.%N); launch; poll sent 15; kill -INT -- "-$pid"; landed
    expect 130 "$A" "putting the previous"; sleep 3; expect 130 "$A" ""; claim "and no other container is left" test "$(docker ps -a --format '{{.Names}}' | grep -vx registry)" = torproxy
  fi
  if start "Ctrl-C while the old proxy is being put back: $was"; then
    publish bad; old_proxy; launch 2; poll said "putting the previous"; while kill -INT -- "-$pid" 2>/dev/null; do sleep 0.03; done; landed
    expect 1 "$A" "putting the previous"; claim "with its guards" same_guards
  fi
done
if start "Compose does not get to the old container"; then
  portainer; id=$(docker container inspect -f '{{.Id}}' torproxy); echo "compose -p torproxy -f $file up -d" > "$top/fail"; run --yes; expect 1 "$A" "putting the previous image back"
  claim "it is not replaced" test "$(docker container inspect -f '{{.Id}}' torproxy)" = "$id"
fi
if start "an image that never works: docker run on the network of a stack that is gone"; then
  portainer; docker rm -f torproxy >/dev/null; publish bad; by_hand "${state[@]}" --network torproxy; run --yes; expect 1 "$A" "putting the previous container back"
fi
if start "a command that fails halfway"; then echo "rename torproxy torproxy-replaced" > "$top/fail"; by_hand "${state[@]}"; run --yes; expect 1 "$A" "putting the previous container back"; fi

# Trouble that can be seen before the old proxy stops.
if start "a container that stopping would delete is refused"; then docker run -d --rm --name torproxy "${state[@]}" "$img@$A" >/dev/null; run --yes; expect 1 "$A" "started with --rm"; fi
if start "a port that something else uses is refused"; then
  by_hand "${state[@]}"; touch "$top/firewall-is-active"
  python3 -c 'import socket, sys, time; s = socket.create_server((sys.argv[1], 9050)); print("up", flush=True); time.sleep(60)' "$lan" > "$top/other/up" & pid=$!
  for _ in {1..100}; do [[ ! -s "$top/other/up" ]] || break; sleep 0.1; done
  run --yes --lan-ip "$lan"; kill "$pid"; wait "$pid" 2>/dev/null || true; expect 1 "$A" "port 9050 is already in use on $lan"
fi
if start "a container left by an earlier run is refused"; then by_hand "${state[@]}"; docker create --name torproxy-replaced "$img@$A" >/dev/null; run --yes; expect 1 "$A" "left from an earlier run"; claim "before it writes files" test ! -e "$file"; fi
if start "a file that is not the container's is refused"; then stack "$file"; by_hand "${state[@]}"; run --yes; expect 1 "$A" "does not come from it"; fi

if start "a network called torproxy that was made by hand is joined"; then
  net=$(docker network create torproxy); publish bad; by_hand "${state[@]}" --network torproxy; run --yes; expect 1 "$A" "putting the previous container back"
  publish b; rm -f "$file.failed"; run --yes; expect 0 "$B" "Done."; claim "and left alone" test "$(docker network inspect -f '{{.Id}}' torproxy)" = "$net"
fi
settings() { printf 'IMAGE=%s\nCONTAINER=%s\nCOMPOSE_FILE=%s\nCOMPOSE_PROJECT=%s\n' "$img" "$@" > "$conf"; }
if start "a stack on this host stays where it is"; then
  stack "$top/other/tor/compose.yaml" "s|container_name: torproxy|container_name: tor|"; docker compose -p mytor -f "$top/other/tor/compose.yaml" up -d >/dev/null 2>&1
  settings tor "$top/other/tor/compose.yaml" mytor; run --yes; container=tor expect 0 "$B" "Done."
  claim "in its own file" grep -q "$B" "$top/other/tor/compose.yaml"; claim "with its settings" grep -qx COMPOSE_PROJECT=mytor "$conf"
  claim "which the service may write" grep -qx "ReadWritePaths=\"$top/other/tor\"" "$root/units/torproxy-update.service.d/compose-dir.conf"
fi
if start "and keeps a volume whose settings changed, without a question that waits unseen"; then
  stack "$top/other/tor/compose.yaml" "$own_volume"; docker compose -p mytor -f "$top/other/tor/compose.yaml" up -d >/dev/null 2>&1; guards=$(guards_now)
  stack "$top/other/tor/compose.yaml"; settings torproxy "$top/other/tor/compose.yaml" mytor; at_terminal --yes; expect 0 "$B" "Done."; claim "with its guards" same_guards
fi
if start "a stack that is down is not replaced by a new one"; then stack "$top/other/tor/compose.yaml"; settings torproxy "$top/other/tor/compose.yaml" mytor; run --yes; expect 1 "" "names the stack in $top/other/tor/compose.yaml"; fi
if start "settings for a stack that is gone make way for a new one"; then settings tor "$top/other/gone.yaml" mytor; run --yes; expect 0 "$B" "Done."; fi
if start "the updater finishes a swap that was cut off"; then
  stack "$top/other/tor/compose.yaml"; docker compose -p mytor -f "$top/other/tor/compose.yaml" up -d >/dev/null 2>&1; guards=$(guards_now)
  settings torproxy "$top/other/tor/compose.yaml" mytor; docker rename torproxy 0123456789ab_torproxy; echo "1 $B $A failed" > "$root/state/pending-torproxy"
  rc=0; out=$(env "${environment[@]}" HEALTH_TIMEOUT=3 "$top/src/deploy/pi-updater/torproxy-update.sh" 2>&1) || rc=$?
  expect 1 "$A" "rolled back to $A, which works"; claim "with its guards" same_guards
fi
if start "a stack that the updater could not start is refused"; then
  # shellcheck disable=SC2016  # the ${...} belongs to compose
  stack "$top/other/tor/compose.yaml" 's|# - "${TORPROXY_LAN_IP:|- "${TORPROXY_LAN_IP:|'; echo "TORPROXY_LAN_IP=$lan" > "$top/other/tor/prod.env"
  docker compose -p tor -f "$top/other/tor/compose.yaml" --env-file "$top/other/tor/prod.env" up -d >/dev/null 2>&1; run --yes; expect 1 "$A" "set TORPROXY_LAN_IP"
fi

if start "a .env without a final newline is not mangled"; then mkdir -p "$top/stacks/torproxy"; printf 'TZ=UTC' > "$dotenv"; run --yes; expect 0 "$B" "Done."; claim "keeps its line" grep -qx TZ=UTC "$dotenv"; fi
if start "the files belong to the owner of the stacks folder"; then install -d -o 65532 "$top/stacks"; run --yes; expect 0 "$B" "Done."; claim "all of them" test "$(stat -c %u "$top/stacks/torproxy" "$file" "$dotenv" | sort -u)" = 65532; fi
if start "a % in the path is escaped for systemd"; then run --yes --dir "$top/stacks/50%off"; expect 0 "$B" "Done."; claim "$name" grep -qx "ReadWritePaths=\"$top/stacks/50%%off\"" "$root/units/torproxy-update.service.d/compose-dir.conf"; fi
if start "an outdated LAN firewall is brought up to date"; then
  echo old > "$root/sbin/torproxy-lan-firewall.sh"; run --yes; expect 0 "$B" "is not the version in this checkout"
  claim "script and unit" cmp -s deploy/lan-firewall/torproxy-lan-firewall.service "$root/units/torproxy-lan-firewall.service"
  claim "and restarted" grep -qx "restart torproxy-lan-firewall.service" "$top/systemctl"
fi

if (( failed )); then echo "test-installer.sh: $failed failed"; exit 1; fi
echo "test-installer.sh: all passed"
