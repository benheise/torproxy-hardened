#!/usr/bin/env bash
# Install torproxy-hardened with verified automatic updates, in one run.
#
#   git clone https://github.com/benheise/torproxy-hardened.git
#   sudo bash torproxy-hardened/deploy/pi-updater/install.sh
#
# What it does, asking before each change outside its own files:
#   1. installs what is missing: curl, jq and cosign (the version pinned below,
#      checked against the hashes in this file). Docker must be there already.
#   2. finds the running torproxy:
#        a compose file on this host (plain Compose, Arcane, Dockge): kept as it
#          is; the updater changes only the image digest in it
#        a stack in Portainer's database: moved to a compose file in --dir, under
#          the same project name, so the volume with Tor's guards is kept
#        none: a new stack is installed in --dir from deploy/stack.yml
#   3. installs torproxy-update.sh, verify-image.sh and the settings file
#      /etc/torproxy-updater.env
#   4. for a new or moved stack: verifies the newest image and starts it, and
#      puts the old image or container back if it does not reach the Tor network
#   5. runs the updater once, then enables its daily timer
#
# Safe to run again (after a "git pull", to update the installed scripts): it
# keeps the deployment and the settings that are not given again.
#
# options:
#   --dir PATH          folder for a new or moved stack (default /opt/stacks/torproxy)
#   --lan-ip ADDR       also publish port 9050 on this IPv4 address of the host;
#                       "none" for this machine only (the default for a new
#                       stack). Install deploy/lan-firewall/ first. For a new or
#                       moved stack only.
#   --mode MODE         update (default) or notify: only report a new image
#   --soak-hours N      install an image only once it is N hours old (default 48)
#   --update-time HH:MM when the daily check runs (default 05:15)
#   --notify URL        ntfy-style URL that gets a message after each update,
#                       warning and failure
#   --ping URL          dead-man's switch pinged after each run (healthchecks.io)
#   --no-timer          do not install the timer
#   --yes               no questions: take the default answer to each
set -Eeuo pipefail

# cosign verifies everything else, so it is not taken from "latest" with the
# checksum file next to it. To move the pin, check the new binaries against
# Sigstore's own signature first (cosign verify-blob, identity
# keyless@projectsigstore.iam.gserviceaccount.com, issuer
# https://accounts.google.com), then update the version and both hashes.
COSIGN_VERSION=v3.1.6
cosign_sha256() {
  case "$1" in
    amd64) echo 318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6 ;;
    arm64) echo bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334 ;;
  esac
}
IMAGE=ghcr.io/benheise/torproxy-hardened
CONF=/etc/torproxy-updater.env
UPDATER=/usr/local/sbin/torproxy-update.sh
LIB=/usr/local/lib/torproxy
UNITS=/etc/systemd/system
FIREWALL=/usr/local/sbin/torproxy-lan-firewall.sh

DIR=/opt/stacks/torproxy YES=0 TIMER=1
LAN_IP="" MODE="" SOAK="" UPDATE_TIME="" NOTIFY="" PING=""
args=("$@")
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) DIR=${2:?--dir needs a value}; shift 2 ;;
    --lan-ip) LAN_IP=${2:?--lan-ip needs an address or "none"}; shift 2 ;;
    --mode) MODE=${2:?--mode needs update or notify}; shift 2 ;;
    --soak-hours) SOAK=${2:?--soak-hours needs a number}; shift 2 ;;
    --update-time) UPDATE_TIME=${2:?--update-time needs HH:MM}; shift 2 ;;
    --notify) NOTIFY=${2:?--notify needs a URL}; shift 2 ;;
    --ping) PING=${2:?--ping needs a URL}; shift 2 ;;
    --no-timer) TIMER=0; shift ;;
    --yes | -y) YES=1; shift ;;
    -h | --help) sed -n '2,/^set -E/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
done

# (-E: also in functions. A failure in a subshell is reported once, by its caller.)
trap '[ "$BASHPID" != "$$" ] || printf "\nSTOPPED: unexpected error at line %s of install.sh (command: %s)\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
TMP=""
SWITCHING=0   # 1 while the old proxy is down and the new one has not worked yet
UNFINISHED=0  # 1 when an unfinished update would be one that was cut short, not one that another run is at
# Every way out of this script ends here: the end, "die", a failed command,
# Ctrl-C, a closed SSH session. A switch that was not completed is undone.
finish() { # [EXIT-CODE]
  local rc=${1:-$?}
  trap '' INT TERM HUP PIPE   # not to be stopped, also without a terminal to write to
  trap - ERR EXIT
  set +e
  if [ "$SWITCHING" = 1 ]; then undo; fi
  if [ "$UNFINISHED" = 1 ] && [ -s "$PENDING" ]; then warn "an update is not finished, and the proxy may be down. To finish it: sudo torproxy-update.sh"; fi
  [ -z "$TMP" ] || rm -rf "$TMP"
  exit "$rc"
}
trap finish EXIT
trap 'finish 130' INT   # not just "exit": it may come when the script is on its way out already
trap 'finish 143' TERM
trap 'finish 129' HUP
n=0
step() { n=$((n + 1)); printf '\n[%d] %s\n' "$n" "$*"; }
ok() { printf '    ok   %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
warn() { printf '    !    %s\n' "$*" >&2; }
die() { printf '\nSTOPPED: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
ask() { # question [y|n] -> true for yes; --yes takes the default
  local def=${2:-y} hint a
  [ "$def" = y ] && hint="[Y/n]" || hint="[y/N]"
  if [ "$YES" = 1 ]; then
    printf '    ?    %s %s -> %s (--yes)\n' "$1" "$hint" "$def"
    [ "$def" = y ]; return
  fi
  { : </dev/tty; } 2>/dev/null || die "this step needs an answer and there is no terminal. Run again with --yes to accept the defaults."
  printf '    ?    %s %s ' "$1" "$hint" >/dev/tty
  read -r a </dev/tty || die "no answer given."
  case "${a:-$def}" in [Yy]*) return 0 ;; *) return 1 ;; esac
}
is_ipv4() {
  local o
  [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  for o in "${BASH_REMATCH[@]:1}"; do [ "$o" -le 255 ] || return 1; done
}
conf_get() { # the last line counts and quotes are dropped, as in torproxy-update.sh
  [ -f "$CONF" ] || return 0
  sed -n "s/^[[:space:]]*$1=//p" "$CONF" | tail -1 | sed "s/[[:space:]]*\$//; s/^\"\(.*\)\"\$/\1/; s/^'\(.*\)'\$/\1/"
}
conf_set() { # KEY VALUE: replace the line, or its commented example, or append
  K="$1" V="$2" awk '
    BEGIN { k = ENVIRON["K"]; v = ENVIRON["V"] }
    { line[NR] = $0
      if ($0 ~ "^[[:space:]]*" k "=") at = NR
      else if (!at && !c && index($0, "#" k "=") == 1) c = NR }
    END { if (!at) at = c
      for (i = 1; i <= NR; i++) print (i == at ? k "=" v : line[i])
      if (!at) print k "=" v }' "$CONF" >"$TMP/conf"
  # In one step: a run of the updater may start meanwhile, and without a line it takes the default.
  local to
  to=$(readlink -f "$CONF")
  cp -p "$to" "$to.tmp" && cat "$TMP/conf" >"$to.tmp" && mv "$to.tmp" "$to"
}

# ------------------------------------------------------------------- arguments
case "$DIR" in *[[:space:]]*) die "--dir must not contain spaces" ;; /*) ;; *) die "--dir must be an absolute path" ;; esac
DIR=${DIR%/}
[ -n "$DIR" ] || die "--dir must not be /"
[ -z "$LAN_IP" ] || [ "$LAN_IP" = none ] || is_ipv4 "$LAN_IP" || die "--lan-ip takes an IPv4 address or \"none\""
case "$LAN_IP" in 0.0.0.0) die "--lan-ip 0.0.0.0 would open the proxy on every interface; give the host's LAN address" ;; esac
case "$MODE" in "" | update | notify) ;; *) die "--mode takes update or notify" ;; esac
[ -z "$SOAK" ] || [[ "$SOAK" =~ ^(0|[1-9][0-9]{0,4})$ ]] || die "--soak-hours takes a whole number of hours"
[ -z "$UPDATE_TIME" ] || [[ "$UPDATE_TIME" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || die "--update-time takes HH:MM (24-hour)"
for u in "$NOTIFY" "$PING"; do
  [ -z "$u" ] || [[ "$u" =~ ^https?://[^[:space:]\'\"]+$ ]] || die "--notify and --ping take an http(s) URL"
done

[ "$(uname -s)" = Linux ] || die "this installer is for Linux."
if [ "$(id -u)" -ne 0 ]; then exec sudo bash "$0" "${args[@]}"; fi
TMP=$(mktemp -d)
case "$(uname -m)" in
  aarch64 | arm64) ARCH=arm64 ;;
  x86_64) ARCH=amd64 ;;
  *) die "unsupported CPU '$(uname -m)'. The image is built for arm64 and amd64 (a 64-bit OS is needed on a Raspberry Pi)." ;;
esac
SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
for f in deploy/stack.yml scripts/verify-image.sh deploy/pi-updater/torproxy-update.sh \
  deploy/lan-firewall/torproxy-lan-firewall.sh deploy/lan-firewall/torproxy-lan-firewall.service \
  deploy/pi-updater/torproxy-update.service deploy/pi-updater/torproxy-update.timer deploy/pi-updater/torproxy-updater.env.example; do
  [ -f "$SRC/$f" ] || die "$SRC/$f is missing. Run this script from a clone of the repository."
done

# --------------------------------------------------------------- prerequisites
step "Checking prerequisites"
pkgs=""
have curl || pkgs="$pkgs curl"
have jq || pkgs="$pkgs jq"
have flock || pkgs="$pkgs util-linux"
have ip && have ss || pkgs="$pkgs iproute2"
if [ -n "$pkgs" ]; then
  have apt-get || die "install these with your package manager and run this again:$pkgs"
  ask "Install$pkgs with apt-get?" || die "these are required:$pkgs"
  apt-get update -qq
  # shellcheck disable=SC2086  # word splitting wanted: a list of package names
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $pkgs >/dev/null
fi
have docker || die "Docker is not installed. See https://docs.docker.com/engine/install/"
docker info >/dev/null 2>&1 || die "Docker's service is not running. Start it (sudo systemctl start docker) and run this again."
docker compose version >/dev/null 2>&1 || die "Docker's compose plugin is missing (package docker-compose-plugin)."
docker buildx version >/dev/null 2>&1 || die "Docker's buildx plugin is missing (package docker-buildx-plugin)."
ok "curl, jq, Docker $(docker version -f '{{.Server.Version}}') with compose and buildx"

cosign_ok() {
  local v
  have cosign && v=$(cosign version 2>/dev/null) && grep -Eq '^GitVersion:[[:space:]]*v?([3-9]|[1-9][0-9]+)\.' <<<"$v"
}
if ! cosign_ok; then
  note "cosign 3.x is not installed (it verifies the image signatures)."
  ask "Download cosign $COSIGN_VERSION from github.com/sigstore/cosign to /usr/local/bin?" || die "cosign 3.x is required."
  curl -fsSL --retry 3 -o "$TMP/cosign" "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-$ARCH" ||
    die "could not download cosign $COSIGN_VERSION."
  echo "$(cosign_sha256 "$ARCH")  $TMP/cosign" | sha256sum -c - >/dev/null 2>&1 ||
    die "the downloaded cosign is not the $COSIGN_VERSION binary this installer pins (SHA-256 differs). Nothing was installed."
  install -m 0755 "$TMP/cosign" /usr/local/bin/cosign
  hash -r
  cosign_ok || die "cosign was installed but does not report version 3 or newer."
fi
ok "$(cosign version 2>/dev/null | sed -n 's/^GitVersion:[[:space:]]*/cosign /p')"

# ------------------------------------------------------------- find the proxy
step "Looking for a running torproxy"
NAME=$(conf_get CONTAINER)
NAME=${NAME:-torproxy}
STATE=${STATE_DIR:-$(conf_get STATE_DIR)}
STATE=${STATE:-/var/lib/torproxy-updater}
lock() { # CONTAINER: the updater's own lock, against a run of it or of this script at the same time
  PENDING=$STATE/pending-$1   # the updater's mark of a switch that was not finished
  mkdir -p "$STATE"
  exec 8>"$STATE/lock-$1"
  flock -n 8 || die "another run of this installer, or the updater, is at work. Wait until it has ended, then run this again."
}
# What such a run is replacing would look like the remains of one that was cut short.
lock "$NAME"
[ ! -s "$PENDING" ] || UNFINISHED=1
# Compose makes the new container as <id>_$NAME, removes the old one and renames
# the new one. Cut short in between, it never does the rest by itself.
for half in $(docker ps -aq --filter "name=^[0-9a-f]{12}_$NAME\$"); do
  docker rename "$half" "$NAME" 2>/dev/null || docker rm "$half" >/dev/null ||
    die "remove the container $half (docker rm -f $half), which is left from a \"docker compose up\" that was cut short. Then run this again."
done
# ("container": the stack's network is called torproxy too.)
old_json=$(docker container inspect "$NAME" 2>/dev/null) || old_json=""
old() { jq -r "$@" <<<"$old_json"; } # [OPTION...] FILTER, on the container that is there now
running() { [ "$(old '.[0].State.Running')" = true ]; }
if docker container inspect torproxy-replaced >/dev/null 2>&1; then
  # (The "stop" is for whoever gives the command a second time: it fails then, before
  # "docker rm" gets to the proxy that is back.)
  back="docker rename torproxy-replaced torproxy && docker start torproxy"
  running || die "an earlier run was cut short, and the proxy that ran before it is now called torproxy-replaced. Put it back (docker stop torproxy-replaced && ${old_json:+docker rm torproxy && }$back), then run this again."
  die "a container torproxy-replaced is left from an earlier run that was cut short: it is the proxy that ran before that. Remove it if the new one works (docker rm torproxy-replaced), else put it back (docker stop torproxy-replaced && docker rm -f torproxy && $back). Then run this again."
fi
exec 8>&-   # free again while this run asks questions: the daily run would be skipped
# shellcheck disable=SC2016  # $l is jq's
label() { old --arg l "$1" '.[0].Config.Labels[$l] // empty'; }
by_hand='Move it by hand: "Moving from Portainer to a compose file" in deploy/pi-updater/README.md.'
PLAN=new FILE=$DIR/compose.yaml PROJECT=torproxy TAG=latest
OLD_ID="" OLD_IMAGE="" OLD_REF="" OLD_PORTS="" WAS_LAN="" STATE_VOL="" STATE_DIR_HOST="" NETWORK=""
# This host's address on the LAN: the one its default route uses.
addr=$( (ip -4 route get 1.1.1.1 2>/dev/null || true) | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)
[ "$(label dev.torproxy.variant)" != bridges ] || TAG=bridges
if [ "$(conf_get BACKEND)" = portainer ]; then
  # An updater set up for Portainer's API keeps working that way.
  PLAN=keep FILE=""
  ok "$CONF uses the Portainer backend; the stack is left as it is"
elif [ -n "$old_json" ]; then
  OLD_ID=$(old '.[0].Id')
  OLD_IMAGE=$(old '.[0].Image')
  OLD_REF=$(old '.[0].Config.Image')
  p=$(label com.docker.compose.project)
  f=$(label com.docker.compose.project.config_files)
  # After a move in Arcane, the container can still name its old file.
  if [ -n "$p" ] && [ ! -f "$f" ] && [ -f "$(conf_get COMPOSE_FILE)" ]; then f=$(conf_get COMPOSE_FILE); fi
  case "$f" in *,*) die "the stack \"$p\" is made of several compose files ($f). Set COMPOSE_FILE up by hand (deploy/pi-updater/README.md)." ;; esac
  if [ -n "$p" ] && [ -f "$f" ]; then
    PLAN=keep FILE=$f PROJECT=$p
    refs=$(grep -v '^[[:space:]]*#' "$FILE" | grep -cE "$IMAGE@sha256:[0-9a-f]{64}" || true)
    [ "$refs" = 1 ] || die "$FILE runs torproxy but does not pin it as $IMAGE@sha256:<digest> exactly once, so the updater can't manage it. Pin the digest (see deploy/stack.yml), or remove the stack (docker compose down, without -v) and run this again."
    # The updater runs "docker compose" exactly like this. Find out now, not at
    # the next update, if the stack needs options it does not give (--env-file).
    hash=$(docker compose -p "$PROJECT" -f "$FILE" config --hash "$(label com.docker.compose.service)" 2>"$TMP/err") ||
      die "docker compose -p $PROJECT -f $FILE, which the updater runs, does not work: $(tail -n 1 "$TMP/err"). If the stack is started with other options (--env-file), put those settings in $(dirname "$FILE")/.env."
    [ "${hash##* }" = "$(label com.docker.compose.config-hash)" ] ||
      warn "$FILE (or its .env) does not describe the running container exactly; the next update will apply the differences."
    [ -s "$PENDING" ] || running || die "the container $NAME is not running. Start it (docker compose -p $PROJECT -f $FILE up -d </dev/null), then run this again."
    ok "compose project $PROJECT, file $FILE"
  else
    if [ -n "$p" ]; then
      PLAN=move PROJECT=$p
      note "It is the stack \"$p\", and its compose file (${f:-unknown}) is not on this"
      note "host: it lives in a manager such as Portainer."
    else
      PLAN=replace
      note "It was started without compose (image $OLD_REF)."
    fi
    [ "$NAME" = torproxy ] || die "CONTAINER=$NAME in $CONF: only a container called torproxy can be moved. $by_hand"
    [ "$(old '.[0].HostConfig.AutoRemove')" != true ] ||
      die "this container was started with --rm: stopping it deletes it and its Tor state, so it could not be put back. Start it again without --rm, then run this again."
    mounts=$(old '.[0].Mounts[].Destination')
    if grep -q '^/etc/arti/' <<<"$mounts"; then
      die "this container mounts its own Arti configuration (bridges). $by_hand"
    fi
    # Its published ports, as a list for a compose file (JSON is YAML too).
    OLD_PORTS=$(old -c '[.[0].HostConfig.PortBindings // {} | to_entries[] | (.key | split("/")) as [$port, $proto] | (.value // [])[]
      | {target: ($port | tonumber), protocol: $proto, published: .HostPort, host_ip: .HostIp} | with_entries(select(.value != ""))]')
    # Every host address it listens on, loopback left out.
    ips=$(old '[.[0].HostConfig.PortBindings["9050/tcp"][]? | if .HostIp == "" then "0.0.0.0" else .HostIp end | select(test("^127\\.|^::1$") | not)] | unique | .[]')
    WAS_LAN=$(grep -xF -- "$addr" <<<"$ips" || sed -n 1p <<<"$ips")
    vol=$(old '.[0].Mounts[] | select(.Destination == "/var/lib/arti") | if .Type == "volume" then .Name else .Source end')
    if [ -n "$p" ]; then
      others=$(docker ps -a --filter "label=com.docker.compose.project=$p" --format '{{.Names}}' | grep -vx torproxy | paste -sd' ' - || true)
      [ -z "$others" ] || die "the stack \"$p\" also runs: $others. $by_hand"
    fi
    # What this container has beyond deploy/stack.yml would be lost.
    img_env=$(docker image inspect "$OLD_IMAGE" 2>/dev/null | jq -c '.[0].Config.Env // []') || img_env='[]'
    # shellcheck disable=SC2016  # the variables are jq's
    extra=$(old --argjson img "$img_env" --arg net "${p}_default" '.[0]
      | (((.Config.Env // []) - $img)[] | "environment variable " + (split("=")[0])),
        (.NetworkSettings.Networks // {} | keys[] | select(. != "torproxy" and . != "bridge" and . != $net) | "network " + .),
        (.NetworkSettings.Networks[]?.IPAMConfig // {} | .IPv4Address, .IPv6Address | select((. // "") != "") | "fixed address \(.)"),
        (.HostConfig.PortBindings // {} | to_entries[] | .key as $c | (.value // [])[]
          | select($c != "9050/tcp" or .HostPort != "9050") | "published port \(.HostIp):\(.HostPort) -> \($c)"),
        (.Mounts[].Destination | select(. != "/var/lib/arti") | "mount " + .)')
    more=$(grep -vxF -- "$WAS_LAN" <<<"$ips" || true)
    [ -z "$more" ] || extra=$(printf '%s\n' "$extra" "${more//$'\n'/, }: port 9050 is kept on one LAN address only" | grep .)
    if [ -n "$extra" ]; then
      warn "this container has settings that deploy/stack.yml does not, and they would be lost:"
      printf '%s\n' "$extra" | sed 's/^/           /' >&2
      ask "Continue without them?" n || die "left the running container alone. $by_hand"
    fi
    # Keep the Tor state (guards) wherever it is.
    case "$vol" in
      "${PROJECT}_arti-data") ;;
      "") warn "it keeps no Tor state: the new container starts with new guards." ;;
      /*[!A-Za-z0-9/._-]*) die "its Tor state is in $vol, a path this installer can't write into a compose file. $by_hand" ;;
      /*) STATE_DIR_HOST=$vol; note "Its Tor state in $vol is kept there." ;;
      *) STATE_VOL=$vol; note "Its Tor state in the volume $vol is kept." ;;
    esac
  fi
else
  # A stack without its container: the one in the settings, else one in the folder.
  f=$(conf_get COMPOSE_FILE) p=$(conf_get COMPOSE_PROJECT)
  p="-p ${p:-torproxy} "
  [ -f "$f" ] || f=$FILE p=""   # Compose finds the project's name itself: in the .env beside the file, or it is the folder's
  if [ -e "$f" ]; then
    # The container may be there under another name. Compose leaves it like that, unless it is told to make it again.
    again=$(docker ps -a --no-trunc --filter "label=com.docker.compose.project.config_files=$f" \
      --format '{{.Image}} {{.Label "com.docker.compose.project"}} {{.Label "com.docker.compose.service"}}' | sed -n "s|^${IMAGE}[:@][^ ]* ||p" | head -1)
    [ -z "$again" ] || p="-p ${again% *} "
    # A network that the old manager removed with its stack has to be there first (see below).
    net=$(docker network inspect torproxy >/dev/null 2>&1 || sed -n 's/^    # If it is gone: sudo //p' "$f")
    die "there is a stack in $f, but no container called $NAME. Make sure that its service has \"container_name: $NAME\" and start it (${net:+$net && }docker compose $p-f $f up -d${again:+ --force-recreate ${again#* }} </dev/null), then run this again. For a new stack instead, move that file away."
  fi
  ok "none; a new stack will be installed in $DIR"
fi
if [ "$PLAN" = keep ]; then
  [ -z "$LAN_IP" ] || warn "--lan-ip is ignored: the ports are set in the existing stack."
elif [ -e "$FILE" ]; then
  die "$FILE exists, but the container torproxy does not come from it. Move that file away, then run this again."
fi
if [ "$PLAN" = new ] || [ "$PLAN" = replace ]; then
  others=$(docker ps -a --filter "label=com.docker.compose.project=$PROJECT" --format '{{.Names}}' | paste -sd' ' -)
  [ -z "$others" ] || die "these containers are in a compose project called \"$PROJECT\", like the new stack: $others. Compose would take the two for one, and could replace or remove containers of the other. Give that project another name, or remove them (docker rm -f $others; their volumes stay), then run this again."
fi
if [ "$PLAN" = replace ] || [ "$PLAN" = move ]; then
  ask "Move it to $FILE and run the newest verified image there?" || die "left the running container alone. Nothing was changed."
fi

# ----------------------------------------------------------------- LAN address
if [ "$PLAN" != keep ]; then
  if [ -z "$LAN_IP" ]; then
    LAN_IP=none
    if [ -n "$WAS_LAN" ]; then
      want=$WAS_LAN
      is_ipv4 "$WAS_LAN" && [ "$WAS_LAN" != 0.0.0.0 ] || want=$addr
      [ -n "$want" ] || die "the running proxy is published on the LAN, but this host's LAN address was not found. Give it with --lan-ip."
      note "The running proxy is published on ${WAS_LAN}."
      if ask "Keep it reachable from the LAN, on $want only?"; then LAN_IP=$want; fi
    fi
  fi
  if [ "$LAN_IP" != none ]; then
    addrs=$(ip -4 -o addr show 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4}')
    grep -qxF "$LAN_IP" <<<"$addrs" || die "$LAN_IP is not an address of this host."
    if ! { have systemctl && systemctl is-active -q torproxy-lan-firewall.service 2>/dev/null; }; then
      warn "deploy/lan-firewall/ is not active, so EVERY device that can reach $LAN_IP can use the proxy."
      case "$WAS_LAN" in
        "$LAN_IP" | 0.0.0.0 | ::) known=1 ;;   # reachable there today
        *) known=0 ;;
      esac
      if [ "$known" = 0 ]; then
        ask "Publish on $LAN_IP without the allow-list?" n || die "install deploy/lan-firewall/ first (see its README), or run this without --lan-ip."
      fi
    fi
  fi
  # Something else on port 9050 would stop the new container from starting, when
  # the old one is already gone. (What the old one listens on becomes free.)
  own=$(old '.[0].HostConfig.PortBindings["9050/tcp"][]? | select(.HostPort == "9050") | if .HostIp == "" then "0.0.0.0" else .HostIp end')
  while read -r l; do
    l=${l%:9050}
    case "$l" in 127.0.0.1 | "$LAN_IP" | 0.0.0.0 | "*" | "[::]") ;; *) continue ;; esac
    grep -qxF -e "$l" -e 0.0.0.0 -e :: <<<"$own" ||
      die "port 9050 is already in use on $l (sudo ss -lntp 'sport = :9050' shows by what). Stop that first. Nothing was changed."
  done < <(ss -Hlnt 'sport = :9050' 2>/dev/null | awk '{print $4}')
fi

# ------------------------------------------------------------ scripts, settings
step "Installing the updater"
install -d -m 0755 "$LIB"
install -m 0755 "$SRC/scripts/verify-image.sh" "$LIB/verify-image.sh"
install -m 0755 "$SRC/deploy/pi-updater/torproxy-update.sh" "$UPDATER"
if [ -e "$CONF" ]; then
  ok "keeping the settings in $CONF"
  [ -n "$(conf_get TAG)" ] || conf_set TAG "$TAG"   # else the updater takes "latest", also for a bridges stack
else
  install -m 0600 "$SRC/deploy/pi-updater/torproxy-updater.env.example" "$CONF"
  conf_set TAG "$TAG"
  ok "settings in $CONF"
fi
chmod 0600 "$CONF"
if [ -n "$FILE" ]; then conf_set BACKEND compose; conf_set COMPOSE_FILE "$FILE"; conf_set COMPOSE_PROJECT "$PROJECT"; fi
[ "$PLAN" = keep ] || [ "$NAME" = torproxy ] || conf_set CONTAINER torproxy   # as in deploy/stack.yml
[ -z "$MODE" ] || conf_set MODE "$MODE"
[ -z "$SOAK" ] || conf_set MIN_RELEASE_AGE_HOURS "$SOAK"
[ -z "$NOTIFY" ] || conf_set NOTIFY_URL "$NOTIFY"
[ -z "$PING" ] || conf_set PING_URL "$PING"
TAG=$(conf_get TAG)
TAG=${TAG:-latest}
ok "$UPDATER and $LIB/verify-image.sh"
# The LAN firewall is installed by hand, so nothing else brings it up to date.
fw=$SRC/deploy/lan-firewall/torproxy-lan-firewall
if [ -e "$FIREWALL" ] && ! { cmp -s "$fw.sh" "$FIREWALL" && cmp -s "$fw.service" "$UNITS/torproxy-lan-firewall.service"; }; then
  warn "the installed LAN firewall ($FIREWALL) is not the version in this checkout."
  if ask "Update it and reload its rules?"; then
    install -m 0755 "$fw.sh" "$FIREWALL"
    install -m 0644 "$fw.service" "$UNITS/"
    { systemctl daemon-reload && systemctl restart torproxy-lan-firewall.service; } ||
      warn "it did not start: see journalctl -u torproxy-lan-firewall"
  fi
fi

# ------------------------------------------------------------ new or moved stack
if [ "$PLAN" != keep ]; then
  step "Verifying the newest image ($IMAGE:$TAG)"
  lock torproxy
  # The updater's own checks: signatures, variant, and not older than what runs.
  old_digest=""
  if [ -n "$OLD_IMAGE" ]; then
    old_digest=$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$OLD_IMAGE" 2>/dev/null | sed -n "s|^$IMAGE@||p" | head -1 || true)
  fi
  out=$("$UPDATER" --vet ${old_digest:+"$old_digest"} 2>&1) || out="$out"$'\n'"(refused)"
  digest=$(sed -n '$s/^vetted \(sha256:[0-9a-f]\{64\}\)$/\1/p' <<<"$out")   # its last line
  if [ -z "$digest" ]; then
    printf '%s\n' "$out" | sed 's/^/    /' >&2
    die "the image was not accepted; the reason is above. The running container was not touched."
  fi
  docker pull -q "$IMAGE@$digest" >/dev/null || die "could not pull $IMAGE@$digest. The running container was not touched."
  ok "$digest: signature, attestations and provenance verified"

  step "Starting it from $FILE"
  [ "$(docker container inspect -f '{{.Id}}' torproxy 2>/dev/null)" = "$OLD_ID" ] ||
    die "the container torproxy is not what this run found at its start. It was left alone. Run this again."
  owner=$DIR
  [ -d "$DIR" ] || { owner=$(dirname "$DIR"); install -d -m 0755 "$DIR"; }
  new=$TMP/compose.yaml
  sed "s|$IMAGE@REPLACE_WITH_DIGEST|$IMAGE@$digest|" "$SRC/deploy/stack.yml" >"$new"
  if [ -n "$STATE_VOL" ]; then
    sed -i "s|^  arti-data:\$|  arti-data:\n    # The volume of the container that ran before: it holds Tor's guards.\n    name: $STATE_VOL\n    external: true|" "$new"
  elif [ -n "$STATE_DIR_HOST" ]; then
    sed -i "s|- arti-data:/var/lib/arti\$|- $STATE_DIR_HOST:/var/lib/arti|" "$new"
  fi
  if [ "$LAN_IP" != none ]; then
    # shellcheck disable=SC2016  # the ${...} belongs to compose
    sed -i 's|^\( *\)# - "${TORPROXY_LAN_IP:|\1- "${TORPROXY_LAN_IP:|' "$new"
    grep -q '^ *- "${TORPROXY_LAN_IP:' "$new" || die "deploy/stack.yml has no LAN port line to switch on."
  fi
  touch "$DIR/.env"
  chmod 0600 "$DIR/.env"
  # shellcheck disable=SC1003  # $a\ adds a missing newline at the end
  sed -i -e '/^TORPROXY_LAN_IP=/d; /^COMPOSE_PROJECT_NAME=/d' -e '$a\' "$DIR/.env"
  echo "COMPOSE_PROJECT_NAME=$PROJECT" >>"$DIR/.env"
  [ "$LAN_IP" = none ] || echo "TORPROXY_LAN_IP=$LAN_IP" >>"$DIR/.env"
  # A network that exists already. The stack's own is described in the file, so that
  # "up" can make it again, with the bridge name that deploy/lan-firewall's BRIDGE
  # rules match. Any other is joined as it is, and so is one that Compose would
  # replace or refuse, for a subnet of its own, say.
  if bridge=$(docker network inspect -f '{{index .Options "com.docker.network.bridge.name"}}' torproxy 2>/dev/null); then
    cp "$new" "$TMP/own.yaml"
    [ -z "$bridge" ] || sed -i "s|^    # driver_opts:\$|    driver_opts:|; s|^    #   com.docker.network.bridge.name: .*|      com.docker.network.bridge.name: $bridge|" "$TMP/own.yaml"
    if [ "$PLAN" = move ] && would=$(docker compose -p "$PROJECT" --project-directory "$DIR" -f "$TMP/own.yaml" --dry-run up -d 2>&1 </dev/null) && ! grep -qi network <<<"$would"; then
      new=$TMP/own.yaml
    else
      # The old manager removes it with the old stack. Then it has to be made again.
      NETWORK=$(docker network inspect torproxy | jq -r '.[0] | ["docker network create -d \(.Driver)", (.Options // {} | to_entries[] | "-o \(.key)=\(.value)"),
        (.IPAM.Config // [] | .[] | "--subnet \(.Subnet)", (.Gateway // empty | "--gateway \(.)"), (.IPRange // empty | "--ip-range \(.)")),
        (if .EnableIPv6 then "--ipv6" else empty end), (if .Internal then "--internal" else empty end), (if .Attachable then "--attachable" else empty end), .Name] | join(" ")')
      printf '    # If it is gone: sudo %s\n    external: true\n' "$NETWORK" >"$TMP/external"
      sed -i -e '/^networks:/,$ {' -e "/^    name: torproxy\$/r $TMP/external" -e '}' "$new"
    fi
  fi
  # The file gets its name only when the switch begins: a run that ends earlier leaves none.
  cp "$new" "$FILE.tmp"
  # Whoever manages the stacks folder (Arcane as uid 65532, say) can manage this one.
  chown --reference="$owner" "$DIR" "$FILE.tmp" "$DIR/.env"
  sync "$FILE.tmp"

  # (Without a terminal: when a volume has settings that the file lacks, Compose
  # asks if it may delete the data in it. The answer is no, and nobody would see it.)
  up() { docker compose -p "$PROJECT" --project-directory "$DIR" -f "${1:-$FILE}" up -d 2>&1 </dev/null; } # [FILE]
  # The old container, under its name. Stopped first: Docker may still be doing
  # that, and "start" would take it for a running one.
  start_old() {
    local holder
    holder=$(docker container inspect -f '{{.Id}}' torproxy 2>/dev/null)
    [ -z "$holder" ] || [ "$holder" = "$OLD_ID" ] || docker rm -f "$holder" >/dev/null
    docker rename "$OLD_ID" torproxy >/dev/null 2>&1
    docker stop "$OLD_ID" >/dev/null 2>&1
    docker start "$OLD_ID" >/dev/null || return 1
    docker container inspect torproxy >/dev/null 2>&1 || warn "it runs, but is still called torproxy-replaced (docker rename torproxy-replaced torproxy)"
  }
  undo() { # called by "finish"
    case "$PLAN" in
      move)
        warn "putting the previous image back, in the same stack"
        # First remove what the switch made: "up" leaves a half-made container as it is.
        for id in $(docker ps -aq --no-trunc --filter "label=com.docker.compose.project=$PROJECT"); do
          [ "$id" = "$OLD_ID" ] || docker rm -f "$id" >/dev/null
        done
        if ! start_old 2>/dev/null; then
          # Compose has removed the old container, or is about to: make it again, from
          # its registry digest when it has one, else the local image,
          for _ in {1..100}; do docker container inspect "$OLD_ID" >/dev/null 2>&1 || break; sleep 0.1; done
          ref=$(docker image inspect -f '{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}' "$OLD_IMAGE" 2>/dev/null || true)
          ref=${ref:-$OLD_IMAGE}
          # and publish it where it was before, not where this run wanted it. (The
          # disk with the stack may be full, so its file is made elsewhere.)
          sed -e "s|$IMAGE@$digest|$ref|" -e '/^    ports:$/,/^    volumes:$/{//!d}' -e "s|^    ports:\$|    ports: $OLD_PORTS|" "$new" >"$TMP/old.yaml"
          if ! out=$(up "$TMP/old.yaml"); then
            printf '%s\n' "$out" | tail -2 | sed 's/^/    /' >&2; warn "that failed too; redeploy the stack from its manager"
          else
            gone=$(grep -v ' port ' <<<"$extra" | paste -sd, -)   # (the ports are back)
            [ -z "$gone" ] || warn "it is back without: ${gone//,/, }. Redeploy the stack from its manager to have that again"
          fi
        fi
        ;;
      replace)
        warn "putting the previous container back"
        docker compose -p "$PROJECT" -f "$FILE" down >/dev/null 2>&1 || true
        start_old || warn "that failed; look at: docker ps -a"
        ;;
      new) docker compose -p "$PROJECT" -f "$FILE" down >/dev/null 2>&1 || true ;;
    esac
    [ ! -e "$FILE" ] || mv "$FILE" "$FILE.failed"
    rm -f "$PENDING"
  }
  # Docker's client would stop at a Ctrl-C while the daemon goes on, and the undo
  # would then find half of what is being made. Out of the terminal's reach it ends
  # first, and the undo comes after it.
  if setsid -w true 2>/dev/null; then docker() { setsid -w docker "$@"; }; fi
  SWITCHING=1   # from here on, every way out of this script puts the old proxy back
  # A power cut leaves no time for that. After a move, the updater's next run goes on
  # from this mark: it checks the new image, and goes back to the old one if it has to.
  if [ "$PLAN" = move ] && [ -n "$old_digest" ] && [ "$old_digest" != "$digest" ]; then
    echo "0 $digest $old_digest" >"$PENDING"; sync "$PENDING"
  fi
  mv "$FILE.tmp" "$FILE"
  if [ "$PLAN" = replace ]; then
    docker stop torproxy >/dev/null
    docker rename torproxy torproxy-replaced
  fi
  if ! out=$(up); then
    printf '%s\n' "$out" | tail -5 | sed 's/^/    /' >&2
    die "the container could not be started."
  fi
  note "waiting for it to reach the Tor network (a first start can take a few minutes)"
  if ! "$UPDATER" --check >/dev/null; then
    docker logs --tail 15 torproxy 2>&1 | sed 's/^/    /' >&2 || true
    die "the new container did not reach the Tor network (its last log lines are above)."
  fi
  rm -f "$PENDING"
  SWITCHING=0
  ok "torproxy is running and reaches the Tor network"
  if [ "$PLAN" = replace ]; then docker rm torproxy-replaced >/dev/null; ok "old container removed"; fi
fi

# ------------------------------------------------------------------- first run
step "Running the updater once"
exec 8>&-   # the updater takes the lock itself
# (Not "sed", which a Ctrl-C ends. The updater still has to finish a step then, and
# would stop halfway if nobody read what it says any more.)
indent() { # reads to the end, even when there is no terminal left to write to
  trap '' INT TERM HUP PIPE
  local l
  while IFS= read -r l || [ -n "$l" ]; do printf '    %s\n' "$l" || true; done 2>/dev/null
}
first_run() {
  UNFINISHED=1
  "$UPDATER" 2>&1 | indent ||
    die "the updater did not finish; its message is above. The timer was not changed. After fixing it, run this again."
  UNFINISHED=0
}
# The proxy may be down until an update that was cut short is finished. So that
# comes first, without a question, and "notify" keeps it from starting the next one.
if [ "$UNFINISHED" = 1 ] && [ -s "$PENDING" ]; then MODE=notify first_run; fi
# An image that is due replaces the running container: ask first. (Each check
# verifies every signature again, so skip it when there is nothing to ask.)
if [ "$PLAN" != keep ] || [ "$YES" = 1 ] || [ "$(conf_get MODE)" = notify ]; then
  first_run
else
  due=$("$UPDATER" --dry-run 2>&1) || { printf '%s\n' "$due" | sed 's/^/    /' >&2; die "the updater's check failed; its message is above. The timer was not changed."; }
  if [[ "$due" == *"verified update available"* ]]; then
    printf '%s\n' "$due" | sed 's/^/    /'
    if ask "Install it now? (the proxy restarts; it goes back to the current image if the new one does not work)"; then first_run
    else note "not now; the daily timer will install it"; fi
  else
    first_run
  fi
fi

# ----------------------------------------------------------------------- timer
if [ "$TIMER" = 1 ] && [ -d /run/systemd/system ]; then
  step "Daily automatic updates"
  install -m 0644 "$SRC/deploy/pi-updater/torproxy-update.service" "$SRC/deploy/pi-updater/torproxy-update.timer" "$UNITS/"
  drop=$UNITS/torproxy-update.service.d
  # The real path: the folder can be a link to another disk.
  real=$([ -z "$FILE" ] || realpath "$FILE")
  case "$real" in
    "" | /opt/stacks/*) rm -f "$drop/compose-dir.conf" ;;
    *)
      install -d "$drop"
      dir=$(dirname "$real")
      printf '[Service]\nReadWritePaths="%s"\n' "${dir//%/%%}" >"$drop/compose-dir.conf"   # %: systemd's specifiers
      case "$real" in /home/* | /root/*) printf 'ProtectHome=no\n' >>"$drop/compose-dir.conf" ;; esac
      ;;
  esac
  if [ -n "$UPDATE_TIME" ]; then
    install -d "$UNITS/torproxy-update.timer.d"
    printf '[Timer]\nOnCalendar=\nOnCalendar=*-*-* %s\n' "$UPDATE_TIME" >"$UNITS/torproxy-update.timer.d/time.conf"
  fi
  systemctl daemon-reload
  systemctl enable torproxy-update.timer >/dev/null 2>&1
  systemctl restart torproxy-update.timer
  ok "torproxy-update.timer is on"
elif [ "$TIMER" = 1 ]; then
  warn "no systemd here, so no timer. Run $UPDATER from another scheduler."
fi
if [ -n "$NOTIFY" ]; then
  # (Whoever knows the URL can use it, so it is not on curl's command line, as in torproxy-update.sh.)
  if printf 'url = "%s"\n' "${NOTIFY//\\/\\\\}" |
    curl -fsS -m 20 -K - -d "torproxy-update: installed on $(hostname); updates and failures will be reported here" >/dev/null 2>&1; then ok "test notification sent"
  else warn "could not send a test notification to $NOTIFY"; fi
fi

echo
echo "Done."
echo "  Stack:        ${FILE:-in Portainer}"
echo "  Settings:     $CONF (mode $(conf_get MODE), images install once $(conf_get MIN_RELEASE_AGE_HOURS | grep . || echo 48) h old)"
echo "  Update now:   sudo torproxy-update.sh        (--dry-run changes nothing)"
echo "  Next run:     systemctl list-timers torproxy-update.timer"
echo "  Results:      journalctl -u torproxy-update.service"
if [ "$PLAN" = move ]; then
  echo
  echo "  The stack \"$PROJECT\" is still listed in its old manager. Removing it there also"
  echo "  removes this container (same project name). Do not tick \"remove volumes\", and then run:"
  [ -z "$NETWORK" ] || echo "    sudo $NETWORK     (if it is gone too)"
  # (Without a terminal, Compose doesn't offer to delete a volume that has settings of its own.)
  echo "    sudo docker compose -p $PROJECT -f $FILE up -d </dev/null"
fi
