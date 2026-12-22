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
set -euo pipefail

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
    -h | --help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
done

trap 'printf "\nSTOPPED: unexpected error at line %s of install.sh (command: %s)\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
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
  read -r a </dev/tty || a=""
  case "${a:-$def}" in [Yy]*) return 0 ;; *) return 1 ;; esac
}
is_ipv4() {
  local o
  [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  for o in "${BASH_REMATCH[@]:1}"; do [ "$o" -le 255 ] || return 1; done
}
conf_get() { # the last line counts and quotes are dropped, as in torproxy-update.sh
  sed -n "s/^[[:space:]]*$1=//p" "$CONF" 2>/dev/null | tail -1 | sed "s/[[:space:]]*\$//; s/^\"\(.*\)\"\$/\1/; s/^'\(.*\)'\$/\1/"
}
conf_set() { # KEY VALUE: replace the line, or its commented example, or append
  local tmp
  tmp=$(mktemp)
  K="$1" V="$2" awk '
    BEGIN { k = ENVIRON["K"]; v = ENVIRON["V"] }
    { line[NR] = $0
      if (index($0, k "=") == 1) at = NR
      else if (!at && !c && index($0, "#" k "=") == 1) c = NR }
    END { if (!at) at = c
      for (i = 1; i <= NR; i++) print (i == at ? k "=" v : line[i])
      if (!at) print k "=" v }' "$CONF" > "$tmp"
  cat "$tmp" > "$CONF"
  rm -f "$tmp"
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
case "$(uname -m)" in
  aarch64 | arm64) ARCH=arm64 ;;
  x86_64) ARCH=amd64 ;;
  *) die "unsupported CPU '$(uname -m)'. The image is built for arm64 and amd64 (a 64-bit OS is needed on a Raspberry Pi)." ;;
esac
SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
for f in deploy/stack.yml scripts/verify-image.sh deploy/pi-updater/torproxy-update.sh \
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
  t=$(mktemp -d)
  curl -fsSL --retry 3 -o "$t/cosign" "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-$ARCH" ||
    die "could not download cosign $COSIGN_VERSION."
  echo "$(cosign_sha256 "$ARCH")  $t/cosign" | sha256sum -c - >/dev/null 2>&1 ||
    die "the downloaded cosign is not the $COSIGN_VERSION binary this installer pins (SHA-256 differs). Nothing was installed."
  install -m 0755 "$t/cosign" /usr/local/bin/cosign
  rm -rf "$t"
  hash -r
  cosign_ok || die "cosign was installed but does not report version 3 or newer."
fi
ok "$(cosign version 2>/dev/null | sed -n 's/^GitVersion:[[:space:]]*/cosign /p')"

# ------------------------------------------------------------- find the proxy
step "Looking for a running torproxy"
label() { docker inspect -f "{{with index .Config.Labels \"$1\"}}{{.}}{{end}}" torproxy; }
PLAN=new FILE=$DIR/compose.yaml PROJECT=torproxy TAG=latest
OLD_IMAGE="" OLD_REF="" WAS_LAN=""
if [ "$(conf_get BACKEND)" = portainer ]; then
  # An updater set up for Portainer's API keeps working that way.
  PLAN=keep FILE=""
  ok "$CONF uses the Portainer backend; the stack is left as it is"
elif docker inspect torproxy >/dev/null 2>&1; then
  OLD_IMAGE=$(docker inspect -f '{{.Image}}' torproxy)
  OLD_REF=$(docker inspect -f '{{.Config.Image}}' torproxy)
  [ "$(label dev.torproxy.variant)" != bridges ] || TAG=bridges
  p=$(label com.docker.compose.project)
  f=$(label com.docker.compose.project.config_files)
  # After a move in Arcane, the container can still name its old file.
  if [ -n "$p" ] && [ ! -f "$f" ] && [ -f "$(conf_get COMPOSE_FILE)" ]; then f=$(conf_get COMPOSE_FILE); fi
  case "$f" in *,*) die "the stack \"$p\" is made of several compose files ($f). Set COMPOSE_FILE up by hand (deploy/pi-updater/README.md)." ;; esac
  if [ -n "$p" ] && [ -f "$f" ]; then
    PLAN=keep FILE=$f PROJECT=$p
    refs=$(grep -v '^[[:space:]]*#' "$FILE" | grep -cE "$IMAGE@sha256:[0-9a-f]{64}" || true)
    [ "$refs" = 1 ] || die "$FILE runs torproxy but does not pin it as $IMAGE@sha256:<digest> exactly once, so the updater can't manage it. Pin the digest (see deploy/stack.yml), or remove the stack (docker compose down, without -v) and run this again."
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
    mounts=$(docker inspect -f '{{range .Mounts}}{{println .Destination}}{{end}}' torproxy)
    if grep -q '^/etc/arti/' <<<"$mounts"; then
      die "this container mounts its own Arti configuration (bridges). Move it by hand: \"Moving from Portainer to a compose file\" in deploy/pi-updater/README.md."
    fi
    ips=$(docker inspect -f '{{range $p, $b := .HostConfig.PortBindings}}{{if eq (print $p) "9050/tcp"}}{{range $b}}{{if .HostIp}}{{println .HostIp}}{{else}}{{println "0.0.0.0"}}{{end}}{{end}}{{end}}{{end}}' torproxy)
    WAS_LAN=$(printf '%s\n' "$ips" | grep -vE '^(127\.|::1$|$)' | head -1 || true)
    vol=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/arti"}}{{.Name}}{{end}}{{end}}' torproxy)
    if [ -n "$p" ]; then
      others=$(docker ps -a --filter "label=com.docker.compose.project=$p" --format '{{.Names}}' | grep -vx torproxy | paste -sd' ' - || true)
      [ -z "$others" ] || die "the stack \"$p\" also runs: $others. Move it by hand: \"Moving from Portainer to a compose file\" in deploy/pi-updater/README.md."
    fi
    # What this container has beyond deploy/stack.yml would be lost.
    extra=$( {
      docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' torproxy |
        grep -vxF -f <(docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$OLD_IMAGE"; echo ' ') | grep . | sed 's/=.*//; s/^/environment variable /' || true
      docker inspect -f '{{range $n, $c := .NetworkSettings.Networks}}{{println $n}}{{end}}' torproxy |
        grep -vxE "torproxy|bridge|${p}_default|" | sed 's/^/network /' || true
      docker inspect -f '{{range $q, $b := .HostConfig.PortBindings}}{{println $q}}{{end}}' torproxy | grep -vxE '9050/tcp|' | sed 's/^/published port /' || true
      grep -vxE '/var/lib/arti|' <<<"$mounts" | sed 's/^/mount /' || true
    } )
    if [ -n "$extra" ]; then
      warn "this container has settings that deploy/stack.yml does not, and they would be lost:"
      printf '%s\n' "$extra" | sed 's/^/           /' >&2
      ask "Continue without them?" n || die "left the running container alone. Move it by hand: \"Moving from Portainer to a compose file\" in deploy/pi-updater/README.md."
    fi
    if [ "$vol" != "${PROJECT}_arti-data" ]; then
      warn "its Tor state is in ${vol:-no named volume}, not ${PROJECT}_arti-data: the new container starts with new guards."
    fi
  fi
else
  ok "none; a new stack will be installed in $DIR"
fi
if [ "$PLAN" = keep ]; then
  [ -z "$LAN_IP" ] || warn "--lan-ip is ignored: the ports are set in the existing stack."
elif [ -e "$FILE" ]; then
  die "$FILE exists, but the running torproxy does not come from it. Start it (docker compose -p $PROJECT -f $FILE up -d) or move it away, then run this again."
fi
if [ "$PLAN" = new ]; then
  busy=$(ss -Hlnt 'sport = :9050' 2>/dev/null || true)
  [ -z "$busy" ] || die "port 9050 is already in use (sudo ss -lntp 'sport = :9050' shows by what). Stop that first."
elif [ "$PLAN" != keep ]; then
  ask "Move it to $FILE and run the newest verified image there?" || die "left the running container alone. Nothing was changed."
fi

# ----------------------------------------------------------------- LAN address
if [ "$PLAN" != keep ]; then
  addr=$( (ip -4 route get 1.1.1.1 2>/dev/null || true) | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)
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
      if [ -z "$WAS_LAN" ]; then
        ask "Publish on $LAN_IP without the allow-list?" n || die "install deploy/lan-firewall/ first (see its README), or run this without --lan-ip."
      fi
    fi
  fi
fi

# ------------------------------------------------------------ scripts, settings
step "Installing the updater"
install -d -m 0755 "$LIB"
install -m 0755 "$SRC/scripts/verify-image.sh" "$LIB/verify-image.sh"
install -m 0755 "$SRC/deploy/pi-updater/torproxy-update.sh" "$UPDATER"
if [ -e "$CONF" ]; then
  ok "keeping the settings in $CONF"
else
  install -m 0600 "$SRC/deploy/pi-updater/torproxy-updater.env.example" "$CONF"
  conf_set TAG "$TAG"
  ok "settings in $CONF"
fi
chmod 0600 "$CONF"
if [ -n "$FILE" ]; then conf_set BACKEND compose; conf_set COMPOSE_FILE "$FILE"; conf_set COMPOSE_PROJECT "$PROJECT"; fi
[ -z "$MODE" ] || conf_set MODE "$MODE"
[ -z "$SOAK" ] || conf_set MIN_RELEASE_AGE_HOURS "$SOAK"
[ -z "$NOTIFY" ] || conf_set NOTIFY_URL "$NOTIFY"
[ -z "$PING" ] || conf_set PING_URL "$PING"
TAG=$(conf_get TAG)
TAG=${TAG:-latest}
ok "$UPDATER and $LIB/verify-image.sh"

# ------------------------------------------------------------ new or moved stack
if [ "$PLAN" != keep ]; then
  step "Verifying the newest image ($IMAGE:$TAG)"
  # The updater's own checks: signatures, variant, and not older than what runs.
  old_digest=""
  if [ -n "$OLD_IMAGE" ]; then
    old_digest=$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$OLD_IMAGE" 2>/dev/null | sed -n "s|^$IMAGE@||p" | head -1 || true)
  fi
  t=$(mktemp)
  NOTIFY_URL="" PING_URL="" "$UPDATER" --vet ${old_digest:+"$old_digest"} >"$t" 2>&1 || { sed 's/^/    /' "$t" >&2; rm -f "$t"; die "the image was not accepted. The running container was not touched."; }
  digest=$(sed -n 's/^vetted \(sha256:[0-9a-f]\{64\}\)$/\1/p' "$t")
  rm -f "$t"
  [ -n "$digest" ] || die "torproxy-update.sh --vet did not report a digest."
  docker pull -q "$IMAGE@$digest" >/dev/null || die "could not pull $IMAGE@$digest. The running container was not touched."
  ok "$digest: signature, attestations and provenance verified"

  step "Starting it from $FILE"
  install -d -m 0755 "$DIR"
  sed "s|$IMAGE@REPLACE_WITH_DIGEST|$IMAGE@$digest|" "$SRC/deploy/stack.yml" >"$FILE"
  if [ "$LAN_IP" != none ]; then
    # shellcheck disable=SC2016  # the ${...} belongs to compose
    sed -i 's|^\( *\)# - "${TORPROXY_LAN_IP:|\1- "${TORPROXY_LAN_IP:|' "$FILE"
    grep -q '^ *- "${TORPROXY_LAN_IP:' "$FILE" || die "deploy/stack.yml has no LAN port line to switch on."
  fi
  touch "$DIR/.env"
  chmod 0600 "$DIR/.env"
  sed -i '/^TORPROXY_LAN_IP=/d; /^COMPOSE_PROJECT_NAME=/d' "$DIR/.env"
  echo "COMPOSE_PROJECT_NAME=$PROJECT" >>"$DIR/.env"
  [ "$LAN_IP" = none ] || echo "TORPROXY_LAN_IP=$LAN_IP" >>"$DIR/.env"

  up() { docker compose -p "$PROJECT" -f "$FILE" up -d 2>&1; }
  undo() {
    case "$PLAN" in
      move)
        warn "putting the previous image back, in the same stack"
        # Its registry digest when it has one, else the local image.
        ref=$(docker image inspect -f '{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}' "$OLD_IMAGE" 2>/dev/null || true)
        ref=${ref:-$OLD_IMAGE}
        sed -i "s|$IMAGE@$digest|$ref|" "$FILE"
        up >/dev/null || warn "that failed too; redeploy the stack from its manager"
        mv "$FILE" "$FILE.failed"
        ;;
      replace)
        warn "putting the previous container back"
        docker compose -p "$PROJECT" -f "$FILE" down >/dev/null 2>&1 || true
        docker rename torproxy-replaced torproxy && docker start torproxy >/dev/null || warn "that failed; the old container is \"torproxy-replaced\""
        mv "$FILE" "$FILE.failed"
        ;;
      new)
        docker compose -p "$PROJECT" -f "$FILE" down >/dev/null 2>&1 || true
        mv "$FILE" "$FILE.failed"
        ;;
    esac
  }
  if [ "$PLAN" = replace ]; then
    ! docker inspect torproxy-replaced >/dev/null 2>&1 || die "a container named torproxy-replaced is left from an earlier run; remove it first."
    docker stop torproxy >/dev/null
    docker rename torproxy torproxy-replaced
  fi
  if ! out=$(up); then
    printf '%s\n' "$out" | tail -5 | sed 's/^/    /' >&2
    undo
    die "the container could not be started."
  fi
  note "waiting for it to reach the Tor network (a first start can take a few minutes)"
  if ! "$UPDATER" --check >/dev/null; then
    docker logs --tail 15 torproxy 2>&1 | sed 's/^/    /' >&2 || true
    undo
    die "the new container did not reach the Tor network (its last log lines are above)."
  fi
  ok "torproxy is running and reaches the Tor network"
  if [ "$PLAN" = replace ]; then docker rm torproxy-replaced >/dev/null; ok "old container removed"; fi
fi

# ------------------------------------------------------------------- first run
step "Running the updater once"
first_run() {
  "$UPDATER" 2>&1 | sed 's/^/    /' ||
    die "the updater did not finish; its message is above. The timer was not changed. After fixing it, run this again."
}
# An image that is due replaces the running container: ask first.
due=$("$UPDATER" --dry-run 2>&1) || { printf '%s\n' "$due" | sed 's/^/    /' >&2; die "the updater's check failed; its message is above. The timer was not changed."; }
if [ "$(conf_get MODE)" != notify ] && [[ "$due" == *"verified update available"* ]]; then
  printf '%s\n' "$due" | sed 's/^/    /'
  if ask "Install it now? (the proxy restarts; it goes back to the current image if the new one does not work)"; then first_run
  else note "not now; the daily timer will install it"; fi
else
  first_run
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
      printf '[Service]\nReadWritePaths="%s"\n' "$(dirname "$real")" >"$drop/compose-dir.conf"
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
  if curl -fsS -m 20 -d "torproxy-update: installed on $(hostname); updates and failures will be reported here" "$NOTIFY" >/dev/null 2>&1; then ok "test notification sent"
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
  echo "    sudo docker compose -p $PROJECT -f $FILE up -d"
fi
