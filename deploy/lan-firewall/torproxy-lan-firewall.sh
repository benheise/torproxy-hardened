#!/bin/sh
# Allow only listed LAN clients to reach torproxy's published SOCKS port.
#
#   torproxy-lan-firewall.sh          install or refresh the rules (idempotent)
#   torproxy-lan-firewall.sh check    show listeners and rules; exit 1 if the
#                                     port is reachable more widely than the
#                                     rules intend
#   torproxy-lan-firewall.sh remove   delete the rules
#
# Why here: Arti has no client allow-list (SOCKS usernames are isolation
# tokens, not passwords), and Docker's published ports are DNATed in the nat
# table and forwarded, so ufw and other INPUT-chain rules never see them. The
# restriction therefore lives in DOCKER-USER, the chain Docker creates for
# this purpose and never flushes.
#
# What is filtered (new connections to the published PORT):
#   - every forwarded connection that Docker DNATed from the published port,
#     whichever interface it arrived on. A host with Ethernet and Wi-Fi on the
#     same LAN answers for either address on both interfaces, so a rule tied
#     to one interface would leave the other one open;
#   - every connection to the port that reaches the host itself from a
#     non-loopback interface (INPUT). That is how containers on other Docker
#     networks reach the published address (through docker-proxy), and how LAN
#     clients would if Docker's DNAT rules were ever missing.
# Not filtered: clients on this host using 127.0.0.1, and containers that
# reach the proxy directly on the torproxy network. A container that connects
# to the host's published address instead is treated like a LAN client: join
# it to the torproxy network, or add its subnet to ALLOW.
#
# Failing closed: the allow-list is validated first and swapped in atomically
# (iptables-restore), so a typo can't leave a half-built chain without its
# final DROP. If the settings are missing or invalid, the script installs a
# chain that drops everything and exits non-zero: the LAN loses access, the
# host's own 127.0.0.1 clients keep it, and the failure is visible.
#
# IPv4 only, by design: publish the port on explicit IPv4 addresses
# ("127.0.0.1:9050:9050" and "<lan-ip>:9050:9050"). A bare "9050:9050" also
# makes docker-proxy listen on [::], which these rules don't cover. `check`
# fails if it finds a wildcard listener.
#
# Settings (environment, or /etc/default/torproxy-lan-firewall via systemd):
#   ALLOW   space-separated client IPv4 addresses or CIDRs (required). A
#           prefix shorter than /8 is refused.
#   PORT    published SOCKS port (default 9050)
#   IFACE   optional: filter forwarded connections on this interface only.
#           Leave it unset unless another interface must stay unfiltered.
#   BRIDGE  optional: the torproxy network's bridge interface (set
#           com.docker.network.bridge.name in the stack, e.g. br-torproxy).
#           When set, containers on that network can't open connections to
#           private, link-local or carrier-NAT addresses, or to the host: a
#           compromised proxy then can't reach the LAN, the host's services or
#           other containers. This applies to every container on that network.
#
# Needs iptables (with iptables-restore) and Docker's default iptables
# firewall backend: the DOCKER-USER chain does not exist with Docker's
# experimental nftables backend.
set -eu

ALLOW=${ALLOW:-}
PORT=${PORT:-9050}
IFACE=${IFACE:-}
BRIDGE=${BRIDGE:-}
CHAIN=TORPROXY-LAN
EGRESS=TORPROXY-EGRESS
PRIVATE="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10"
cmd=${1:-apply}

ipt() { iptables -w "$@"; }
say() { echo "torproxy-lan-firewall: $*"; }

# One rule per hook. Forwarded: DNATed connections by their original
# destination port (after DNAT the packet's port is the container's, and
# --ctstate DNAT leaves container-to-container traffic alone). Local: new
# connections to the port from anything but loopback.
hook_forward() {
  if [ -n "$IFACE" ]; then
    ipt "$@" DOCKER-USER -i "$IFACE" -p tcp -m conntrack --ctstate DNAT --ctorigdstport "$PORT" --ctdir ORIGINAL -j "$CHAIN"
  else
    ipt "$@" DOCKER-USER -p tcp -m conntrack --ctstate DNAT --ctorigdstport "$PORT" --ctdir ORIGINAL -j "$CHAIN"
  fi
}
hook_local() { ipt "$@" INPUT ! -i lo -p tcp --dport "$PORT" -m conntrack --ctstate NEW -j "$CHAIN"; }
# "! -o BRIDGE": traffic between containers on the same network also passes
# DOCKER-USER (br_netfilter) and must stay allowed, or nothing on the torproxy
# network could reach the proxy.
hook_egress_forward() { ipt "$@" DOCKER-USER -i "$BRIDGE" ! -o "$BRIDGE" -m conntrack --ctstate NEW -j "$EGRESS"; }
hook_egress_local() { ipt "$@" INPUT -i "$BRIDGE" -m conntrack --ctstate NEW -j DROP; }

# Put the current hook first, then delete every other rule in the chain that
# jumps to the same target (older versions hooked one interface only). The
# new rule is in place before an old one goes, so there is no open window.
rehook() { # BUILTIN-CHAIN TARGET INSERT-FUNCTION
  "$3" -I
  ipt -L "$1" --line-numbers -n | awk -v t="$2" '$2 == t && $1 != 1 { print $1 }' | sort -rn |
    while read -r n; do ipt -D "$1" "$n"; done
}
unhook() { # BUILTIN-CHAIN TARGET
  ipt -L "$1" --line-numbers -n 2>/dev/null | awk -v t="$2" '$2 == t { print $1 }' | sort -rn |
    while read -r n; do ipt -D "$1" "$n"; done
}

valid_allow() { # every entry is a.b.c.d or a.b.c.d/8..32, octets 0-255
  [ -n "$ALLOW" ] || { say "ALLOW is empty" >&2; return 1; }
  for src in $ALLOW; do
    echo "$src" | awk -F'[./]' '
      !/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ { exit 1 }
      { for (i = 1; i <= 4; i++) if ($i > 255) exit 1
        if (NF == 5 && ($5 < 8 || $5 > 32)) exit 1 }' ||
      { say "ALLOW entry '$src' is not an IPv4 address or a CIDR of /8 or longer" >&2; return 1; }
  done
}

# Replace our chains in one atomic step. With --noflush, iptables-restore
# leaves the rest of the table alone and rebuilds only the chains named here;
# if any line is invalid, nothing changes.
load() { # ALLOW-LIST (may be empty: drop everything)
  {
    echo "*filter"
    echo ":$CHAIN - [0:0]"
    for src in $1; do echo "-A $CHAIN -s $src -j RETURN"; done
    echo "-A $CHAIN -j DROP"
    if [ -n "$BRIDGE" ]; then
      echo ":$EGRESS - [0:0]"
      for net in $PRIVATE; do echo "-A $EGRESS -d $net -j DROP"; done
    fi
    echo "COMMIT"
  } | iptables-restore -w --noflush
}

install_hooks() {
  ipt -N DOCKER-USER 2>/dev/null || true   # Docker creates it too; either order works
  rehook DOCKER-USER "$CHAIN" hook_forward
  rehook INPUT "$CHAIN" hook_local
  if [ -n "$BRIDGE" ]; then
    rehook DOCKER-USER "$EGRESS" hook_egress_forward
    hook_egress_local -C 2>/dev/null || hook_egress_local -I
  fi
}

case $cmd in
  apply)
    if ! valid_allow; then
      load ""
      install_hooks
      say "invalid settings: every LAN client is now DROPPED on port $PORT until this is fixed" >&2
      exit 1
    fi
    load "$ALLOW"
    install_hooks
    if [ -n "$IFACE" ] && ! ip link show "$IFACE" >/dev/null 2>&1; then
      say "WARNING: interface $IFACE does not exist; nothing is filtered until it does (unset IFACE to filter every interface)" >&2
    fi
    say "port $PORT (${IFACE:-any interface}) allowed from: $ALLOW; every other client is dropped"
    if [ -n "$BRIDGE" ]; then say "containers on $BRIDGE can't open connections to private addresses or to this host"; fi
    ;;

  check)
    rc=0
    fail() { echo "FAIL  $*" >&2; rc=1; }
    listeners=$(ss -Hltn "sport = :$PORT" 2>/dev/null | awk '{print $4}')
    # shellcheck disable=SC2086
    echo "listeners on port $PORT:" ${listeners:-none}
    for l in $listeners; do
      case $l in
        "*:$PORT"|"0.0.0.0:$PORT"|"[::]:$PORT") fail "$l is a wildcard listener; publish on explicit IPv4 addresses only" ;;
      esac
    done
    if [ "$(ipt -S "$CHAIN" 2>/dev/null | tail -n 1)" = "-A $CHAIN -j DROP" ]; then
      echo "PASS  $CHAIN ends in DROP; allowed sources:" "$(ipt -S "$CHAIN" | sed -n 's/.* -s \([^ ]*\) -j RETURN/\1/p' | tr '\n' ' ')"
    else
      fail "$CHAIN is missing or does not end in DROP (run without arguments to install)"
    fi
    if hook_forward -C 2>/dev/null; then
      echo "PASS  DOCKER-USER sends published port $PORT (${IFACE:-any interface}) to $CHAIN"
    else
      fail "no DOCKER-USER rule for published port $PORT (${IFACE:-any interface})"
    fi
    if hook_local -C 2>/dev/null; then
      echo "PASS  INPUT sends non-loopback connections to port $PORT to $CHAIN"
    else
      fail "no INPUT rule for port $PORT"
    fi
    if [ -n "$IFACE" ] && ! ip link show "$IFACE" >/dev/null 2>&1; then
      fail "interface $IFACE does not exist, so the DOCKER-USER rule matches nothing"
    fi
    if [ -n "$BRIDGE" ]; then
      if hook_egress_forward -C 2>/dev/null && hook_egress_local -C 2>/dev/null; then
        echo "PASS  new connections from $BRIDGE to private addresses and to this host are dropped"
      else
        fail "egress rules for $BRIDGE are missing"
      fi
      ip link show "$BRIDGE" >/dev/null 2>&1 || echo "WARN  bridge $BRIDGE does not exist (is the stack up, with com.docker.network.bridge.name set?)" >&2
    fi
    if ! ipt -S FORWARD | grep -q -- '-j DOCKER-USER'; then
      echo "WARN  FORWARD does not jump to DOCKER-USER yet (Docker not started?)" >&2
    fi
    exit "$rc"
    ;;

  remove)
    unhook DOCKER-USER "$CHAIN"
    unhook INPUT "$CHAIN"
    unhook DOCKER-USER "$EGRESS"
    if [ -n "$BRIDGE" ]; then while hook_egress_local -C 2>/dev/null; do hook_egress_local -D; done; fi
    for c in "$CHAIN" "$EGRESS"; do ipt -F "$c" 2>/dev/null || true; ipt -X "$c" 2>/dev/null || true; done
    say "rules removed"
    ;;

  *) echo "usage: torproxy-lan-firewall.sh [apply|check|remove]" >&2; exit 2 ;;
esac
