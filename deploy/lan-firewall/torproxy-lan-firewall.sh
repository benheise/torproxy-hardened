#!/bin/sh
# Allow only listed LAN clients to reach torproxy's published SOCKS port.
#
#   torproxy-lan-firewall.sh          install or refresh the rules (idempotent)
#   torproxy-lan-firewall.sh check    show listeners and rules; exit 1 if the
#                                     port listens on a wildcard address or the
#                                     rules are missing
#   torproxy-lan-firewall.sh remove   delete the rules
#
# Why here: Arti has no client allow-list (SOCKS usernames are isolation
# tokens, not passwords), and Docker's published ports are DNATed in the nat
# table and forwarded, so ufw and other INPUT-chain rules never see them. The
# restriction therefore lives in DOCKER-USER, the chain Docker creates for
# this purpose and never flushes. Only traffic that arrives on IFACE for PORT
# is filtered: clients on this host (127.0.0.1) and containers on the torproxy
# network are unaffected.
#
# IPv4 only, by design: publish the port on explicit IPv4 addresses
# ("127.0.0.1:9050:9050" and "<lan-ip>:9050:9050"). A bare "9050:9050" also
# makes docker-proxy listen on [::], and that path goes through INPUT, not
# DOCKER-USER, so this script can't filter it. `check` fails if it finds one.
#
# Settings (environment, or /etc/default/torproxy-lan-firewall via systemd):
#   ALLOW   space-separated client IPv4 addresses or CIDRs (required)
#   IFACE   LAN interface (default eth0)
#   PORT    published SOCKS port (default 9050)
#
# Needs iptables with Docker's default iptables firewall backend (the
# DOCKER-USER chain does not exist with Docker's experimental nftables backend).
set -eu

IFACE=${IFACE:-eth0}
PORT=${PORT:-9050}
ALLOW=${ALLOW:-}
CHAIN=TORPROXY-LAN
cmd=${1:-apply}

ipt() { iptables -w "$@"; }
# Match on the connection's original destination port: after Docker's DNAT the
# packet's port is the container's, which may differ from the published one.
hook() { ipt "$1" DOCKER-USER -i "$IFACE" -p tcp -m conntrack --ctorigdstport "$PORT" --ctdir ORIGINAL -j "$CHAIN"; }

case $cmd in
  apply)
    if [ -z "$ALLOW" ]; then
      echo "torproxy-lan-firewall: ALLOW is empty; refusing to install a rule that blocks everyone" >&2
      exit 1
    fi
    for src in $ALLOW; do
      case $src in
        *:*) echo "torproxy-lan-firewall: $src is IPv6; this script filters IPv4 only" >&2; exit 1 ;;
      esac
    done
    ipt -N DOCKER-USER 2>/dev/null || true           # Docker creates it too; either order works
    ipt -N "$CHAIN" 2>/dev/null || ipt -F "$CHAIN"   # rebuild our chain from scratch
    for src in $ALLOW; do
      ipt -A "$CHAIN" -s "$src" -j RETURN
    done
    ipt -A "$CHAIN" -j DROP
    hook -C 2>/dev/null || hook -I
    echo "torproxy-lan-firewall: $IFACE:$PORT allowed from: $ALLOW; everything else on $IFACE dropped"
    ;;

  check)
    rc=0
    listeners=$(ss -Hltn "sport = :$PORT" 2>/dev/null | awk '{print $4}')
    echo "listeners on port $PORT:" ${listeners:-none}
    for l in $listeners; do
      case $l in
        "*:$PORT"|"0.0.0.0:$PORT"|"[::]:$PORT")
          echo "FAIL  $l is a wildcard listener; publish on explicit IPv4 addresses only" >&2; rc=1 ;;
      esac
    done
    if hook -C 2>/dev/null; then
      echo "PASS  DOCKER-USER sends $IFACE:$PORT to $CHAIN"
      ipt -S "$CHAIN"
      ipt -L DOCKER-USER -n -v --line-numbers
    else
      echo "FAIL  no DOCKER-USER rule for $IFACE:$PORT (run without arguments to install)" >&2; rc=1
    fi
    if ! ipt -S FORWARD | grep -q -- '-j DOCKER-USER'; then
      echo "WARN  FORWARD does not jump to DOCKER-USER yet (Docker not started?)" >&2
    fi
    exit "$rc"
    ;;

  remove)
    while hook -C 2>/dev/null; do hook -D; done
    ipt -F "$CHAIN" 2>/dev/null || true
    ipt -X "$CHAIN" 2>/dev/null || true
    echo "torproxy-lan-firewall: rules removed"
    ;;

  *) echo "usage: torproxy-lan-firewall.sh [apply|check|remove]" >&2; exit 2 ;;
esac
