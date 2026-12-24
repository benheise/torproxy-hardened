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
# Failing closed: the settings are validated first and all rules replaced in one
# step (iptables-restore), so a typo can't leave a half-built chain without its
# final DROP. If a setting is missing or invalid, or iptables refuses the rules,
# the script installs a chain that drops everything and exits 1: the LAN loses
# access, the host's own 127.0.0.1 clients keep it, and the failure is visible.
# Exit 3 means that not even that could be installed. The exception is an IFACE
# that does not exist: it may come up later, so it only gets a warning, and
# `check` fails.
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
BRIDGE=${BRIDGE:-} bad_bridge=""
ports=$PORT
CHAIN=TORPROXY-LAN
EGRESS=TORPROXY-EGRESS
TO_HOST=TORPROXY-TO-HOST
PRIVATE="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10"
cmd=${1:-apply}

ipt() { iptables -w "$@"; }
say() { echo "torproxy-lan-firewall: $*"; }

# The rules that send connections to our chains, as iptables prints them.
# Forwarded: DNATed connections by their original destination port (after DNAT
# the packet's port is the container's, and --ctstate DNAT leaves
# container-to-container traffic alone). Local: new connections to the port from
# anything but loopback.
forwarded() { echo "DOCKER-USER ${IFACE:+-i $IFACE }-p tcp -m conntrack --ctstate DNAT --ctorigdstport $1 --ctdir ORIGINAL -j $CHAIN"; }
local_to() { echo "INPUT ! -i lo -p tcp -m tcp --dport $1 -m conntrack --ctstate NEW -j $CHAIN"; }
# "! -o BRIDGE": traffic between containers on the same network also passes
# DOCKER-USER (br_netfilter) and must stay allowed, or nothing on the torproxy
# network could reach the proxy.
egress_forwarded() { echo "DOCKER-USER -i $BRIDGE ! -o $BRIDGE -m conntrack --ctstate NEW -j $EGRESS"; }
egress_local() { echo "INPUT -i $BRIDGE -m conntrack --ctstate NEW -j $TO_HOST"; }
# shellcheck disable=SC2046  # a rule is a list of words
is_there() { ipt -C $("$@") 2>/dev/null; } # RULE-FUNCTION [ARGUMENT]

# The rules of that kind which are there now, whatever version of this script or
# settings they come from.
jumps_to() { # TARGET
  for c in DOCKER-USER INPUT; do ipt -S "$c" 2>/dev/null | sed -n "s/^-A \(.* -j $1\)\$/\1/p"; done
}
egress_jumps() {
  jumps_to "$EGRESS"
  jumps_to "$TO_HOST"
  # Before the TORPROXY-TO-HOST chain, INPUT had a plain DROP for the same bridge.
  for b in $({ echo "$BRIDGE"; jumps_to "$EGRESS" | sed -n 's/^DOCKER-USER -i \([^ ]*\) .*/\1/p'; } | sort -u); do
    ipt -S INPUT | grep -xF -- "-A INPUT -i $b -m conntrack --ctstate NEW -j DROP" | sed 's/^-A //'
  done
}

# Each of these prints what is wrong. Leading zeros are refused because iptables
# reads 020 as octal 16, and /024 as /20.
valid_allow() { # every entry is a.b.c.d or a.b.c.d/8..32, octets 0-255
  [ -n "$ALLOW" ] || { say "ALLOW is empty" >&2; return 1; }
  for src in $ALLOW; do
    printf '%s\n' "$src" | awk -F'[./]' '
      !/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ || /(^|[.\/])0[0-9]/ { exit 1 }
      { for (i = 1; i <= 4; i++) if ($i > 255) exit 1
        if (NF == 5 && ($5 < 8 || $5 > 32)) exit 1 }' ||
      { say "ALLOW entry '$src' is not an IPv4 address or a CIDR of /8 or longer (without leading zeros)" >&2; return 1; }
  done
}
valid_port() {
  case $1 in *[!0-9]* | 0* | ??????*) return 1 ;; esac
  [ "$1" -le 65535 ]
}
valid_name() { # an interface name, or a prefix with iptables' "+" wildcard
  case $1 in *[!A-Za-z0-9_.:@+-]*) return 1 ;; esac
  [ "${#1}" -le 15 ]
}
# A bad PORT, IFACE or BRIDGE also gets the value that closes the most, for the
# rules that "apply" installs instead.
valid_settings() {
  bad=0
  valid_allow || bad=1
  valid_port "$PORT" || {
    say "PORT '$PORT' is not one port number" >&2
    # The default, those that the rules protect now, and every number in it that
    # is not part of an address (192.168.1.53:9050 must not close port 53, nor
    # must [2001:db8::53]:9050) or of a comment behind it.
    bad=1 ports=$({
      echo 9050
      jumps_to "$CHAIN" | sed -n 's/.* --\(ctorigdstport\|dport\) \([0-9]*\) .*/\2/p'
      printf '%s\n' "$PORT" | sed 's/#.*//; s/\[[^]:]*:[^]:]*:[^]]*\]//g; s/[0-9]\{1,3\}\(\.[0-9]\{1,3\}\)\{3\}//g' | tr -cs '0-9' '\n' | sed 's/^0*//'
    } | while read -r p; do ! valid_port "${p:-0}" || echo "$p"; done | sort -nu)
  }
  valid_name "$IFACE" || { bad=1; say "IFACE '$IFACE' is not one interface name" >&2; IFACE=""; }
  valid_name "$BRIDGE" || { bad=1; say "BRIDGE '$BRIDGE' is not one interface name; its rules are left as they were" >&2; BRIDGE="" bad_bridge=1; }
  return "$bad"
}

# Replace our chains and the rules that lead to them, in one step: there is no
# moment without them, and if any line is invalid nothing changes. With --noflush
# iptables-restore leaves the rest of the table alone. (-I puts a rule first.)
load() { # ALLOW-LIST (may be empty: drop everything)
  ipt -N DOCKER-USER 2>/dev/null || true   # Docker creates it too; either order works
  table=$(
    echo "*filter"
    echo ":$CHAIN - [0:0]"
    for src in $1; do echo "-A $CHAIN -s $src -j RETURN"; done
    echo "-A $CHAIN -j DROP"
    jumps_to "$CHAIN" | sed 's/^/-D /'
    [ -n "$bad_bridge" ] || egress_jumps | sed 's/^/-D /'
    for p in $ports; do echo "-I $(forwarded "$p")"; echo "-I $(local_to "$p")"; done
    if [ -n "$BRIDGE" ]; then
      echo ":$EGRESS - [0:0]"
      for net in $PRIVATE; do echo "-A $EGRESS -d $net -j DROP"; done
      echo ":$TO_HOST - [0:0]"
      echo "-A $TO_HOST -j DROP"
      echo "-I $(egress_forwarded)"
      echo "-I $(egress_local)"
    fi
    echo "COMMIT")   # (complete before iptables-restore starts, which locks the table)
  printf '%s\n' "$table" | iptables-restore -w --noflush || return 1
  [ -n "$BRIDGE$bad_bridge" ] || remove_chains "$EGRESS" "$TO_HOST"   # it was taken out of the settings
}
remove_chains() { for c in "$@"; do ipt -F "$c" 2>/dev/null && ipt -X "$c" || true; done; }

set -f   # the settings are words, not file name patterns
case $cmd in
  apply)
    # (The second try is for a rule that another program removed meanwhile.)
    if ! { valid_settings && { load "$ALLOW" || load "$ALLOW"; }; }; then
      if ! { load "" || load ""; }; then
        say "NO RULES COULD BE INSTALLED: port $PORT may be open to the whole LAN" >&2
        exit 3
      fi
      # shellcheck disable=SC2086  # a list, one port a line
      say "every LAN client is now DROPPED on port" $ports "until this is fixed" >&2
      exit 1
    fi
    if [ -n "$IFACE" ] && ! ip link show "$IFACE" >/dev/null 2>&1; then
      say "WARNING: interface $IFACE does not exist; nothing is filtered until it does (unset IFACE to filter every interface)" >&2
    fi
    say "port $PORT (${IFACE:-any interface}) allowed from: $ALLOW; every other client is dropped"
    if [ -n "$BRIDGE" ]; then say "containers on $BRIDGE can't open connections to private addresses or to this host"; fi
    ;;

  check)
    rc=0
    fail() { echo "FAIL  $*" >&2; rc=1; }
    before() { # CHAIN TARGET: the rules ahead of the first that jumps there, if one does
      ipt -S "$1" 2>/dev/null | awk -v t="$2" '$(NF-1) == "-j" && $NF == t { printf "%s", rules; exit } { rules = rules $0 "\n" }'
    }
    listeners=$(ss -Hltn "sport = :$PORT" 2>/dev/null | awk '{print $4}')
    # shellcheck disable=SC2086
    echo "listeners on port $PORT:" ${listeners:-none}
    for l in $listeners; do
      case $l in
        "*:$PORT"|"0.0.0.0:$PORT"|"[::]:$PORT") fail "$l is a wildcard listener; publish on explicit IPv4 addresses only" ;;
        "[::1]:$PORT") ;;
        "["*) fail "$l is an IPv6 listener, which these rules don't cover; publish on explicit IPv4 addresses only" ;;
      esac
    done
    if [ "$(ipt -S "$CHAIN" 2>/dev/null | tail -n 1)" = "-A $CHAIN -j DROP" ]; then
      echo "PASS  $CHAIN ends in DROP; allowed sources:" "$(ipt -S "$CHAIN" | sed -n 's/.* -s \([^ ]*\) -j RETURN/\1/p' | tr '\n' ' ')"
    else
      fail "$CHAIN is missing or does not end in DROP (run without arguments to install)"
    fi
    if is_there forwarded "$PORT"; then
      echo "PASS  DOCKER-USER sends published port $PORT (${IFACE:-any interface}) to $CHAIN"
    else
      fail "no DOCKER-USER rule for published port $PORT (${IFACE:-any interface})"
    fi
    if is_there local_to "$PORT"; then
      echo "PASS  INPUT sends non-loopback connections to port $PORT to $CHAIN"
    else
      fail "no INPUT rule for port $PORT"
    fi
    # A rule ahead of ours that accepts or returns, or jumps to a chain that may
    # accept, decides first: tailscaled puts its ts-forward chain at the top of
    # FORWARD, for example. Harmless are those that can't let such a connection
    # in: they only count or mark, or drop, or are for loopback, another protocol,
    # another port of this host, or connections that our rule let in before.
    ahead=$({ before FORWARD DOCKER-USER; before DOCKER-USER "$CHAIN"; before INPUT "$CHAIN"; } | awk -v port="$PORT" -v ours="^($EGRESS|$TO_HOST)\$" '
      function other_port(list,   n, i, r, p) { # none of 22 or 22,80:90 is ours
        n = split(list, r, ","); for (i = 1; i <= n; i++) { split(r[i] ":" r[i], p, ":"); if (p[1] <= port + 0 && port + 0 <= p[2]) return 0 }
        return 1 }
      $1 == "-A" {
        rule = $0
        gsub(/"([^"\\]|\\.)*"/, "")   # a comment, whose words may look like options
        if (/"/) { print rule; next }   # one with a line break in it: the target is on another line
        if (!/ -[jg] /) next
        for (i = 3; i < NF; i++) {
          if ($i == "-j" && ($(i+1) ~ /^(DROP|REJECT|LOG|NFLOG|MARK|CONNMARK|TCPMSS)$/ || $(i+1) ~ ours)) next
          if ($(i-1) == "!") continue
          if ($i == "-i" && $(i+1) == "lo") next
          if ($i == "-p" && $(i+1) != "tcp") next
          if ($i ~ /^--(ct)?state$/ && $(i+1) ~ /^(RELATED|ESTABLISHED|,)+$/) next
          if ($2 == "INPUT" && $i ~ /^--dports?$/ && other_port($(i+1))) next
        }
        print rule
      }')
    if [ -n "$ahead" ]; then
      fail "these rules run before the allow-list and may let other clients in:"
      printf '%s\n' "$ahead" | sed 's/^/        /' >&2
    fi
    if [ -n "$IFACE" ] && ! ip link show "$IFACE" >/dev/null 2>&1; then
      fail "interface $IFACE does not exist, so the DOCKER-USER rule matches nothing"
    fi
    if [ -n "$BRIDGE" ]; then
      if is_there egress_forwarded && is_there egress_local; then
        echo "PASS  new connections from $BRIDGE to private addresses and to this host are dropped"
      else
        fail "egress rules for $BRIDGE are missing"
      fi
      if ip link show "$BRIDGE" >/dev/null 2>&1; then :
      elif [ -n "$listeners" ]; then fail "the stack is up, but there is no bridge $BRIDGE, so these rules match nothing (com.docker.network.bridge.name in the stack)"
      else echo "WARN  bridge $BRIDGE does not exist (is the stack up?)" >&2; fi
    fi
    if ipt -S FORWARD | grep -q -- '-j DOCKER-USER$'; then :
    elif [ -n "$listeners" ]; then fail "FORWARD does not jump to DOCKER-USER, so nothing that Docker forwards is filtered (restart docker)"
    else echo "WARN  FORWARD does not jump to DOCKER-USER yet (Docker not started?)" >&2; fi
    exit "$rc"
    ;;

  remove)
    old=$({ jumps_to "$CHAIN"; egress_jumps; } | sed 's/^/-D /')
    printf '%s\n' "*filter" "$old" COMMIT | iptables-restore -w --noflush
    remove_chains "$CHAIN" "$EGRESS" "$TO_HOST"
    say "rules removed"
    ;;

  *) echo "usage: torproxy-lan-firewall.sh [apply|check|remove]" >&2; exit 2 ;;
esac
