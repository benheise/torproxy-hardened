#!/usr/bin/env bash
# Test deploy/lan-firewall/torproxy-lan-firewall.sh with the real iptables.
# Each case runs in a network namespace of its own, so this machine's rules are
# never touched. The first cases send real connections through a small network;
# the others read the rules.
#
#   sudo ci/test-lan-firewall.sh
#
# Needs root, iptables, iproute2 and python3.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $EUID == 0 ]] || { echo "test-lan-firewall.sh: needs root" >&2; exit 2; }
script=$PWD/deploy/lan-firewall/torproxy-lan-firewall.sh
top=$(mktemp -d)
trap 'rm -rf "$top"' EXIT
export script top

failed=0
tmp="" client="" device="" proxy=""   # set in each case: a folder, and a process in each host's namespace
t() { # DESCRIPTION FUNCTION [ARGUMENT...]: the function succeeds, in a new network namespace
  local what=$1; shift
  if unshare -n bash -c "set -euo pipefail; trap 'kill \$(jobs -p) 2>/dev/null || true' EXIT
      tmp=\$(mktemp -d '$top/XXXXXX'); export ALLOW='192.168.1.20 192.168.1.21'; $(declare -f); \"\$@\"" - "$@" > "$top/out" 2>&1
  then echo "ok    $what"; else failed=$((failed + 1)); echo "FAIL  $what"; sed 's/^/        /' "$top/out"; fi
}

# --- what the cases use
rules() { iptables -w -S "$@"; }
number_of() { rules | grep -c -- "$1" || true; }   # rules that match a pattern
fw() { echo "+ fw $*"; sh "$script" "$@"; }
exits() { local want=$1 rc=0; shift; "$@" || rc=$?; [[ $rc == "$want" ]] || { echo "exit $rc, not $want: $*"; return 1; }; }
stub() { # NAME BODY: a command that stands in for the real one from here on
  printf '#!/bin/sh\n%s\n' "$2" > "$tmp/$1"; chmod +x "$tmp/$1"; PATH=$tmp:$PATH
}
closed() { # PORT: both hooks are in place, and the chain is nothing but a DROP
  [[ "$(rules TORPROXY-LAN | tail -n +2)" == "-A TORPROXY-LAN -j DROP" ]]
  iptables -w -C INPUT ! -i lo -p tcp --dport "$1" -m conntrack --ctstate NEW -j TORPROXY-LAN
  iptables -w -C DOCKER-USER -p tcp -m conntrack --ctstate DNAT --ctorigdstport "$1" --ctdir ORIGINAL -j TORPROXY-LAN
}

# --- real connections
# This namespace is a Docker host: 192.168.1.10 on the LAN, and the proxy at
# 172.30.0.2 on the bridge br-torproxy, with port 9050 published as Docker does.
# On the LAN are an allowed client (.20) and another device (.30).
network() {
  local n pid
  echo 1 > /proc/sys/net/ipv4/ip_forward
  ip link set lo up
  for n in lan:192.168.1.10/24 br-torproxy:172.30.0.1/16; do ip link add "${n%%:*}" type bridge; ip addr add "${n#*:}" dev "${n%%:*}"; ip link set "${n%%:*}" up; done
  for n in client:lan:192.168.1.20/24:192.168.1.10 device:lan:192.168.1.30/24:192.168.1.10 proxy:br-torproxy:172.30.0.2/16:172.30.0.1; do
    IFS=: read -r name bridge address gateway <<<"$n"
    unshare -n sleep 60 & pid=$!
    until [[ "$(readlink "/proc/$pid/ns/net")" != "$(readlink /proc/self/ns/net)" ]]; do sleep 0.05; done
    declare -g "$name=$pid"
    ip link add "$name" type veth peer name eth0 netns "$pid"
    ip link set "$name" master "$bridge" up
    nsenter -t "$pid" -n sh -c "ip link set lo up; ip addr add $address dev eth0; ip link set eth0 up; ip route add default via $gateway"
  done
  iptables -w -N DOCKER-USER; iptables -w -A FORWARD -j DOCKER-USER
  iptables -w -t nat -A PREROUTING -d 192.168.1.10 -p tcp --dport 9050 -j DNAT --to-destination 172.30.0.2:9050
  serve "$proxy" 9050; serve "$device" 80; serve $$ 22
}
serve() { # PID PORT
  nsenter -t "$1" -n python3 -c 'import socket, sys
s = socket.create_server(("", int(sys.argv[1]))); print("up", flush=True)
while True: s.accept()[0].close()' "$2" > "$tmp/$1-$2" &
  until [[ -s "$tmp/$1-$2" ]]; do sleep 0.05; done
}
reaches() { # PID ADDRESS PORT
  nsenter -t "$1" -n python3 -c 'import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 1)' "$2" "$3" 2>/dev/null
}
allow_list() {
  network
  reaches "$client" 192.168.1.10 9050; reaches "$device" 192.168.1.10 9050   # without rules, anyone
  fw apply
  reaches "$client" 192.168.1.10 9050
  exits 1 reaches "$device" 192.168.1.10 9050
  fw remove
  reaches "$device" 192.168.1.10 9050
}
bad_settings_close_the_port() {
  network
  export ALLOW="192.168.1.020"
  exits 1 fw apply
  exits 1 reaches "$client" 192.168.1.10 9050
}
keeps_the_proxy_off_the_lan() {
  network
  reaches "$proxy" 192.168.1.30 80; reaches "$proxy" 172.30.0.1 22
  export BRIDGE=br-torproxy
  fw apply; fw check
  exits 1 reaches "$proxy" 192.168.1.30 80
  exits 1 reaches "$proxy" 172.30.0.1 22
  reaches "$client" 192.168.1.10 9050   # the proxy still answers its clients
}
t "a client in ALLOW gets through, another does not" allow_list
t "nobody gets through with bad settings" bad_settings_close_the_port
t "BRIDGE keeps the proxy off the LAN and the host" keeps_the_proxy_off_the_lan

# --- apply
loads_the_list() { fw apply; [[ "$(rules TORPROXY-LAN | tail -n 1)" == "-A TORPROXY-LAN -j DROP" ]]; [[ "$(number_of '-j RETURN')" == 2 ]]; fw check; }
twice_is_the_same() { fw apply; rules > "$tmp/once"; fw apply; rules | cmp - "$tmp/once"; [[ "$(number_of '-j TORPROXY-LAN')" == 2 ]]; }
replaces_the_list() { fw apply; ALLOW=192.168.1.30 fw apply; [[ "$(number_of '-j RETURN')" == 1 ]]; }
replaces_the_old_hook() {
  iptables -w -N DOCKER-USER; iptables -w -N TORPROXY-LAN
  iptables -w -A DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 9050 --ctdir ORIGINAL -j TORPROXY-LAN
  fw apply; [[ "$(rules DOCKER-USER | grep -c TORPROXY-LAN)" == 1 && "$(number_of '-i eth0')" == 0 ]]
}
leaves_other_rules() {
  iptables -w -N DOCKER-USER; iptables -w -A DOCKER-USER -s 203.0.113.7 -j DROP; iptables -w -A INPUT -p tcp --dport 22 -j ACCEPT
  fw apply; fw apply; fw remove; [[ "$(number_of '203.0.113.7\|dport 22')" == 2 ]]
}
survives_another_program() { # that inserts a rule right after ours
  stub iptables "$(command -v iptables) \"\$@\"; r=\$?; [ \"\$2 \$3\" != '-I DOCKER-USER' ] || $(command -v iptables) -w -I DOCKER-USER -s 203.0.113.7 -j DROP; exit \$r"
  fw apply; fw apply; [[ "$(rules DOCKER-USER | grep -c TORPROXY-LAN)" == 1 ]]
}
t "apply loads the list and ends in DROP" loads_the_list
t "apply again changes nothing" twice_is_the_same
t "a changed ALLOW replaces the old one" replaces_the_list
t "the one-interface rule of old versions is replaced" replaces_the_old_hook
t "other programs' rules stay" leaves_other_rules
t "a rule that another program inserts meanwhile does not unhook ours" survives_another_program

# --- failing closed
closes() { # PORT SETTING...
  local port=$1; shift
  export "${@?}"
  exits 1 fw apply; closed "$port"
}
t "closed: no ALLOW" closes 9050 ALLOW=
t "closed: a letter in an address" closes 9050 ALLOW=192.168.1.2o
t "closed: everyone" closes 9050 ALLOW=0.0.0.0/0
t "closed: IPv6" closes 9050 ALLOW=fd00::20
t "closed: a leading zero (octal to iptables)" closes 9050 ALLOW=192.168.1.020
t "closed: a leading zero that is no octal number" closes 9050 ALLOW=192.168.1.08
t "closed: a leading zero in the prefix" closes 9050 ALLOW=192.168.1.0/024
t "closed: an option" closes 9050 ALLOW=-n
t "closed: a file name pattern" closes 9050 'ALLOW=*'
t "closed: two ports" closes 9050 PORT=9050,9150
t "closed: a port with its protocol" closes 9150 PORT=9150/tcp
t "closed: no such port" closes 9050 PORT=99999
t "closed: two interfaces" closes 9050 "IFACE=eth0 wlan0"
t "closed: too long for an interface" closes 9050 IFACE=enx00e04c680001x
t "closed: a bad BRIDGE" closes 9050 "BRIDGE=br torproxy"
refused_by_iptables() { stub iptables-restore "grep -q 192.168.1.20 && exit 1; exec $(command -v iptables-restore) \"\$@\" <<E
*filter
:TORPROXY-LAN - [0:0]
-A TORPROXY-LAN -j DROP
COMMIT
E"; exits 1 fw apply; closed 9050; }
nothing_works() { stub iptables-restore "exit 1"; exits 3 fw apply; }
t "closed: a list that iptables refuses" refused_by_iptables
t "exit 3 when no rules can be installed" nothing_works

# --- BRIDGE
bridge_rules() { export BRIDGE=br-torproxy; fw apply; fw check; [[ "$(number_of 'br-torproxy')" == 2 ]]; }
bridge_removed() { BRIDGE=br-torproxy fw apply; fw apply; [[ "$(number_of 'br-torproxy\|EGRESS\|TO-HOST')" == 0 ]]; }
bridge_renamed() { BRIDGE=br-a fw apply; BRIDGE=br-b fw apply; [[ "$(number_of br-a)" == 0 && "$(number_of br-b)" == 2 ]]; }
bridge_mistyped() { BRIDGE=br-torproxy fw apply; BRIDGE="br torproxy" exits 1 fw apply; [[ "$(number_of 'br-torproxy')" == 2 ]]; }
bridge_upgraded() { iptables -w -A INPUT -i br-torproxy -m conntrack --ctstate NEW -j DROP; BRIDGE=br-torproxy fw apply; [[ "$(rules INPUT | grep -c br-torproxy)" == 1 ]]; }
t "BRIDGE adds its rules" bridge_rules
t "BRIDGE taken out again removes them" bridge_removed
t "BRIDGE renamed leaves no old rule" bridge_renamed
t "BRIDGE mistyped keeps the rules it had" bridge_mistyped
t "BRIDGE replaces the rule of old versions" bridge_upgraded
removes_everything() { BRIDGE=br-torproxy fw apply; fw remove; [[ "$(number_of 'TORPROXY\|br-torproxy')" == 0 ]]; }
t "remove leaves nothing of ours, without knowing BRIDGE" removes_everything

# --- check
no_rules() { exits 1 fw check; }
rule_ahead() { fw apply; iptables -w -I DOCKER-USER "$@"; exits "$want" fw check; }
chain_ahead() { fw apply; iptables -w -A FORWARD -j DOCKER-USER; fw check; iptables -w -N ts-forward; iptables -w -I FORWARD -j ts-forward; exits 1 fw check; }
listener() { stub ss "echo LISTEN 0 4096 $1 x"; fw apply; exits "$2" fw check; }
no_bridge() { export BRIDGE=br-gone; listener 192.168.1.10:9050 1; }
t "check fails without the rules" no_rules
want=1 t "check fails when a rule ahead of ours accepts" rule_ahead -s 192.168.1.0/24 -j ACCEPT
want=1 t "check fails when a rule ahead of ours returns" rule_ahead -s 192.168.1.0/24 -j RETURN
want=0 t "check passes with a DROP ahead of ours" rule_ahead -s 203.0.113.7 -j DROP
want=0 t "check passes with established connections accepted ahead of ours" rule_ahead -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
t "check fails when another chain runs before DOCKER-USER" chain_ahead
t "check passes with a listener on a LAN address" listener 192.168.1.10:9050 0
t "check passes with a listener on [::1]" listener "[::1]:9050" 0
t "check fails with a listener on every IPv4 address" listener 0.0.0.0:9050 1
t "check fails with a listener on every address" listener "[::]:9050" 1
t "check fails with a listener on an IPv6 address" listener "[2001:db8::10]:9050" 1
t "check fails when the stack is up without the BRIDGE" no_bridge

if (( failed )); then echo "test-lan-firewall.sh: $failed failed"; exit 1; fi
echo "test-lan-firewall.sh: all passed"
