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
one_interface_only() { # the device is on another network, which IFACE leaves alone
  network
  ip link add other type bridge; ip addr add 192.168.2.10/24 dev other; ip link set other up; ip link set device master other
  nsenter -t "$device" -n sh -c 'ip addr flush dev eth0; ip addr add 192.168.2.30/24 dev eth0; ip route add default via 192.168.2.10'
  fw apply
  exits 1 reaches "$device" 192.168.1.10 9050
  export IFACE=lan ALLOW=192.168.1.21
  fw apply; fw check
  reaches "$device" 192.168.1.10 9050
  exits 1 reaches "$client" 192.168.1.10 9050
}
t "a client in ALLOW gets through, another does not" allow_list
t "IFACE filters that interface and no other" one_interface_only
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
two_at_once() {
  local i pid
  iptables -w -N DOCKER-USER; for i in 1 2 3 4 5 6; do iptables -w -A DOCKER-USER -s "203.0.113.$i" -j DROP; iptables -w -A INPUT -s "203.0.113.$i" -j DROP; done
  for i in 1 2 3 4; do fw apply & pid=$!; fw apply; wait "$pid"; done
  [[ "$(number_of 203.0.113)" == 12 && "$(number_of '-j TORPROXY-LAN')" == 2 ]]
}
comes_first() { # also before the RETURN that Docker 28 has in DOCKER-USER
  iptables -w -N DOCKER-USER; iptables -w -A DOCKER-USER -j RETURN; iptables -w -A INPUT -p tcp --dport 9050 -j ACCEPT
  BRIDGE=br-torproxy fw apply; fw check
  [[ "$(rules DOCKER-USER | tail -n 1)" == "-A DOCKER-USER -j RETURN" && "$(rules INPUT | tail -n 1)" == *"--dport 9050 -j ACCEPT" ]]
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
t "our rules come before the ones that are there" comes_first
t "other programs' rules stay" leaves_other_rules
t "also when two of it run at once" two_at_once
t "a rule that another program inserts meanwhile does not unhook ours" survives_another_program

# --- failing closed
closes() { # PORT SETTING...
  local port=$1; shift
  export "${@?}"
  exits 1 fw apply; closed "$port"
}
t "closed: no ALLOW" closes 9050 ALLOW=
t "closed: a letter in an address" closes 9050 ALLOW=192.168.1.2o
t "closed: a leading zero in the second address" closes 9050 "ALLOW=192.168.1.20 192.168.1.020"
t "closed: everyone" closes 9050 ALLOW=0.0.0.0/0
t "closed: IPv6" closes 9050 ALLOW=fd00::20
t "closed: a leading zero (octal to iptables)" closes 9050 ALLOW=192.168.1.020
t "closed: a leading zero that is no octal number" closes 9050 ALLOW=192.168.1.08
t "closed: a leading zero in the prefix" closes 9050 ALLOW=192.168.1.0/024
t "closed: an option" closes 9050 ALLOW=-n
t "closed: a file name pattern" closes 9050 'ALLOW=*'
t "closed: two ports, the first" closes 9050 PORT=9050,9150
t "closed: two ports, the second" closes 9150 PORT=9050,9150
t "closed: a port with its protocol" closes 9150 PORT=9150/tcp
t "closed: a port with its address" closes 9150 PORT=192.168.1.53:9150
closes_only() { PORT=$1 exits 1 fw apply; [[ "$(rules INPUT | sed -n 's/.*--dport \([0-9]*\) .*/\1/p' | sort -n | paste -sd' ')" == "$2" ]]; }
the_port_it_had() {
  PORT=9150 fw apply; PORT=x exits 1 fw apply; closed 9150; closed 9050
  PORT=9150 fw apply; [[ "$(number_of 9050)" == 0 && "$(number_of 'port 9150 ')" == 2 ]]
}
t "and not the numbers of the address" closes_only 192.168.1.53:9150 "9050 9150"
t "nor those of an IPv6 address" closes_only "[2001:db8::53]:9150" "9050 9150"
t "nor those of a comment" closes_only "9150 # was 22" "9050 9150"
t "but also a list in brackets" closes_only "[9150, 9250]" "9050 9150 9250"
t "closed: the port that the rules were for, until PORT is right again" the_port_it_had
t "closed: no such port" closes 9050 PORT=99999
t "closed: two interfaces" closes 9050 "IFACE=eth0 wlan0"
t "closed: too long for an interface" closes 9050 IFACE=enx00e04c680001x
t "closed: a bad BRIDGE" closes 9050 "BRIDGE=br torproxy"
refused_by_iptables() {
  stub iptables-restore "cat > $tmp/table; ! grep -q 192.168.1.20 $tmp/table || exit 1; exec $(command -v iptables-restore) \"\$@\" < $tmp/table"
  exits 1 fw apply; closed 9050
}
nothing_works() { stub iptables-restore "exit 1"; exits 3 fw apply; }
t "closed: a list that iptables refuses" refused_by_iptables
t "exit 3 when no rules can be installed" nothing_works

# --- BRIDGE
bridge_rules() {
  export BRIDGE=br-torproxy; fw apply; fw check; [[ "$(number_of 'br-torproxy')" == 2 ]]
  rules DOCKER-USER | grep -xF -- "-A DOCKER-USER -i br-torproxy ! -o br-torproxy -m conntrack --ctstate NEW -j TORPROXY-EGRESS"
  [[ "$(rules TORPROXY-EGRESS | sed -n 's/.* -d \(.*\) -j DROP$/\1/p' | sort | paste -sd' ')" == "10.0.0.0/8 100.64.0.0/10 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16" ]]
}
bridge_removed() { BRIDGE=br-torproxy fw apply; fw apply; [[ "$(number_of 'br-torproxy\|EGRESS\|TO-HOST')" == 0 ]]; }
bridge_renamed() { BRIDGE=br-a fw apply; BRIDGE=br-b fw apply; [[ "$(number_of br-a)" == 0 && "$(number_of br-b)" == 2 ]]; }
bridge_mistyped() { BRIDGE=br-torproxy fw apply; BRIDGE="br torproxy" exits 1 fw apply; [[ "$(number_of 'br-torproxy')" == 2 ]]; }
old_version() { # what this script installed before it had the chain TORPROXY-TO-HOST; and a rule of someone else
  iptables -w -N DOCKER-USER; iptables -w -N TORPROXY-EGRESS; iptables -w -A TORPROXY-EGRESS -d 10.0.0.0/8 -j DROP
  iptables -w -I DOCKER-USER -i br-torproxy ! -o br-torproxy -m conntrack --ctstate NEW -j TORPROXY-EGRESS
  iptables -w -A INPUT -i br-torproxy -m conntrack --ctstate NEW -j DROP; iptables -w -A INPUT -i wan -m conntrack --ctstate NEW -j DROP
}
bridge_upgraded() { old_version; "$@"; [[ "$(rules INPUT | grep -c br-torproxy)" == "${left:-0}" && "$(number_of 'i wan')" == 1 ]]; }
t "BRIDGE adds its rules" bridge_rules
t "BRIDGE taken out again removes them" bridge_removed
t "BRIDGE renamed leaves no old rule" bridge_renamed
t "BRIDGE mistyped keeps the rules it had" bridge_mistyped
BRIDGE=br-torproxy left=1 t "BRIDGE replaces the rule of old versions" bridge_upgraded fw apply
BRIDGE=br-new t "also when it was renamed since" bridge_upgraded fw apply
t "or taken out" bridge_upgraded fw apply
t "or when all rules are removed" bridge_upgraded fw remove
removes_everything() { BRIDGE=br-torproxy fw apply; fw remove; fw remove; [[ "$(number_of 'TORPROXY\|br-torproxy')" == 0 ]]; }
t "remove leaves nothing of ours, without knowing BRIDGE" removes_everything

# --- check
# After "apply", "check" passes; and it fails, for this reason, once a command broke something.
broken() { # TEXT COMMAND...
  iptables -w -N DOCKER-USER; iptables -w -A FORWARD -j DOCKER-USER; fw apply; fw check
  "${@:2}"; exits 1 fw check 2>&1 | tee "$tmp/said"; grep -qF -- "$1" "$tmp/said"
}
harmless() { fw apply; "$@"; fw check; }
listener() { stub ss "echo LISTEN 0 4096 $1 x"; iptables -w -N DOCKER-USER; iptables -w -A FORWARD -j DOCKER-USER; fw apply; exits "$2" fw check; }
no_rules() { exits 1 fw check; }
no_bridge() { export BRIDGE=br-gone; listener 192.168.1.10:9050 1; }
no_interface() { export IFACE=lo; fw apply; fw check; export IFACE=eth9; fw apply; exits 1 fw check; }
no_forward() { listener 192.168.1.10:9050 0; iptables -w -D FORWARD -j DOCKER-USER; exits 1 fw check; }
t "check fails without the rules" no_rules
t "check fails when the chain does not end in DROP" broken "does not end in DROP" iptables -w -D TORPROXY-LAN -j DROP
t "check fails without the DOCKER-USER rule" broken "no DOCKER-USER rule" iptables -w -D DOCKER-USER 1
t "check fails without the INPUT rule" broken "no INPUT rule" iptables -w -D INPUT 1
t "check fails when IFACE does not exist" no_interface
for chain in DOCKER-USER INPUT; do
  t "check fails when a rule ahead of ours accepts: $chain" broken "$chain -s 192.168.1.0/24 -j ACCEPT" iptables -w -I "$chain" -s 192.168.1.0/24 -j ACCEPT
  t "or returns" broken "$chain -s 192.168.1.0/24 -j RETURN" iptables -w -I "$chain" -s 192.168.1.0/24 -j RETURN
  t "or accepts what is new" broken "! --ctstate RELATED,ESTABLISHED -j ACCEPT" iptables -w -I "$chain" -m conntrack ! --ctstate RELATED,ESTABLISHED -j ACCEPT
  t "check passes with a DROP ahead of ours: $chain" harmless iptables -w -I "$chain" -s 203.0.113.7 -j DROP
  t "or an ACCEPT for established connections" harmless iptables -w -I "$chain" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
done
t "check fails when INPUT accepts a range with our port first" broken "--dports 22,9000:9100" iptables -w -I INPUT -p tcp -m multiport --dports 22,9000:9100 -j ACCEPT
t "check passes when INPUT accepts other ports first" harmless iptables -w -I INPUT -p tcp -m multiport --dports 22,80:90 -j ACCEPT
t "or loopback" harmless iptables -w -I INPUT -i lo -j ACCEPT
t "or another protocol" harmless iptables -w -I INPUT -p udp -j ACCEPT
t "check fails when it accepts our port first, whatever the comment says" broken 'or -i lo too" -j ACCEPT' iptables -w -I INPUT -p tcp --dport 9050 -m comment --comment 'was "-j DROP", or -i lo too' -j ACCEPT
t "or when a line break in the comment hides what it does" broken "these rules run before the allow-list" iptables -w -I DOCKER-USER -s 192.168.1.0/24 -m comment --comment $'for -i lo\nonly' -j RETURN
t "check passes with a rule that only counts" harmless iptables -w -I INPUT -s 192.168.1.0/24
t "or only sets the segment size" harmless iptables -w -I DOCKER-USER -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
t "check fails when another chain runs before DOCKER-USER" broken "FORWARD -j ts-forward" sh -c "iptables -w -N ts-forward; iptables -w -I FORWARD -j ts-forward"
t "check fails when the stack is up and FORWARD skips DOCKER-USER" no_forward
t "check passes with a listener on a LAN address" listener 192.168.1.10:9050 0
t "check passes with a listener on [::1]" listener "[::1]:9050" 0
t "check fails with a listener on every IPv4 address" listener 0.0.0.0:9050 1
t "check fails with a listener on every address" listener "[::]:9050" 1
t "check fails with a listener on an IPv6 address" listener "[2001:db8::10]:9050" 1
t "check fails when the stack is up without the BRIDGE" no_bridge
BRIDGE=br-torproxy t "check fails without the BRIDGE rules" broken "egress rules for br-torproxy are missing" iptables -w -D INPUT 1

if (( failed )); then echo "test-lan-firewall.sh: $failed failed"; exit 1; fi
echo "test-lan-firewall.sh: all passed"
