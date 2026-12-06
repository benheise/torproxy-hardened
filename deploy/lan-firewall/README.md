# Opening torproxy to LAN clients

Publishing the SOCKS port on the host's LAN address makes it an open, unauthenticated anonymizer for every device that can reach it:

- Arti has no client allow-list. SOCKS usernames are stream-isolation tokens, not passwords.
- Docker DNATs published ports and forwards them, so ufw and other `INPUT`-chain rules never see the traffic.
- A bare `9050:9050` also makes docker-proxy listen on every IPv6 address, which goes through a different path again.

An IoT device or a compromised laptop that can reach the port gets anonymous egress that bypasses Pi-hole and any egress filtering, and it would never show up in the logs you check. So restrict it before you publish it.

The rules live in Docker's `DOCKER-USER` chain, which Docker creates for this purpose and never flushes. Only traffic arriving on the LAN interface for the SOCKS port is filtered. Clients on the host itself (`127.0.0.1:9050`) and containers on the `torproxy` network are unaffected.

## Install (Raspberry Pi OS / Debian, Docker's default iptables backend)

```sh
sudo install -m 0755 torproxy-lan-firewall.sh /usr/local/sbin/
sudo install -m 0644 torproxy-lan-firewall.service /etc/systemd/system/
sudo install -m 0644 torproxy-lan-firewall.default /etc/default/torproxy-lan-firewall
sudoedit /etc/default/torproxy-lan-firewall     # set ALLOW and IFACE
sudo systemctl daemon-reload
sudo systemctl enable --now torproxy-lan-firewall
```

Set `ALLOW` to the specific clients that should use the proxy, and give those clients DHCP reservations. Every device inside an allowed CIDR can use your Tor client, so avoid allowing the whole subnet.

The unit runs before `docker.service`, so the port is never reachable unfiltered at boot. It is also `PartOf=docker.service`, so it re-applies when Docker restarts. Re-running it is safe: it rebuilds its own `TORPROXY-LAN` chain each time.

## Publish the port

In the Portainer stack (`deploy/portainer-stack.yml`):

1. Add the environment variable `TORPROXY_LAN_IP` with the host's LAN IPv4 address.
2. Uncomment the `${TORPROXY_LAN_IP:?…}:9050:9050` line.
3. Update the stack.

Keep the `127.0.0.1:9050:9050` line too. Use explicit IPv4 addresses only, never a bare port.

## Verify

```sh
sudo /usr/local/sbin/torproxy-lan-firewall.sh check
```

`check` lists the listeners on the port and exits 1 if any is a wildcard (`0.0.0.0`, `*` or `[::]`), or if the `DOCKER-USER` rule is missing. Then test from the network:

```sh
# From an allowed client: should print the exit's IsTor=true
curl -sS -x socks5h://check:x@<pi-lan-ip>:9050 https://check.torproject.org/api/ip
# From a client NOT in ALLOW: should time out
curl -sS --max-time 10 -x socks5h://<pi-lan-ip>:9050 https://check.torproject.org/api/ip
```

The packet counters in `iptables -L TORPROXY-LAN -n -v` show the accepted (`RETURN`) and dropped traffic.

## Remove

```sh
sudo systemctl disable --now torproxy-lan-firewall
sudo /usr/local/sbin/torproxy-lan-firewall.sh remove
```

Unpublish the LAN port in the stack first.

## Tested

The script and its boot ordering were tested on Docker 29.10 with `iptables` 1.8.10 (nf_tables), using a network namespace as the LAN:

- an allowed source connects, and a second source on the same subnet times out;
- loopback clients are unaffected;
- the rules survive a Docker restart;
- with an empty ruleset (a simulated boot), installing the rules before dockerd starts gives the same result;
- `check` flags a wildcard listener;
- `remove` cleans up.

Docker's experimental nftables firewall backend has no `DOCKER-USER` chain. This script does not support it.
