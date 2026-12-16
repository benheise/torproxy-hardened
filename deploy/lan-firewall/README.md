# Opening torproxy to LAN clients

Publishing the SOCKS port on the host's LAN address makes it an open, unauthenticated anonymizer for every device that can reach it:

- Arti has no client allow-list. SOCKS usernames are stream-isolation tokens, not passwords.
- Docker DNATs published ports and forwards them, so ufw and other `INPUT`-chain rules never see the traffic.
- A bare `9050:9050` also makes docker-proxy listen on every IPv6 address, which goes through a different path again.

An IoT device or a compromised laptop that can reach the port gets anonymous egress that bypasses Pi-hole and any egress filtering, and it would never show up in the logs you check. So restrict it before you publish it.

Consider not publishing it at all. An allow-list by source address is the only control available here, and it has limits: a device that takes an allowed workstation's address is allowed, and the SOCKS leg between a workstation and this host is not encrypted, so anything that can watch the LAN sees every target hostname. For a few workstations, an SSH tunnel to the loopback port (`ssh -N -L 9050:127.0.0.1:9050 pi`) or WireGuard to the host avoids both; `docs/clients.md` has the details.

## What the script filters

`torproxy-lan-firewall.sh` sends new connections to the published port through one allow-list chain (`TORPROXY-LAN`), from two places:

| Path | Who uses it | Hook |
|---|---|---|
| Forwarded (DNATed by Docker) | LAN clients, on any interface; containers on other Docker networks | `DOCKER-USER` |
| Delivered to the host (docker-proxy) | Containers on the same or default bridge using the host's address; LAN clients if Docker's DNAT rules are ever missing | `INPUT`, non-loopback |

Not filtered: clients on the host itself using `127.0.0.1:9050`, and containers that reach the proxy directly on the `torproxy` network (`socks5h://torproxy:9050`). A container that connects to the host's published address instead is treated like a LAN client: join it to the `torproxy` network, or add its subnet to `ALLOW`.

The rules match the published port on every interface. A host with Ethernet and Wi-Fi on the same LAN answers for either address on both interfaces, so a rule tied to one interface leaves the other open (earlier versions of this script did that; re-running the current one replaces the old rule).

It fails closed. `ALLOW` is validated first and the chain is replaced atomically, so a typo can't leave a chain without its final `DROP`. With missing or invalid settings the script installs a chain that drops every LAN client and exits non-zero; clients on `127.0.0.1` keep working.

## Install (Raspberry Pi OS / Debian, Docker's default iptables backend)

```sh
sudo install -m 0755 torproxy-lan-firewall.sh /usr/local/sbin/
sudo install -m 0644 torproxy-lan-firewall.service /etc/systemd/system/
sudo install -m 0644 torproxy-lan-firewall.default /etc/default/torproxy-lan-firewall
sudoedit /etc/default/torproxy-lan-firewall     # set ALLOW
sudo systemctl daemon-reload
sudo systemctl enable --now torproxy-lan-firewall
```

Set `ALLOW` to the specific clients that should use the proxy, and give those clients DHCP reservations. Every device inside an allowed CIDR can use your Tor client, so avoid allowing the whole subnet. Leave `IFACE` unset.

The unit runs before `docker.service` and is `PartOf` it, so the rules are in place before Docker publishes the port at boot and are re-applied when Docker restarts. If the unit fails, the port is closed to the LAN and the unit shows in `systemctl --failed`.

## Publish the port

In the stack (`deploy/stack.yml`):

1. Set `TORPROXY_LAN_IP` to the host's LAN IPv4 address (the stack's `.env` file, or its environment variables in Portainer).
2. Uncomment the `${TORPROXY_LAN_IP:?…}:9050:9050` line.
3. Redeploy the stack.

Keep the `127.0.0.1:9050:9050` line too. Use explicit IPv4 addresses only, never a bare port.

## Verify

```sh
sudo sh -c '. /etc/default/torproxy-lan-firewall; export ALLOW PORT IFACE BRIDGE; /usr/local/sbin/torproxy-lan-firewall.sh check'
```

`check` exits 1 if a listener on the port is a wildcard (`0.0.0.0`, `*` or `[::]`), if the chain is missing or doesn't end in `DROP`, if either hook is missing, or if `IFACE` names an interface that doesn't exist. Then test from the network:

```sh
# From an allowed client: should print IsTor=true
curl -sS -x socks5h://check:x@<host-lan-ip>:9050 https://check.torproject.org/api/ip
# From a client NOT in ALLOW: should time out
curl -sS --max-time 10 -x socks5h://<host-lan-ip>:9050 https://check.torproject.org/api/ip
```

If the host has two interfaces on the LAN, run the second test against both addresses. The packet counters in `iptables -L TORPROXY-LAN -n -v` show accepted (`RETURN`) and dropped traffic.

## Optional: keep the proxy's network off the LAN

Arti parses data from Tor relays. If it were ever compromised, the attacker would be inside a container that can reach every device on the LAN, the host's own services (Pi-hole's admin page, a container manager's agent) and other containers, and would appear to them as the host.

Setting `BRIDGE` stops containers on the `torproxy` network from opening connections to private (RFC 1918), link-local and carrier-NAT addresses and to the host itself. Connections to public addresses (Tor relays), replies to LAN clients, and traffic between containers on the network keep working.

1. In the stack, uncomment `driver_opts: com.docker.network.bridge.name: br-torproxy` on the `torproxy` network and redeploy. Docker recreates the network, so stop the stacks that join it first.
2. Set `BRIDGE=br-torproxy` in `/etc/default/torproxy-lan-firewall` and `sudo systemctl restart torproxy-lan-firewall`.

This applies to every container on that network. A container that joins it to use the proxy and also needs the LAN must have a second network for that.

## Remove

```sh
sudo systemctl disable --now torproxy-lan-firewall
sudo sh -c '. /etc/default/torproxy-lan-firewall; export BRIDGE; /usr/local/sbin/torproxy-lan-firewall.sh remove'
```

Unpublish the LAN port in the stack first.

## Tested

On Docker 29.10 with `iptables` 1.8.10 (nf_tables), using network namespaces as a LAN on which the host has two interfaces (192.168.77.10 and .11):

- **The bypass this version closes:** with the previous single-interface rule, a client outside `ALLOW` connected through the second interface. With the current script it times out, by static neighbour entry and by normal ARP.
- **Allow-list:** an allowed client connects; loopback clients are unaffected.
- **Containers:** one on another Docker network is dropped at the host's published address; one on the `torproxy` network reaches the proxy directly.
- **Failing closed:** a mistyped address, `0.0.0.0/0`, an empty `ALLOW` and an IPv6 entry each exit 1 and leave a drop-all chain; the previously allowed client is then blocked and loopback still works.
- **`BRIDGE`:** from the proxy's network, a LAN host, a host service and a container on another network are unreachable; a public address, the allowed LAN client and a peer on the same network still work.
- **Persistence:** the rules survive a dockerd restart, and a simulated boot (empty ruleset, script before dockerd) gives the same results.
- **`check`** passes in the good state; **`remove`** leaves no rules.

Not tested: the unit under systemd on a Pi, ufw or firewalld alongside these rules, and IPv6 (not supported: publish on IPv4 only).

Docker's experimental nftables firewall backend has no `DOCKER-USER` chain. This script does not support it.
