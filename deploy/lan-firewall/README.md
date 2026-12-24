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

It fails closed. Every setting is validated first, and all rules are replaced in one step, so a typo can't leave a chain without its final `DROP`. With a missing or invalid setting, or when iptables refuses the rules, the script installs a chain that drops every LAN client and exits 1; clients on `127.0.0.1` keep working. If `PORT` is the invalid one, that closes port 9050, the port that was protected until then, and every number in the value that is not part of an address (an IPv6 address has to be in brackets for that) or of a comment (`#`). Exit 3 means that not even that could be installed, so the port may be open. Either way the unit shows as failed.

The exception is an `IFACE` that doesn't exist. The interface may come up later, so the script only warns, and until then forwarded connections are not filtered. `check` fails.

## Install (Raspberry Pi OS / Debian, Docker's default iptables backend)

```sh
cd deploy/lan-firewall     # in a clone of this repository
sudo install -m 0755 torproxy-lan-firewall.sh /usr/local/sbin/
sudo install -m 0644 torproxy-lan-firewall.service /etc/systemd/system/
sudo install -m 0644 torproxy-lan-firewall.default /etc/default/torproxy-lan-firewall
sudoedit /etc/default/torproxy-lan-firewall     # set ALLOW
sudo systemctl daemon-reload
sudo systemctl enable --now torproxy-lan-firewall
```

Set `ALLOW` to the specific clients that should use the proxy, and give those clients DHCP reservations. Every device inside an allowed CIDR can use your Tor client, so avoid allowing the whole subnet. Leave `IFACE` unset.

The unit runs before `docker.service` and is `PartOf` it, so the rules are in place before Docker publishes the port at boot and are re-applied when Docker restarts. If the unit fails on a bad setting, the port is closed to the LAN and the unit shows in `systemctl --failed`.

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

`check` exits 1 if:

- a listener on the port is a wildcard (`0.0.0.0`, `*` or `[::]`) or an IPv6 address;
- the chain is missing or doesn't end in `DROP`, or either hook is missing;
- a rule that runs before the allow-list, in `FORWARD`, `DOCKER-USER` or `INPUT`, may let other clients in (Tailscale puts a chain of its own at the top of `FORWARD`, for example);
- the stack is up, but `FORWARD` doesn't jump to `DOCKER-USER`, so nothing that Docker forwards is filtered;
- `IFACE` names an interface that doesn't exist;
- `BRIDGE` is set and its rules are missing, or the stack is up without a bridge of that name.

Then test from the network:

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

This applies to every container on that network. A container that joins it to use the proxy and also needs the LAN must have a second network for that. That includes DNS: with a resolver at a private address (the router, Pi-hole), names no longer resolve for containers that are on this network only. Arti doesn't need DNS, and a client that uses `socks5h://` leaves it to the proxy.

## Remove

```sh
sudo systemctl disable --now torproxy-lan-firewall
sudo sh -c '. /etc/default/torproxy-lan-firewall; export BRIDGE; /usr/local/sbin/torproxy-lan-firewall.sh remove'
```

Unpublish the LAN port in the stack first.

## Tested

`ci/test-lan-firewall.sh` runs in CI, with the real `iptables`: the rules, bad settings, two runs at once, rules of other programs and of older versions of this script, `check`, `remove`, and real connections through a small network of namespaces. It also passes with `iptables-legacy`.

By hand as well, with Docker 29.10, `iptables` 1.8.10 (nf_tables), the published image and a LAN on which the host has two interfaces:

- **Allow-list:** an allowed client connects. Another one times out, through the second interface too (without the rules it connects through either). Clients on the host's loopback are unaffected.
- **Containers:** one on another Docker network is dropped at the host's published address; one on the `torproxy` network reaches the proxy directly.
- **`BRIDGE`:** from the proxy's network, a LAN host, a host service and a container on another network are unreachable; a public address, the allowed LAN client and a peer on the same network still work.
- **Persistence:** the same results after a dockerd restart, and after a simulated boot (empty ruleset, script before dockerd).
- **A mistyped address:** exit 1, the client that was allowed is blocked, and loopback still works.
- **`check`** passes in the good state; **`remove`** leaves no rules.

Not tested: the unit under systemd on a Pi, ufw or firewalld alongside these rules, and IPv6 (not supported: publish on IPv4 only).

Docker's experimental nftables firewall backend has no `DOCKER-USER` chain. This script does not support it.
