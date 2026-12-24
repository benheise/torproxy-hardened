# Client configuration

Two client settings decide whether the proxy protects anything: where DNS is resolved, and which streams share a circuit. This image can't enforce either one. Arti has no setting that refuses IP-address requests (C tor's `SafeSocks`), and it can't tell one tool from another on the same machine.

## Always resolve through Tor (`socks5h`)

A client configured for `socks5://` usually resolves the hostname itself and hands the proxy an IP address. The lookup then goes to the machine's resolver (Pi-hole, then its upstream resolver) in cleartext, tied to your IP. Your traffic goes through Tor, but your resolver has already learned every target.

| Client | Setting |
|---|---|
| curl | `-x socks5h://HOST:9050` or `--socks5-hostname HOST:9050` (not `--socks5`) |
| Environment (`ALL_PROXY`, `HTTPS_PROXY`) | `socks5h://HOST:9050` |
| Python requests / httpx | `socks5h://HOST:9050` (`requests[socks]`; `socks5://` resolves locally) |
| proxychains-ng | `proxy_dns` enabled in `proxychains.conf` (the default; don't comment it out) |
| Firefox | SOCKS v5 proxy, and "Proxy DNS when using SOCKS v5" (`network.proxy.socks_remote_dns = true`) |
| git (HTTPS remotes) | `git config http.proxy socks5h://HOST:9050` |

For anything else, don't assume: test it with the canary below.

### Test for leaks: `scripts/dns-leak-canary.sh`

Run it on the machine whose clients you want to check, while that machine uses Pi-hole as its resolver. Each test requests a fresh `canary-<random>.example.com` through the proxy, then asks Pi-hole (v6 API) whether it saw a query for that name. Through Tor, the exit resolves the name, so Pi-hole must never see it. Pi-hole lists queries with a delay, so after each client the script makes a lookup of its own and waits until that one is listed (up to `WAIT` seconds, 15 by default).

```sh
PROXY=socks5h://192.168.1.10:9050 PIHOLE_URL=http://192.168.1.10:8080 PIHOLE_PASSWORD=... \
  scripts/dns-leak-canary.sh \
  'proxychains4 -q curl -s --max-time 30 {url}' \
  'python3 -c "import requests; requests.get(\"{url}\", proxies={\"https\": \"{proxy}\"}, timeout=30)"'
```

It always runs two built-in tests first:

- `curl --socks5`, which must leak. This is a positive control: it proves the machine really resolves through Pi-hole and the check can see a leak.
- `curl --socks5-hostname`, which must not leak.

The exit status is 0 if nothing leaked, 1 if at least one client did, and 2 if the check could not be made: a setting is not valid, the control didn't leak, a client could not be started, Pi-hole stopped answering, or nothing listens at the proxy's address.

What it can and can't show: the only signal is Pi-hole's query log. A leak that doesn't go through Pi-hole is invisible to it, and such a client is reported as clean: one that resolves over DNS-over-HTTPS, uses a hard-coded resolver, or goes out over IPv6 past Pi-hole. The positive control proves the machine's system resolver uses Pi-hole, not that the client under test does. For a client you don't trust to use the system resolver, also watch the wire while it runs (`sudo tcpdump -ni any 'port 53 or port 853'`) or check it on a machine whose only route out is the proxy.

Then it runs each command you pass, with `{url}` and `{proxy}` filled in. The requests themselves are expected to fail; only the DNS query matters. An app password works for `PIHOLE_PASSWORD`.

`ci/test-canary.sh` runs in CI, against a stand-in for Pi-hole. Tested in a sandbox against Pi-hole 2026.12.0 as well: `--socks5-hostname` and `-x socks5h://` don't leak; `--socks5` and `-x socks5://` are each reported as `LEAK`, also when the client gives up before Pi-hole has answered it.

## Separate unrelated activity (SOCKS usernames)

Arti puts two streams on the same circuit only if they share an isolation key: the listener, the client's source IP address, and the SOCKS username and password. Streams that share a key can share a circuit, and so an exit, for up to 10 minutes (`max_dirtiness`). An exit, or a destination watching timing, can then link them.

The defaults leave two gaps:

- Every tool on one workstation has the same source address, so they all share circuits unless they send different credentials.
- Every client on the Docker host itself (connecting to `127.0.0.1:9050`) reaches the container through docker-proxy from the Docker bridge gateway, so all of them count as one client.

Give each engagement, project or tool its own SOCKS username. The password can be anything; Arti doesn't check it, because these are isolation tokens, not credentials.

```sh
curl -x socks5h://eng-acme:x@HOST:9050 https://example.com/
curl -x socks5h://eng-globex:x@HOST:9050 https://example.com/     # different circuit
ALL_PROXY=socks5h://personal:x@HOST:9050 some-tool
```

In proxychains-ng, add the username and password to the `socks5` line (`socks5 HOST 9050 eng-acme x`). Firefox's manual proxy settings can't send a SOCKS username, so all Firefox traffic from one machine shares circuits. If you need per-site separation in a browser, use Tor Browser, which isolates circuits by site on its own.

## From another machine: prefer a tunnel to an open LAN port

The SOCKS protocol has no encryption and, with Arti, no authentication. If the proxy is published on the host's LAN address:

- Anything that can watch the LAN between your workstation and the host sees every target hostname and any plaintext you send, before it ever reaches Tor.
- The only access control is the source-address allow-list in `deploy/lan-firewall/`. A device that takes an allowed workstation's address (while it is off, or by ARP spoofing) is allowed.

For a handful of workstations, leave the port on loopback and tunnel to it:

```sh
ssh -N -L 9050:127.0.0.1:9050 user@pi        # then use socks5h://127.0.0.1:9050 on the workstation
```

SSH authenticates the workstation and encrypts the leg, and nothing is published on the LAN. WireGuard to the host does the same for several ports at once. One side effect: every tunnelled workstation reaches the container from the same address as the host's own tools, so separate them with SOCKS usernames (above).

## Exits can read plaintext

Tor encrypts traffic to the exit, not beyond it. An exit can read and modify anything that isn't TLS. Use HTTPS (or SSH, or another encrypted protocol) end to end. Treat `http://` targets and certificate warnings seen through Tor as possibly tampered with.
