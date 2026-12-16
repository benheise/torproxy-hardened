#!/usr/bin/env bash
# Check whether a client leaks DNS lookups around the Tor proxy.
#
#   scripts/dns-leak-canary.sh [COMMAND-TEMPLATE...]
#
# Each test makes one request through the proxy to a fresh, unique hostname
# (canary-<random>.example.com), then asks Pi-hole whether it saw a DNS query
# for that name. Through Tor (socks5h), the name is resolved by the exit, so
# Pi-hole must never see it; if it does, the client resolved the name itself
# and its upstream resolver learned the target.
#
# Scope: the only signal is Pi-hole's query log. A client that resolves over
# DNS-over-HTTPS, a hard-coded resolver or IPv6 leaks without Pi-hole seeing
# it and is reported as clean here; for such a client, capture port 53/853 on
# the wire as well (see docs/clients.md).
#
# Two built-in tests run first:
#   curl --socks5-hostname   must NOT leak (the correct client setting)
#   curl --socks5            MUST leak: a positive control proving this host
#                            resolves through Pi-hole and the check works. If
#                            the control doesn't leak, the result is
#                            inconclusive and the script fails.
# Then each COMMAND-TEMPLATE you pass, with {url} replaced by the canary URL
# and {proxy} by PROXY, e.g.
#   'proxychains4 -q curl -s {url}'
#   'python3 -c "import requests; requests.get(\"{url}\", proxies={\"https\": \"{proxy}\"}, timeout=30)"'
#
# Env:
#   PROXY            default socks5h://127.0.0.1:9050 (host:port taken from it)
#   PIHOLE_URL       Pi-hole v6 web/API base URL, e.g. http://127.0.0.1:8080
#   PIHOLE_PASSWORD  Pi-hole web password or app password
#   PIHOLE_INSECURE  1 to accept a self-signed Pi-hole certificate
#   CANARY_DOMAIN    default example.com (must be resolved via Pi-hole normally)
#   WAIT             seconds to let Pi-hole log the query (default 3)
#
# Run it on the machine whose clients you are checking; that machine must use
# Pi-hole as its resolver. Needs: bash, curl, jq, openssl.
set -euo pipefail

PROXY=${PROXY:-socks5h://127.0.0.1:9050}
: "${PIHOLE_URL:?PIHOLE_URL is required (e.g. http://127.0.0.1:8080)}"
: "${PIHOLE_PASSWORD:?PIHOLE_PASSWORD is required}"
CANARY_DOMAIN=${CANARY_DOMAIN:-example.com}
WAIT=${WAIT:-3}
hostport=${PROXY#*://}; hostport=${hostport##*@}

copts=(-sS --max-time 20)
[[ "${PIHOLE_INSECURE:-0}" == 1 ]] && copts+=(-k)

sid=$(curl "${copts[@]}" -X POST "$PIHOLE_URL/api/auth" -H 'Content-Type: application/json' \
  -d "$(jq -n --arg p "$PIHOLE_PASSWORD" '{password: $p}')" | jq -r '.session.sid // empty')
[[ -n "$sid" ]] || { echo "dns-leak-canary: Pi-hole login failed at $PIHOLE_URL" >&2; exit 2; }
logout() { curl "${copts[@]}" -X DELETE "$PIHOLE_URL/api/auth" -H "X-FTL-SID: $sid" >/dev/null 2>&1 || true; }
trap logout EXIT

seen() { # NAME -> number of queries Pi-hole logged for it
  curl "${copts[@]}" -G "$PIHOLE_URL/api/queries" -H "X-FTL-SID: $sid" \
    --data-urlencode "domain=$1" --data-urlencode "length=10" | jq '.queries | length'
}

failures=0
control_ok=1
run() { # EXPECT(leak|clean) LABEL TEMPLATE
  local expect=$1 label=$2 template=$3 name url cmd n
  name="canary-$(openssl rand -hex 6).$CANARY_DOMAIN"
  url="https://$name/"
  cmd=${template//\{url\}/$url}; cmd=${cmd//\{proxy\}/$PROXY}
  bash -c "$cmd" >/dev/null 2>&1 || true   # the request itself is expected to fail
  sleep "$WAIT"
  n=$(seen "$name")
  if [[ "$expect" == leak ]]; then
    if (( n > 0 )); then echo "PASS  control leaks as expected ($label)"
    else echo "FAIL  control did not reach Pi-hole ($label): is this host using Pi-hole? Result inconclusive."; control_ok=0; failures=$((failures + 1)); fi
  else
    if (( n > 0 )); then echo "LEAK  $label: Pi-hole saw $n query(s) for $name"; failures=$((failures + 1))
    else echo "PASS  no leak: $label"; fi
  fi
}

run clean "curl --socks5-hostname" "curl -s --max-time 30 --socks5-hostname $hostport {url}"
run leak  "curl --socks5 (resolves locally)" "curl -s --max-time 30 --socks5 $hostport {url}"
for t in "$@"; do run clean "$t" "$t"; done

echo
(( control_ok )) || { echo "dns-leak-canary: inconclusive (the positive control did not leak)"; exit 2; }
if (( failures )); then echo "dns-leak-canary: $failures leak(s)"; exit 1; fi
echo "dns-leak-canary: no leaks"
