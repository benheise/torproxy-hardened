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
#   curl --socks5            MUST leak: a positive control proving this host
#                            resolves through Pi-hole and the check works. If
#                            the control doesn't leak, the result is
#                            inconclusive and the script fails.
#   curl --socks5-hostname   must NOT leak (the correct client setting)
# Then each COMMAND-TEMPLATE you pass, with {url} replaced by the canary URL
# and {proxy} by PROXY, e.g.
#   'proxychains4 -q curl -s {url}'
#   'python3 -c "import requests; requests.get(\"{url}\", proxies={\"https\": \"{proxy}\"}, timeout=30)"'
# The request itself is expected to fail, because the name doesn't exist. The
# last line a client printed on standard error is shown, so that you can tell
# "host not found" from a client that never got as far as the request.
#
# Exit status: 0 no leaks, 1 at least one leak, 2 inconclusive.
#
# Env:
#   PROXY            default socks5h://127.0.0.1:9050 (host:port taken from it)
#   PIHOLE_URL       Pi-hole v6 web/API base URL, e.g. http://127.0.0.1:8080
#   PIHOLE_PASSWORD  Pi-hole web password or app password
#   PIHOLE_INSECURE  1 to accept a self-signed Pi-hole certificate
#   CANARY_DOMAIN    default example.com (must be resolved via Pi-hole normally)
#   WAIT             the most seconds to wait for Pi-hole to list a query
#                    (default 15)
#
# Run it on the machine whose clients you are checking; that machine must use
# Pi-hole as its resolver. Needs: bash, curl, jq, openssl.
set -euo pipefail

PROXY=${PROXY:-socks5h://127.0.0.1:9050}
: "${PIHOLE_URL:?PIHOLE_URL is required (e.g. http://127.0.0.1:8080)}"
: "${PIHOLE_PASSWORD:?PIHOLE_PASSWORD is required}"
CANARY_DOMAIN=${CANARY_DOMAIN:-example.com}
WAIT=${WAIT:-15}
hostport=${PROXY#*://}; hostport=${hostport##*@}; hostport=${hostport%%/*}

inconclusive() { echo "dns-leak-canary: inconclusive: $*" >&2; exit 2; }
[[ "$WAIT" =~ ^[0-9]{1,5}$ ]] || inconclusive "WAIT must be a whole number of seconds"

copts=(-sS --max-time 20)
[[ "${PIHOLE_INSECURE:-0}" == 1 ]] && copts+=(-k)

# The password and the session id stay off the command line, where every user of
# this machine could read them, and out of the environment of the clients.
sid=$(PASSWORD=$PIHOLE_PASSWORD jq -n '{password: env.PASSWORD}' |
  curl "${copts[@]}" -X POST "$PIHOLE_URL/api/auth" -H 'Content-Type: application/json' -d @- |
  jq -r '.session.sid // empty') || sid=""
[[ -n "$sid" ]] || { echo "dns-leak-canary: Pi-hole login failed at $PIHOLE_URL" >&2; exit 2; }
unset PIHOLE_PASSWORD
api() { curl "${copts[@]}" -f -H @<(printf 'X-FTL-SID: %s\n' "$sid") "$@"; }
logout() { api -X DELETE "$PIHOLE_URL/api/auth" >/dev/null 2>&1 || true; }
trap logout EXIT

seen() { # NAME -> number of queries Pi-hole lists for it; fails on any other answer
  api -G "$PIHOLE_URL/api/queries" --data-urlencode "domain=$1" --data-urlencode "length=10" |
    jq 'if (.queries | type) == "array" then .queries | length else error("no list of queries") end'
}
new_name() { echo "canary-$(openssl rand -hex 6).$CANARY_DOMAIN"; }

# Pi-hole lists lookups in the order they came, a second or so late. So once it
# lists one that this host has just made, it lists every earlier one too.
control="curl --socks5 (resolves locally)"
catch_up() {
  local name n end=$((SECONDS + 10#$WAIT))
  name=$(new_name)
  curl -s --max-time 30 --socks5 "$hostport" "https://$name/" >/dev/null 2>&1 || true
  while true; do
    n=$(seen "$name") || inconclusive "Pi-hole did not say which lookups it saw"
    (( n == 0 )) || return 0
    (( SECONDS < end )) || return 1
    sleep 0.5
  done
}

leaks=0
not_run=0
check() { # LABEL TEMPLATE
  local label=$1 template=$2 name cmd err n rc=0
  name=$(new_name)
  cmd=${template//\{url\}/https://$name/}; cmd=${cmd//\{proxy\}/$PROXY}
  err=$(bash -c "$cmd" 2>&1 >/dev/null) || rc=$?
  err=${err##*$'\n'}
  if (( rc == 126 || rc == 127 )); then
    echo "FAIL  could not run: $label ($err)"; not_run=$((not_run + 1)); return
  fi
  catch_up || inconclusive "Pi-hole no longer lists this host's lookups"
  n=$(seen "$name") || inconclusive "Pi-hole did not say whether it saw $name"
  if (( n > 0 )); then
    echo "LEAK  $label: Pi-hole saw $n query(s) for $name"; leaks=$((leaks + 1))
  else
    echo "PASS  no leak: $label"
    [[ -z "$err" ]] || echo "        it ended with status $rc: $err"
  fi
}

(exec 3<>"/dev/tcp/${hostport%:*}/${hostport##*:}") 2>/dev/null ||
  inconclusive "nothing answers at the proxy address $hostport, so no client gets as far as a request"
catch_up || {
  echo "FAIL  control did not reach Pi-hole ($control): is this host using Pi-hole, and is a SOCKS5 proxy at $hostport?"
  inconclusive "the positive control did not leak"
}
echo "PASS  control leaks as expected ($control)"
check "curl --socks5-hostname" "curl -s --max-time 30 --socks5-hostname $hostport {url}"
for t in "$@"; do check "$t" "$t"; done

echo
if (( leaks )); then echo "dns-leak-canary: $leaks leak(s)"; exit 1; fi
(( not_run == 0 )) || inconclusive "$not_run command(s) could not be run"
echo "dns-leak-canary: no leaks"
