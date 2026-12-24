#!/usr/bin/env bash
# Test scripts/dns-leak-canary.sh against a stand-in for Pi-hole. No DNS query
# and no request leaves this machine.
#
#   ci/test-canary.sh
#
# Needs curl, jq, openssl and python3.
set -euo pipefail
cd "$(dirname "$0")/.."
top=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "${top:?}"' EXIT
real_curl=$(command -v curl) real_jq=$(command -v jq)
export top real_curl real_jq

# --- stand-ins
# A client that resolves a name itself adds it to the file "lookups". Pi-hole
# lists a lookup half a second later. The commands keep what "ps" would show.
stub() { printf '#!/usr/bin/env bash\n%s\n' "$2" > "$top/bin/$1"; chmod +x "$top/bin/$1"; }
mkdir "$top/bin"
stub curl 'case "$*" in
  *"--socks5 "*) exec leaky "${@: -1}" ;;
  *"--socks5-hostname "*) exit 97 ;;
esac
tr "\0" " " < /proc/$$/cmdline >> "$top/ps"; exec "$real_curl" "$@"'
stub jq 'tr "\0" " " < /proc/$$/cmdline >> "$top/ps"; exec "$real_jq" "$@"'
stub leaky 'name=${1#https://}; echo "$EPOCHREALTIME ${name%/}" >> "$top/lookups"; exit 6'
stub broken 'echo "Traceback" >&2; echo "ModuleNotFoundError: No module named requests" >&2; exit 1'
stub nosy 'env > "$top/client-env"'
cat > "$top/pihole.py" <<'PY'
# Pi-hole's API, and an open port in the place of the proxy. ANSWERS: how many
# queries it answers before it forgets the session. BLIND=1: it lists nothing.
import http.server, json, os, socket, time, urllib.parse
top, left, blind = os.environ["top"], int(os.environ["ANSWERS"]), os.environ["BLIND"] == "1"
class Api(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def answer(self, code, body):
        body = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        password = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["password"]
        ok = password == 'pass "word"'
        self.answer(200 if ok else 401, {"session": {"sid": "SESSION+id=" if ok else None}})
    def do_DELETE(self):
        open(top + "/logout", "w").write(self.headers.get("X-FTL-SID", "")); self.send_response(204); self.end_headers()
    def do_GET(self):
        global left; left -= 1
        if left < 0 or self.headers.get("X-FTL-SID") != "SESSION+id=":
            return self.answer(401, {"error": {"key": "unauthorized"}})
        domain = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)["domain"][0]
        rows = [line.split() for line in open(top + "/lookups")]
        self.answer(200, {"queries": [{"domain": d} for t, d in rows if d == domain and float(t) < time.time() - 0.5 and not blind]})
proxy = socket.create_server(("127.0.0.1", 0))
api = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
open(top + "/ports.new", "w").write(f"{api.server_port} {proxy.getsockname()[1]}"); os.rename(top + "/ports.new", top + "/ports")
api.serve_forever()
PY

pihole() { # [ANSWERS [BLIND]]: a new stand-in
  rm -f "${top:?}/ports" "${top:?}/ps" "${top:?}/logout"; : > "$top/lookups"
  [[ -z "${pid:-}" ]] || kill "$pid"
  ANSWERS=${1:-99} BLIND=${2:-0} python3 "$top/pihole.py" & pid=$!
  until [[ -e "$top/ports" ]]; do kill -0 "$pid"; sleep 0.05; done
  read -r api_port proxy_port < "$top/ports" || true
}
canary() { # [COMMAND-TEMPLATE...] -> $out and $rc
  rc=0
  out=$(PATH=$top/bin:$PATH WAIT=${WAIT:-10} PROXY=${PROXY:-socks5h://127.0.0.1:$proxy_port} \
    PIHOLE_URL=http://127.0.0.1:$api_port PIHOLE_PASSWORD=${PASSWORD:-pass \"word\"} scripts/dns-leak-canary.sh "$@" 2>&1) || rc=$?
}
failed=0
claim() { # DESCRIPTION EXIT-STATUS [TEXT-IN-THE-OUTPUT [TEXT-THAT-IS-NOT]]
  if [[ $rc == "$2" && "$out" == *"${3:-}"* ]] && { [[ -z "${4:-}" ]] || [[ "$out" != *"$4"* ]]; }
  then echo "ok    $1"; else failed=$((failed + 1)); echo "FAIL  $1 (exit $rc)"; sed 's/^/        /' <<<"$out"; fi
}

pihole
canary 'nosy {url}'
claim "a clean client" 0 "dns-leak-canary: no leaks"
claim "the control ran" 0 "PASS  control leaks as expected"
[[ "$(cat "$top/logout")" == "SESSION+id=" ]] || rc="no logout"
claim "logs out of its session" 0
! grep -F -e 'pass \' -e 'word"' -e 'SESSION+id' "$top/ps" || rc="on a command line"
claim "the password and the session id are on no command line" 0
! grep PASSWORD "$top/client-env" || rc="in the environment"
claim "the clients don't get the password" 0

canary 'leaky {url}'
claim "a leak, which Pi-hole lists late" 1 "LEAK  leaky {url}: Pi-hole saw 1 query(s)"
for w in 0.5 5s; do WAIT=$w canary 'leaky {url}'; claim "WAIT=$w is no reason to call it clean" 2 "WAIT must be a whole number"; done
PROXY=socks5h://user:pass@127.0.0.1:$proxy_port/ canary 'leaky {url}'
claim "a proxy URL with a user and a slash" 1 "LEAK  leaky {url}"
canary 'no-such-client {url}'
claim "a client that is not installed is not clean" 2 "FAIL  could not run: no-such-client {url}" "no leak: no-such"
canary 'no-such-client {url}' 'leaky {url}'
claim "a leak counts for more than a client that did not run" 1 "1 leak(s)"
canary 'broken {url}'
claim "why a client ended is shown" 0 "it ended with status 1: ModuleNotFoundError"

PASSWORD=wrong canary
claim "a wrong password" 2 "login failed"
PROXY=socks5h://127.0.0.1:1 canary
claim "no proxy" 2 "nothing answers at the proxy address" "PASS"
pihole 6; canary 'leaky {url}'
claim "Pi-hole forgets the session after the control" 2 "inconclusive" "no leak: leaky"
pihole 99 1; WAIT=1 canary
claim "a host that does not resolve through Pi-hole" 2 "the positive control did not leak" "PASS"
kill "$pid"; pid=""; canary
claim "no Pi-hole" 2 "login failed"

if (( failed )); then echo "test-canary.sh: $failed failed"; exit 1; fi
echo "test-canary.sh: all passed"
