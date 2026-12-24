// healthcheck verifies that the local Arti SOCKS5 port carries traffic over
// Tor. It replaces curl in the Docker HEALTHCHECK of a shell-less image.
//
// It fetches HEALTHCHECK_URL (default: the check.torproject.org API) through
// HEALTHCHECK_PROXY (default socks5h://127.0.0.1:9050, i.e. DNS resolved by
// Tor) and, for the default URL, requires IsTor=true. Exit 0 healthy, 1 not.
package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	defaultURL   = "https://check.torproject.org/api/ip"
	defaultProxy = "socks5h://127.0.0.1:9050"
)

var version = "dev"

// timeout is for the whole request. It ends before Docker's own limit for a
// health check (30 s, see the Dockerfile), which would leave no message.
var timeout = 25 * time.Second

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, out io.Writer) int {
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version") {
		fmt.Fprintln(out, version)
		return 0
	}
	ok, msg := check(envOr("HEALTHCHECK_URL", defaultURL), envOr("HEALTHCHECK_PROXY", defaultProxy))
	fmt.Fprintln(out, msg)
	if !ok {
		return 1
	}
	return 0
}

func check(target, proxyURL string) (bool, string) {
	proxy, err := url.Parse(proxyURL)
	if err != nil {
		return false, "unhealthy: bad HEALTHCHECK_PROXY: " + err.Error()
	}
	u, err := url.Parse(target)
	if err != nil {
		return false, "unhealthy: bad HEALTHCHECK_URL: " + err.Error()
	}
	tr := &http.Transport{Proxy: http.ProxyURL(proxy), TLSHandshakeTimeout: 15 * time.Second}
	// A v3 onion address is the service's public key, so the address itself
	// authenticates the endpoint; onion HTTPS certificates are often self-signed.
	if strings.HasSuffix(u.Hostname(), ".onion") {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	client := &http.Client{Transport: tr, Timeout: timeout}
	if target != defaultURL {
		// Any answer proves that the proxy carries traffic. Following a redirect
		// would judge another host, and take the exception above along to it.
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	resp, err := client.Get(target)
	if err != nil {
		return false, "unhealthy: " + err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return evaluate(target, resp.StatusCode, body)
}

// evaluate decides health from a response. For the default URL the body
// must report IsTor=true; otherwise any 2xx/3xx status is healthy.
func evaluate(target string, status int, body []byte) (bool, string) {
	if status < 200 || status >= 400 {
		return false, fmt.Sprintf("unhealthy: %s returned HTTP %d", target, status)
	}
	if target != defaultURL {
		return true, fmt.Sprintf("healthy: %s returned HTTP %d", target, status)
	}
	var r struct {
		IsTor bool `json:"IsTor"`
	}
	// The messages leave out the exit address the service reports: Docker
	// keeps health-check output in the container's state, and a list of
	// recent exits has no business there.
	if err := json.Unmarshal(body, &r); err != nil {
		return false, "unhealthy: unexpected response from the Tor check service"
	}
	if !r.IsTor {
		return false, "unhealthy: traffic is not exiting via Tor"
	}
	return true, "healthy: exiting via Tor"
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}
