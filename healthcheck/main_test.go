package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEvaluate(t *testing.T) {
	cases := []struct {
		target string
		status int
		body   string
		ok     bool
	}{
		{defaultURL, 200, `{"IsTor":true,"IP":"192.0.2.1"}`, true},
		{defaultURL, 200, `{"IsTor":false,"IP":"198.51.100.7"}`, false},
		{defaultURL, 200, `not json`, false},
		{defaultURL, 503, `{"IsTor":true}`, false},
		{"https://example.org/", 204, ``, true},
		{"https://example.org/", 302, ``, true},
		{"https://example.org/", 404, ``, false},
	}
	for _, c := range cases {
		ok, msg := evaluate(c.target, c.status, []byte(c.body))
		if ok != c.ok {
			t.Errorf("evaluate(%s, %d, %q) = %v (%s), want %v", c.target, c.status, c.body, ok, msg, c.ok)
		}
	}
}

func TestEvaluateOmitsExitAddress(t *testing.T) {
	for _, body := range []string{`{"IsTor":true,"IP":"192.0.2.1"}`, `{"IsTor":false,"IP":"192.0.2.1"}`} {
		if _, msg := evaluate(defaultURL, 200, []byte(body)); strings.Contains(msg, "192.0.2.1") {
			t.Errorf("message contains the exit address: %q", msg)
		}
	}
}

// socksProxy is a minimal SOCKS5 server in the place of Arti. It connects each
// name in hosts to a local test server, and refuses any other.
type socksProxy struct {
	url   string
	hosts map[string]string // name -> address of the test server

	mu    sync.Mutex
	asked []string // the names it was asked for; an IP address as "ip"
}

func newSocksProxy(t *testing.T, hosts map[string]*httptest.Server) *socksProxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	p := &socksProxy{url: "socks5h://" + l.Addr().String(), hosts: map[string]string{}}
	for name, srv := range hosts {
		t.Cleanup(srv.Close)
		p.hosts[name] = srv.Listener.Addr().String()
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *socksProxy) serve(c net.Conn) {
	defer c.Close()
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(c, b); err != nil {
			return make([]byte, n)
		}
		return b
	}
	read(int(read(2)[1])) // version, and the authentication methods on offer
	c.Write([]byte{5, 0})
	name := "ip"
	if read(4)[3] == 3 { // a host name, so the proxy resolves it
		name = string(read(int(read(1)[0])))
	}
	binary.BigEndian.Uint16(read(2)) // port
	p.mu.Lock()
	p.asked = append(p.asked, name)
	p.mu.Unlock()
	backend, err := net.Dial("tcp", p.hosts[name])
	if err != nil {
		c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0}) // host unreachable
		return
	}
	defer backend.Close()
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	go io.Copy(backend, c)
	io.Copy(c, backend)
}

// requests returns the names the proxy was asked for since the last call.
func (p *socksProxy) requests() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	asked := p.asked
	p.asked = nil
	return asked
}

func status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }
}

func TestCheckThroughSocks(t *testing.T) {
	p := newSocksProxy(t, map[string]*httptest.Server{
		"plain.invalid":    httptest.NewServer(status(204)),
		"broken.invalid":   httptest.NewServer(status(500)),
		"moved.invalid":    httptest.NewServer(http.RedirectHandler("https://self-signed.invalid/", http.StatusFound)),
		"self-signed.test": httptest.NewTLSServer(status(200)),
		"service.onion":    httptest.NewTLSServer(status(200)),
	})
	cases := []struct {
		target string
		ok     bool
		msg    string
	}{
		{"http://plain.invalid/", true, "returned HTTP 204"},
		{"http://broken.invalid/", false, "returned HTTP 500"},
		{"http://moved.invalid/", true, "returned HTTP 302"},
		{"http://unknown.invalid/", false, "host unreachable"},
		{"https://self-signed.test/", false, "certificate"},
		{"https://service.onion/", true, "returned HTTP 200"},
	}
	for _, c := range cases {
		ok, msg := check(c.target, p.url)
		if ok != c.ok || !strings.Contains(msg, c.msg) {
			t.Errorf("check(%s) = %v %q, want %v and %q", c.target, ok, msg, c.ok, c.msg)
		}
		// The name goes to the proxy, once: nothing is resolved here, and no
		// redirect is followed.
		name := strings.Trim(strings.SplitN(c.target, ":", 2)[1], "/")
		if asked := p.requests(); len(asked) != 1 || asked[0] != name {
			t.Errorf("check(%s): the proxy was asked for %q", c.target, asked)
		}
	}
}

func TestCheckThroughHTTPProxy(t *testing.T) {
	// HEALTHCHECK_PROXY may also name an HTTP proxy; this one answers directly.
	srv := httptest.NewServer(status(204))
	defer srv.Close()
	if ok, msg := check("http://target.invalid/", srv.URL); !ok {
		t.Fatalf("want healthy, got %q", msg)
	}
}

func TestCheckProxyThatStalls(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0") // never answers
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if timeout >= 30*time.Second {
		t.Errorf("a check may take %s, longer than Docker waits for it (see the Dockerfile)", timeout)
	}
	defer func(d time.Duration) { timeout = d }(timeout)
	timeout = 200 * time.Millisecond
	ok, msg := check("https://example.org/", "socks5h://"+l.Addr().String())
	if ok || !strings.HasPrefix(msg, "unhealthy:") {
		t.Fatalf("want unhealthy, got %v %q", ok, msg)
	}
}

func TestRun(t *testing.T) {
	p := newSocksProxy(t, map[string]*httptest.Server{"plain.invalid": httptest.NewServer(status(200))})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "socks5h://" + l.Addr().String()
	l.Close()
	cases := []struct {
		name, url, proxy string
		args             []string
		code             int
		out              string
	}{
		{"healthy", " http://plain.invalid/ ", p.url, nil, 0, "healthy: http://plain.invalid/ returned HTTP 200\n"},
		{"no proxy", "http://plain.invalid/", closed, nil, 1, "unhealthy: "},
		{"the default URL", "", closed, nil, 1, `unhealthy: Get "https://check.torproject.org/api/ip"`},
		{"a bad proxy", "", "127.0.0.1:9050", nil, 1, "unhealthy: bad HEALTHCHECK_PROXY"},
		{"a bad URL", "http://%zz/", p.url, nil, 1, "unhealthy: bad HEALTHCHECK_URL"},
		{"the version", "", closed, []string{"--version"}, 0, "dev\n"},
	}
	for _, c := range cases {
		t.Setenv("HEALTHCHECK_URL", c.url)
		t.Setenv("HEALTHCHECK_PROXY", c.proxy)
		var out bytes.Buffer
		if code := run(c.args, &out); code != c.code || !strings.HasPrefix(out.String(), c.out) {
			t.Errorf("%s: exit %d, %q; want %d, %q", c.name, code, out.String(), c.code, c.out)
		}
	}
}
