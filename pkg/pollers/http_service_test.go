package pollers

import (
	"crypto/tls"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// httpServer serves handler over HTTP (or HTTPS with cert) on a free port.
func httpServer(t *testing.T, handler http.HandlerFunc, cert *tls.Certificate) int {
	t.Helper()
	l, port := listen(t)
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	if cert != nil {
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}
		go func() { _ = srv.ServeTLS(l, "", "") }()
	} else {
		go func() { _ = srv.Serve(l) }()
	}
	t.Cleanup(func() { _ = srv.Close() })
	return port
}

// requestLog records the requests a test server sees.
type requestLog struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (r *requestLog) add(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = append(r.reqs, req)
}

func (r *requestLog) all() []*http.Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*http.Request(nil), r.reqs...)
}

func httpCheck(port int, extra string) string {
	return hostConfig(fmt.Sprintf(`
http_checks:
- name: web
  proto: tcp
  port: %d
  timeout: 2s
%s
`, port, indent(extra, 2)))
}

func TestHTTPServiceSuccess(t *testing.T) {
	t.Parallel()
	var seen requestLog
	port := httpServer(t, func(w http.ResponseWriter, r *http.Request) {
		seen.add(r)
		_, _ = io.WriteString(w, "status: all good")
	}, nil)

	p := loadHost(t, httpCheck(port, fmt.Sprintf(`
url: http://127.0.0.1:%d/health
verb: POST
challenge: "ping"
response_re: "all good"
http_headers:
- X-Check: yes
auth:
  basic_auth:
    username: monitor
    password: s3cret
`, port))).Pollers[0]
	p.Poll()

	if p.Status() != PollStatusSuccess {
		t.Fatalf("status %v, want success", p.Status())
	}
	reqs := seen.all()
	if len(reqs) != 1 {
		t.Fatalf("server saw %d requests, want 1", len(reqs))
	}
	r := reqs[0]
	if r.Method != http.MethodPost || r.URL.Path != "/health" || r.Header.Get("X-Check") != "yes" {
		t.Errorf("request %s %s X-Check=%q", r.Method, r.URL.Path, r.Header.Get("X-Check"))
	}
	if u, pw, ok := r.BasicAuth(); !ok || u != "monitor" || pw != "s3cret" {
		t.Errorf("basic auth %q %q %v", u, pw, ok)
	}

	mfs := gather(t, p)
	for name, want := range map[string]float64{
		"poller_service_http_response_received_bool": 1,
		"poller_service_http_response_success_bool":  1,
		"poller_service_response_success_boolean":    1,
		"poller_service_writeable_boolean":           1,
		"poller_service_http_redirects_count":        0,
	} {
		if v := value(t, mfs, name); v != want {
			t.Errorf("%s = %v, want %v", name, v, want)
		}
	}
	if v := value(t, mfs, "poller_service_request_size_bytes"); v <= 4 {
		t.Errorf("request size %v, want the whole request", v)
	}
}

func TestHTTPServiceStatusCodes(t *testing.T) {
	t.Parallel()
	port := httpServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}, nil)

	p := loadHost(t, httpCheck(port, "http_success_status: 200-299")).Pollers[0]
	p.Poll()
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed for a 503", p.Status())
	}
	mfs := gather(t, p)
	if v := counterByResult(mfs, "poller_service_http_response_result_total", MetricLabelFailed); v != 1 {
		t.Errorf("http_response_result_total{failed} %v, want 1", v)
	}

	p = loadHost(t, httpCheck(port, "http_success_status: \"503\"")).Pollers[0]
	p.Poll()
	if p.Status() != PollStatusSuccess {
		t.Errorf("status %v, want success when 503 is listed", p.Status())
	}
}

func TestHTTPServiceNoResponse(t *testing.T) {
	t.Parallel()
	l, port := listen(t)
	serve(t, l, func(c net.Conn) {}) // accept and hang up

	p := loadHost(t, httpCheck(port, "")).Pollers[0]
	p.Poll()
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed", p.Status())
	}
	mfs := gather(t, p)
	if v := value(t, mfs, "poller_service_http_response_received_bool"); v != 0 {
		t.Errorf("response_received %v, want 0", v)
	}
	if v := counterByResult(mfs, "poller_service_writeable_total", MetricLabelFailed); v != 1 {
		t.Errorf("writeable_total{failed} %v, want 1", v)
	}
}

func TestHTTPServiceBeforeFirstPoll(t *testing.T) {
	t.Parallel()
	p := loadHost(t, httpCheck(1, "")).Pollers[0]
	if v := value(t, gather(t, p), "poller_service_http_response_received_bool"); !math.IsNaN(v) {
		t.Errorf("response_received %v before any poll, want NaN", v)
	}
}

func TestHTTPRedirects(t *testing.T) {
	t.Parallel()
	var hits atomic.Int64
	port := httpServer(t, func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if r.URL.Path == "/final" {
			_, _ = io.WriteString(w, "done")
			return
		}
		if r.URL.Path == "/loop" || n > 5 {
			http.Redirect(w, r, fmt.Sprintf("/loop?%d", n), http.StatusFound)
			return
		}
		http.Redirect(w, r, "/final", http.StatusFound)
	}, nil)

	t.Run("not followed by default", func(t *testing.T) {
		p := loadHost(t, httpCheck(port, fmt.Sprintf("url: http://127.0.0.1:%d/start\nhttp_success_status: \"302\"", port))).Pollers[0]
		p.Poll()
		if p.Status() != PollStatusSuccess {
			t.Errorf("status %v, want success (the 302 itself)", p.Status())
		}
		if v := value(t, gather(t, p), "poller_service_http_redirects_count"); v != 1 {
			t.Errorf("redirects %v, want 1", v)
		}
	})

	t.Run("followed", func(t *testing.T) {
		p := loadHost(t, httpCheck(port, fmt.Sprintf("url: http://127.0.0.1:%d/start\nhttp_enable_redirects: true\nhttp_max_redirects: 3\nresponse: done", port))).Pollers[0]
		p.Poll()
		if p.Status() != PollStatusSuccess {
			t.Errorf("status %v, want success", p.Status())
		}
		mfs := gather(t, p)
		if v := value(t, mfs, "poller_service_http_redirects_count"); v != 1 {
			t.Errorf("redirects %v, want 1", v)
		}
		if v := value(t, mfs, "poller_service_response_success_boolean"); v != 1 {
			t.Errorf("response matched %v, want 1", v)
		}
	})

	t.Run("stops at http_max_redirects", func(t *testing.T) {
		before := hits.Load()
		p := loadHost(t, httpCheck(port, fmt.Sprintf("url: http://127.0.0.1:%d/loop\nhttp_enable_redirects: true\nhttp_max_redirects: 2", port))).Pollers[0]
		p.Poll()
		if got := hits.Load() - before; got != 3 {
			t.Errorf("server saw %d requests, want 3 (the first and 2 redirects)", got)
		}
		if p.Status() != PollStatusFailed {
			t.Errorf("status %v, want failed", p.Status())
		}
	})
}

// A redirect is dialled under the poll's deadline, not without a limit.
func TestHTTPRedirectRespectsTimeout(t *testing.T) {
	t.Parallel()
	// Accepts connections but never answers them.
	silent, silentPort := listen(t)
	serve(t, silent, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })

	port := httpServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, fmt.Sprintf("http://127.0.0.1:%d/", silentPort), http.StatusFound)
	}, nil)

	p := loadHost(t, hostConfig(fmt.Sprintf(`
http_checks:
- name: web
  proto: tcp
  port: %d
  timeout: 500ms
  http_enable_redirects: true
`, port))).Pollers[0]
	start := time.Now()
	p.Poll()
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("poll took %v with a 500ms timeout", d)
	}
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed", p.Status())
	}
}

// An HTTPS check never follows a redirect to plain HTTP, but does follow a
// relative one, over TLS.
func TestHTTPSRedirects(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	cert := ca.leaf(t, "server.test", "server.test")

	var plainSeen requestLog
	plainPort := httpServer(t, func(w http.ResponseWriter, r *http.Request) {
		plainSeen.add(r)
	}, nil)

	port := httpServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/downgrade":
			http.Redirect(w, r, fmt.Sprintf("http://127.0.0.1:%d/", plainPort), http.StatusFound)
		case "/relative":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			if r.TLS == nil {
				http.Error(w, "not over TLS", http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, "secure")
		}
	}, &cert)

	check := func(path string) Poller {
		return loadHost(t, httpCheck(port, fmt.Sprintf(`
url: https://127.0.0.1:%d%s
tls_enable: true
tls_sni_name: server.test
tls_cacerts: [%s]
http_enable_redirects: true
response: secure
auth:
  basic_auth:
    username: monitor
    password: s3cret
`, port, path, ca.pem))).Pollers[0]
	}

	p := check("/downgrade")
	p.Poll()
	if p.Status() != PollStatusFailed {
		t.Errorf("downgrade: status %v, want failed", p.Status())
	}
	if n := len(plainSeen.all()); n != 0 {
		t.Errorf("downgrade: plain HTTP server saw %d requests, want 0", n)
	}

	p = check("/relative")
	p.Poll()
	if p.Status() != PollStatusSuccess {
		t.Errorf("relative: status %v, want success", p.Status())
	}
	if v := value(t, gather(t, p), "poller_service_response_success_boolean"); v != 1 {
		t.Errorf("relative: response matched %v, want 1 (the final page, over TLS)", v)
	}
}

// Credentials and the check's own headers go only to the configured host.
func TestHTTPRedirectDropsCredentialsForOtherHosts(t *testing.T) {
	t.Parallel()
	var otherSeen, ownSeen requestLog
	otherPort := httpServer(t, func(w http.ResponseWriter, r *http.Request) {
		otherSeen.add(r)
		_, _ = io.WriteString(w, "ok")
	}, nil)
	port := httpServer(t, func(w http.ResponseWriter, r *http.Request) {
		ownSeen.add(r)
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, fmt.Sprintf("http://127.0.0.1:%d/", otherPort), http.StatusFound)
		case "/here":
			http.Redirect(w, r, "/landed", http.StatusFound)
		default:
			_, _ = io.WriteString(w, "ok")
		}
	}, nil)

	check := func(path string) Poller {
		return loadHost(t, httpCheck(port, fmt.Sprintf(`
url: http://127.0.0.1:%d%s
http_enable_redirects: true
http_headers:
- X-Api-Key: key-secret
auth:
  basic_auth:
    username: monitor
    password: s3cret
`, port, path))).Pollers[0]
	}

	check("/away").Poll()
	reqs := otherSeen.all()
	if len(reqs) != 1 {
		t.Fatalf("other host saw %d requests, want 1", len(reqs))
	}
	if h := reqs[0].Header.Get("Authorization"); h != "" {
		t.Errorf("other host got Authorization %q", h)
	}
	if h := reqs[0].Header.Get("X-Api-Key"); h != "" {
		t.Errorf("other host got X-Api-Key %q", h)
	}

	check("/here").Poll()
	reqs = ownSeen.all()
	last := reqs[len(reqs)-1]
	if last.URL.Path != "/landed" || last.Header.Get("X-Api-Key") != "key-secret" {
		t.Errorf("same-host redirect: %s X-Api-Key=%q, want /landed with the header", last.URL.Path, last.Header.Get("X-Api-Key"))
	}
	if _, _, ok := last.BasicAuth(); !ok {
		t.Error("same-host redirect lost its credentials")
	}
}

func TestHTTPServiceClosedPort(t *testing.T) {
	t.Parallel()
	l, port := listen(t)
	_ = l.Close()
	p := loadHost(t, httpCheck(port, "")).Pollers[0]
	p.Poll()
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed", p.Status())
	}
	mfs := gather(t, p)
	if v := value(t, mfs, "poller_service_http_response_received_bool"); v != 0 {
		t.Errorf("response_received %v, want 0", v)
	}
	// No request was made, so none is counted.
	if v := counterByResult(mfs, "poller_service_http_response_result_total", MetricLabelFailed); v != 0 {
		t.Errorf("http_response_result_total{failed} %v, want 0", v)
	}
	if v := value(t, mfs, "poller_service_port_open_boolean"); v != 0 {
		t.Errorf("port_open %v, want 0", v)
	}
}

// challenge_b64 is sent as the request body.
func TestHTTPServiceBinaryBody(t *testing.T) {
	t.Parallel()
	body := make(chan []byte, 1)
	port := httpServer(t, func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body <- b
	}, nil)
	p := loadHost(t, httpCheck(port, "verb: PUT\nchallenge_b64: AP8B")).Pollers[0]
	p.Poll()
	if got := <-body; string(got) != "\x00\xff\x01" {
		t.Errorf("body %q, want 00 ff 01", got)
	}
}

// Redirects to other TLS endpoints are checked like the first: they must
// handshake, verify (unless tls_verify_fail_ok) and match any pin.
func TestHTTPSRedirectChecks(t *testing.T) {
	t.Parallel()
	root := newTestCA(t)
	good := root.intermediate(t).chain(t, "server.test", "server.test", "localhost")
	untrusted := newTestCA(t).leaf(t, "localhost", "localhost")
	ok := func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }

	goodPort := httpServer(t, ok, &good)
	untrustedPort := httpServer(t, ok, &untrusted)
	plainPort := httpServer(t, ok, nil)
	closed, closedPort := listen(t)
	_ = closed.Close()

	// The redirect target is named, so it gets SNI and verification by name.
	sni := make(chan string, 8)
	l, sniPort := listen(t)
	sniSrv := &http.Server{Handler: http.HandlerFunc(ok), ReadHeaderTimeout: 5 * time.Second, TLSConfig: &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sni <- hello.ServerName
			return &good, nil
		},
		MinVersion: tls.VersionTLS12,
	}}
	go func() { _ = sniSrv.ServeTLS(l, "", "") }()
	t.Cleanup(func() { _ = sniSrv.Close() })

	target := map[string]string{
		"good":      fmt.Sprintf("https://127.0.0.1:%d/", goodPort),
		"untrusted": fmt.Sprintf("https://localhost:%d/", untrustedPort),
		"plain":     fmt.Sprintf("https://127.0.0.1:%d/", plainPort),
		"closed":    fmt.Sprintf("https://127.0.0.1:%d/", closedPort),
		"named":     fmt.Sprintf("https://localhost:%d/", sniPort),
	}
	start := httpServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target[r.URL.Query().Get("to")], http.StatusFound)
	}, &good)

	pin := certPEM(good)
	cases := []struct {
		to, extra string
		want      Status
	}{
		{"good", "", PollStatusSuccess},
		{"named", "", PollStatusSuccess},
		{"untrusted", "", PollStatusFailed},
		{"untrusted", "tls_verify_fail_ok: true", PollStatusSuccess},
		{"plain", "", PollStatusFailed},
		{"closed", "", PollStatusFailed},
		{"good", "tls_verify_fail_ok: true\ntls_certificate_pin:\n- |\n" + indent(pin, 2), PollStatusSuccess},
		{"untrusted", "tls_verify_fail_ok: true\ntls_certificate_pin:\n- |\n" + indent(pin, 2), PollStatusFailed},
	}
	for _, tc := range cases {
		p := loadHost(t, httpCheck(start, fmt.Sprintf(`
url: https://127.0.0.1:%d/?to=%s
tls_enable: true
tls_sni_name: server.test
tls_cacerts: [%s]
http_enable_redirects: true
response: ok
%s
`, start, tc.to, root.pem, tc.extra))).Pollers[0]
		p.Poll()
		if p.Status() != tc.want {
			t.Errorf("redirect to %s (%q): status %v, want %v", tc.to, tc.extra, p.Status(), tc.want)
		}
	}
	if got := <-sni; got != "localhost" {
		t.Errorf("redirect to localhost sent SNI %q", got)
	}
}

// Without a url, requests go to the check's host and port, with the bare
// hostname as Host, and relative redirects stay on that port.
func TestHTTPDefaultURL(t *testing.T) {
	t.Parallel()
	var seen requestLog
	port := httpServer(t, func(w http.ResponseWriter, r *http.Request) {
		seen.add(r)
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "landed")
	}, nil)

	p := loadHost(t, httpCheck(port, "http_enable_redirects: true\nresponse: landed")).Pollers[0]
	p.Poll()
	if p.Status() != PollStatusSuccess {
		t.Errorf("status %v, want success", p.Status())
	}
	reqs := seen.all()
	if len(reqs) != 2 {
		t.Fatalf("server saw %d requests, want 2", len(reqs))
	}
	if reqs[0].Host != "127.0.0.1" {
		t.Errorf("Host %q, want 127.0.0.1", reqs[0].Host)
	}
	if reqs[1].URL.Path != "/next" {
		t.Errorf("redirect went to %s", reqs[1].URL.Path)
	}
}
