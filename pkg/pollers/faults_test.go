package pollers

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wrouesnel/poller_exporter/pkg/config"
	"golang.org/x/net/proxy"
)

// Polls reach services through dialers looked up by proxy scheme. These
// tests register a "faulty" scheme whose connections fail in the way the
// proxy URL's host names, to check how pollers handle connections that
// misbehave. Config loading only accepts real proxy schemes, so the tests
// set the proxy after loading.

var errInjected = errors.New("injected fault")

//nolint:gochecknoinits
func init() {
	proxy.RegisterDialerType("faulty", func(u *url.URL, forward proxy.Dialer) (proxy.Dialer, error) {
		return &faultyDialer{fault: u.Hostname(), forward: forward.(proxy.ContextDialer)}, nil
	})
	// A dialer without DialContext.
	proxy.RegisterDialerType("nocontext", func(*url.URL, proxy.Dialer) (proxy.Dialer, error) {
		return plainDialer{}, nil
	})
}

type faultyDialer struct {
	fault   string
	forward proxy.ContextDialer
	dials   atomic.Int64
}

func (d *faultyDialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

func (d *faultyDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := d.forward.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	fault := d.fault
	if fault == "redirectdeadline" {
		// Only connections after the first fail.
		fault = ""
		if d.dials.Add(1) > 1 {
			fault = "deadline"
		}
	}
	return &faultyConn{Conn: c, fault: fault}, nil
}

type faultyConn struct {
	net.Conn
	fault string
}

func (c *faultyConn) SetDeadline(t time.Time) error {
	if c.fault == "deadline" {
		return errInjected
	}
	return c.Conn.SetDeadline(t)
}

func (c *faultyConn) Write(b []byte) (int, error) {
	if c.fault == "write" {
		return 0, errInjected
	}
	return c.Conn.Write(b)
}

func (c *faultyConn) Close() error {
	err := c.Conn.Close()
	if c.fault == "close" {
		return errInjected
	}
	return err
}

type plainDialer struct{}

func (plainDialer) Dial(string, string) (net.Conn, error) { return nil, errInjected }

// loadHostVia loads a one-host config, sends every check through proxyURL,
// and returns the host.
func loadHostVia(t *testing.T, yml, proxyURL string) *Host {
	t.Helper()
	cfg, err := config.Load([]byte(yml))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	h := cfg.Hosts[0]
	for _, c := range h.BasicChecks {
		c.Proxy = proxyURL
	}
	for _, c := range h.ChallengeResponseChecks {
		c.Proxy = proxyURL
	}
	for _, c := range h.HTTPChecks {
		c.Proxy = proxyURL
	}
	return NewHost(h)
}

// echoServer answers every connection with "hello" and reads until close.
func echoServer(t *testing.T) int {
	t.Helper()
	l, port := listen(t)
	serve(t, l, func(c net.Conn) {
		_, _ = c.Write([]byte("hello"))
		_, _ = io.Copy(io.Discard, c)
	})
	return port
}

// A connection whose deadline can't be set fails the poll: without one, a
// silent service would hang it.
func TestConnectionWithoutDeadline(t *testing.T) {
	t.Parallel()
	port := echoServer(t)
	p := loadHostVia(t, hostConfig(fmt.Sprintf("basic_checks: [{name: x, proto: tcp, port: %d}]", port)), "faulty://deadline").Pollers[0]
	p.Poll()
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed", p.Status())
	}
}

func TestProxyWithoutContextSupport(t *testing.T) {
	t.Parallel()
	port := echoServer(t)
	p := loadHostVia(t, hostConfig(fmt.Sprintf("basic_checks: [{name: x, proto: tcp, port: %d}]", port)), "nocontext://proxy").Pollers[0]
	p.Poll()
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed", p.Status())
	}
}

func TestChallengeWriteFails(t *testing.T) {
	t.Parallel()
	port := echoServer(t)
	p := loadHostVia(t, hostConfig(fmt.Sprintf(`
challenge_response_checks:
- {name: x, proto: tcp, port: %d, timeout: 1s, challenge: "hi", response: hello}
`, port)), "faulty://write").Pollers[0]
	p.Poll()
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed", p.Status())
	}
	mfs := gather(t, p)
	if v := value(t, mfs, "poller_service_writeable_boolean"); v != 0 {
		t.Errorf("writeable %v, want 0", v)
	}
	if v := value(t, mfs, "poller_service_response_success_boolean"); v != 0 {
		t.Errorf("response matched %v, want 0: nothing was read", v)
	}
}

// An error closing the connection after a successful poll is only logged.
func TestCloseErrorsDontFailPolls(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	cert := ca.leaf(t, "server.test")
	tlsPort := tlsServer(t, func() tls.Certificate { return cert })
	port := echoServer(t)
	httpPort := httpServer(t, func(w http.ResponseWriter, _ *http.Request) {}, nil)

	h := loadHostVia(t, hostConfig(fmt.Sprintf(`
challenge_response_checks:
- {name: cr, proto: tcp, port: %d, timeout: 1s, response: hello}
http_checks:
- {name: web, proto: tcp, port: %d, timeout: 1s}
basic_checks:
- {name: tls, proto: tcp, port: %d, timeout: 1s, tls_enable: true, tls_verify_fail_ok: true}
`, port, httpPort, tlsPort)), "faulty://close")
	for _, p := range h.Pollers {
		p.Poll()
		if p.Status() != PollStatusSuccess {
			t.Errorf("%s: status %v, want success", p.Name(), p.Status())
		}
	}
}

func TestRedirectConnectionWithoutDeadline(t *testing.T) {
	t.Parallel()
	port := httpServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/next", http.StatusFound)
		}
	}, nil)
	p := loadHostVia(t, httpCheck(port, "http_enable_redirects: true"), "faulty://redirectdeadline").Pollers[0]
	p.Poll()
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed", p.Status())
	}
}

// proxy: environment takes the proxy from ALL_PROXY. x/net reads it once per
// process, so this is the only test that sets it.
func TestEnvironmentProxy(t *testing.T) {
	port := echoServer(t)
	l, proxyPort := listen(t)
	_ = l.Close()
	t.Setenv("ALL_PROXY", fmt.Sprintf("socks5://127.0.0.1:%d", proxyPort))
	t.Setenv("all_proxy", "")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	yml := hostConfig(fmt.Sprintf("basic_checks: [{name: x, proto: tcp, port: %d, timeout: 1s}]", port))
	p := loadHostVia(t, yml, config.ProxyEnvironment).Pollers[0]
	p.Poll()
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v through an unreachable environment proxy, want failed", p.Status())
	}
	p = loadHostVia(t, yml, config.ProxyDirect).Pollers[0]
	p.Poll()
	if p.Status() != PollStatusSuccess {
		t.Errorf("status %v connecting directly, want success", p.Status())
	}
}
