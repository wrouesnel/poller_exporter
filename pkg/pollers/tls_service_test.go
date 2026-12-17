package pollers

import (
	"crypto/tls"
	"fmt"
	"io"
	"math"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// tlsServer serves TLS with whatever certificate cert returns at the time,
// sending "hello" to each client.
func tlsServer(t *testing.T, cert func() tls.Certificate) int {
	t.Helper()
	l, port := listen(t)
	serve(t, l, func(c net.Conn) {
		tc := tls.Server(c, &tls.Config{
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				crt := cert()
				return &crt, nil
			},
			MinVersion: tls.VersionTLS12,
		})
		if err := tc.Handshake(); err != nil {
			return
		}
		_, _ = tc.Write([]byte("hello"))
		_, _ = io.Copy(io.Discard, tc)
	})
	return port
}

func tlsCheck(port int, extra string) string {
	return hostConfig(fmt.Sprintf(`
basic_checks:
- name: tls
  proto: tcp
  port: %d
  timeout: 2s
  tls_enable: true
%s
`, port, indent(extra, 2)))
}

func TestTLSServiceValidCertificate(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	cert := ca.leaf(t, "server.test", "server.test")
	port := tlsServer(t, func() tls.Certificate { return cert })

	p := loadHost(t, tlsCheck(port, fmt.Sprintf("tls_sni_name: server.test\ntls_cacerts: [%s]", ca.pem))).Pollers[0]
	p.Poll()

	if p.Status() != PollStatusSuccess {
		t.Fatalf("status %v, want success", p.Status())
	}
	mfs := gather(t, p)
	if v := value(t, mfs, "poller_service_tls_certificate_validity_valid"); v != 1 {
		t.Errorf("valid %v, want 1", v)
	}
	if got := labelValues(mfs, "poller_service_tls_certificate_validity_valid", "commonName"); len(got) != 1 || got[0] != "server.test" {
		t.Errorf("commonName labels %v, want [server.test]", got)
	}
	if v := value(t, mfs, "poller_service_tls_certificate_matches_pin_bool"); !math.IsNaN(v) {
		t.Errorf("matches_pin %v, want NaN with no pins", v)
	}
	notAfter := value(t, mfs, "poller_service_tls_certificate_validity_notafter")
	if want := float64(time.Now().Add(time.Hour).Unix()); math.Abs(notAfter-want) > 60 {
		t.Errorf("notafter %v, want about %v", notAfter, want)
	}
}

func TestTLSServiceInvalidCertificate(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	other := newTestCA(t)
	cert := other.leaf(t, "server.test", "server.test")
	port := tlsServer(t, func() tls.Certificate { return cert })

	cfg := fmt.Sprintf("tls_sni_name: server.test\ntls_cacerts: [%s]", ca.pem)
	p := loadHost(t, tlsCheck(port, cfg)).Pollers[0]
	p.Poll()
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed for an untrusted certificate", p.Status())
	}
	if v := value(t, gather(t, p), "poller_service_tls_certificate_validity_valid"); v != 0 {
		t.Errorf("valid %v, want 0", v)
	}

	// tls_verify_fail_ok accepts it, though it is still reported invalid.
	p = loadHost(t, tlsCheck(port, cfg+"\ntls_verify_fail_ok: true")).Pollers[0]
	p.Poll()
	if p.Status() != PollStatusSuccess {
		t.Errorf("status %v, want success with tls_verify_fail_ok", p.Status())
	}
	if v := value(t, gather(t, p), "poller_service_tls_certificate_validity_valid"); v != 0 {
		t.Errorf("valid %v, want 0", v)
	}
}

func TestTLSServiceCertificatePin(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	pinned := ca.leaf(t, "pinned")
	other := ca.leaf(t, "other")
	var serveOther atomic.Bool
	port := tlsServer(t, func() tls.Certificate {
		if serveOther.Load() {
			return other
		}
		return pinned
	})

	pinPEM := certPEM(pinned)
	p := loadHost(t, tlsCheck(port, fmt.Sprintf("tls_verify_fail_ok: true\ntls_certificate_pin:\n- |\n%s", indent(pinPEM, 2)))).Pollers[0]

	p.Poll()
	if p.Status() != PollStatusSuccess {
		t.Errorf("status %v, want success for the pinned certificate", p.Status())
	}
	if v := value(t, gather(t, p), "poller_service_tls_certificate_matches_pin_bool"); v != 1 {
		t.Errorf("matches_pin %v, want 1", v)
	}

	serveOther.Store(true)
	p.Poll()
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed for an unpinned certificate", p.Status())
	}
	if v := value(t, gather(t, p), "poller_service_tls_certificate_matches_pin_bool"); v != 0 {
		t.Errorf("matches_pin %v, want 0", v)
	}
}

// The certificate metrics are labelled by the peer's common name: a new
// certificate replaces the old series rather than adding one, and a failed
// handshake leaves none behind.
func TestTLSServiceCertificateSeriesReplaced(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	var current atomic.Value
	current.Store(ca.leaf(t, "first"))
	var plain atomic.Bool

	l, port := listen(t)
	serve(t, l, func(c net.Conn) {
		if plain.Load() {
			_, _ = c.Write([]byte("not TLS\r\n"))
			return
		}
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{current.Load().(tls.Certificate)}, MinVersion: tls.VersionTLS12})
		if tc.Handshake() == nil {
			_, _ = io.Copy(io.Discard, tc)
		}
	})

	p := loadHost(t, tlsCheck(port, "tls_verify_fail_ok: true")).Pollers[0]
	p.Poll()
	current.Store(ca.leaf(t, "second"))
	p.Poll()

	mfs := gather(t, p)
	for _, name := range []string{
		"poller_service_tls_certificate_validity_valid",
		"poller_service_tls_certificate_validity_notafter",
		"poller_service_tls_certificate_validity_notbefore",
	} {
		if got := labelValues(mfs, name, "commonName"); len(got) != 1 || got[0] != "second" {
			t.Errorf("%s commonName labels %v, want [second]", name, got)
		}
	}

	plain.Store(true)
	p.Poll()
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed after a failed handshake", p.Status())
	}
	mfs = gather(t, p)
	if n := len(mfs["poller_service_tls_certificate_validity_valid"].GetMetric()); n != 0 {
		t.Errorf("%d certificate series after a failed handshake, want 0", n)
	}
	if v := value(t, mfs, "poller_service_tls_certificate_matches_pin_bool"); !math.IsNaN(v) {
		t.Errorf("matches_pin %v, want NaN", v)
	}
}

// A failed handshake closes the connection rather than leaking it.
func TestTLSServiceHandshakeFailureClosesConnection(t *testing.T) {
	t.Parallel()
	closed := make(chan time.Duration, 1)
	l, port := listen(t)
	serve(t, l, func(c net.Conn) {
		start := time.Now()
		_, _ = c.Write([]byte("not TLS\r\n"))
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.Copy(io.Discard, c) // returns when the poller closes its end
		closed <- time.Since(start)
	})

	p := loadHost(t, tlsCheck(port, "")).Pollers[0]
	p.Poll()
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed", p.Status())
	}
	select {
	case d := <-closed:
		if d > 5*time.Second {
			t.Errorf("connection closed after %v, want at once", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("poller never closed the connection")
	}
}

// A server sending its intermediate along with its certificate verifies
// against the root alone.
func TestTLSServiceIntermediateChain(t *testing.T) {
	t.Parallel()
	root := newTestCA(t)
	cert := root.intermediate(t).chain(t, "server.test", "server.test")
	port := tlsServer(t, func() tls.Certificate { return cert })

	p := loadHost(t, tlsCheck(port, fmt.Sprintf("tls_sni_name: server.test\ntls_cacerts: [%s]", root.pem))).Pollers[0]
	p.Poll()
	if p.Status() != PollStatusSuccess {
		t.Errorf("status %v, want success", p.Status())
	}
}

// With no tls_sni_name, a host given by name is verified, and sent SNI, as
// that name.
func TestTLSServiceSNIFromHostname(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	cert := ca.leaf(t, "localhost", "localhost")
	sni := make(chan string, 1)
	l, port := listen(t)
	serve(t, l, func(c net.Conn) {
		tc := tls.Server(c, &tls.Config{
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				sni <- hello.ServerName
				return &cert, nil
			},
			MinVersion: tls.VersionTLS12,
		})
		if tc.Handshake() == nil {
			_, _ = io.Copy(io.Discard, tc)
		}
	})

	p := loadHost(t, fmt.Sprintf(`
hosts:
- hostname: localhost
  disable_ping: true
  basic_checks: [{name: tls, proto: tcp, port: %d, timeout: 2s, tls_enable: true, tls_cacerts: [%s]}]
`, port, ca.pem)).Pollers[0]
	p.Poll()
	if got := <-sni; got != "localhost" {
		t.Errorf("SNI %q, want localhost", got)
	}
	if p.Status() != PollStatusSuccess {
		t.Errorf("status %v, want success", p.Status())
	}
}

func TestTLSServiceClosedPort(t *testing.T) {
	t.Parallel()
	l, port := listen(t)
	_ = l.Close()
	p := loadHost(t, tlsCheck(port, "")).Pollers[0]
	p.Poll()
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed", p.Status())
	}
}
