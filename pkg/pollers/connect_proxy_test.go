package pollers

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// connectProxy runs an HTTP CONNECT proxy that wants Basic credentials
// user:pass. It reads the target's first bytes before answering, and sends
// them in the same write as the CONNECT response, so a client that buffers
// the response has to hand those bytes on.
func connectProxy(t *testing.T) int {
	t.Helper()
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass"))
	l, port := listen(t)
	serve(t, l, func(c net.Conn) {
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if req.Method != http.MethodConnect {
			_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
			return
		}
		if req.Header.Get("Proxy-Authorization") != want {
			_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
			return
		}
		target, err := net.Dial("tcp", req.Host)
		if err != nil {
			_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		defer target.Close()
		banner := make([]byte, 64)
		n, _ := target.Read(banner)
		_, _ = c.Write(append([]byte("HTTP/1.1 200 Connection established\r\n\r\n"), banner[:n]...))
		go func() {
			_, _ = io.Copy(target, br)
			_ = target.Close()
		}()
		_, _ = io.Copy(c, target)
	})
	return port
}

func bannerCheck(port int, extra string) string {
	return hostConfig(fmt.Sprintf(`
challenge_response_checks:
- {name: x, proto: tcp, port: %d, timeout: 2s, response: hello%s}
`, port, extra))
}

// A service's banner reaches the check through an authenticating CONNECT
// proxy, with credentials given in the proxy URL or in proxy_auth.
func TestConnectProxy(t *testing.T) {
	t.Parallel()
	port := echoServer(t)
	proxyPort := connectProxy(t)
	for name, check := range map[string]string{
		"url credentials": fmt.Sprintf(", proxy: 'http://user:pass@127.0.0.1:%d'", proxyPort),
		"proxy_auth":      fmt.Sprintf(", proxy: 'http://127.0.0.1:%d', proxy_auth: {username: user, password: pass}", proxyPort),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := loadHost(t, bannerCheck(port, check)).Pollers[0]
			p.Poll()
			if p.Status() != PollStatusSuccess {
				t.Errorf("status %v, want success", p.Status())
			}
			if v := value(t, gather(t, p), "poller_service_response_success_boolean"); v != 1 {
				t.Errorf("response matched %v, want 1", v)
			}
		})
	}
}

func TestConnectProxyWrongCredentials(t *testing.T) {
	t.Parallel()
	port := echoServer(t)
	proxyPort := connectProxy(t)
	p := loadHost(t, bannerCheck(port, fmt.Sprintf(", proxy: 'http://user:wrong@127.0.0.1:%d'", proxyPort))).Pollers[0]
	p.Poll()
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed", p.Status())
	}
}

// A proxy that accepts the connection but never answers CONNECT fails the
// poll within the check's timeout.
func TestConnectProxyStalls(t *testing.T) {
	t.Parallel()
	l, proxyPort := listen(t)
	serve(t, l, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	p := loadHost(t, hostConfig(fmt.Sprintf(`
basic_checks:
- {name: x, proto: tcp, port: 1, timeout: 200ms, proxy: 'http://127.0.0.1:%d'}
`, proxyPort))).Pollers[0]
	start := time.Now()
	p.Poll()
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("poll took %v through a silent proxy, want about the 200ms timeout", elapsed)
	}
	if p.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed", p.Status())
	}
}
