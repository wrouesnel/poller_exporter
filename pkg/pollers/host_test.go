package pollers

import (
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/wrouesnel/poller_exporter/pkg/config"
)

// The ping tests replace the package's pinger, so they don't run in parallel.

func TestHostPing(t *testing.T) {
	var pinged []string
	pinger = func(ip net.IP, _ time.Duration) (bool, time.Duration) {
		pinged = append(pinged, ip.String())
		return len(pinged) >= 2, 1500 * time.Microsecond // the second attempt answers
	}
	t.Cleanup(func() { pinger = defaultPinger })

	h := loadHost(t, `
hosts:
- hostname: 127.0.0.1
  ping_count: 3
`)
	h.Poll(NewLimiter(1), nil)

	if len(pinged) != 2 || pinged[0] != "127.0.0.1" {
		t.Errorf("pinged %v, want 127.0.0.1 twice", pinged)
	}
	if h.Status() != PollStatusSuccess || h.Latency() != 1500*time.Microsecond {
		t.Errorf("status %v latency %v", h.Status(), h.Latency())
	}
	if h.IP() != "127.0.0.1" {
		t.Errorf("IP %q", h.IP())
	}
	mfs := gather(t, h)
	for name, want := range map[string]float64{
		"poller_host_routable_boolean":      1,
		"poller_host_latency_microseconds":  1500,
		"poller_host_resolvable_boolean":    1,
		"poller_host_polls_total":           1,
		"poller_host_latency_seconds_total": 0.0015,
	} {
		if v := value(t, mfs, name); v != want {
			t.Errorf("%s = %v, want %v", name, v, want)
		}
	}
	if v := counterByResult(mfs, "poller_host_ping_count_total", MetricLabelFailed); v != 1 {
		t.Errorf("ping_count_total{failed} %v, want 1", v)
	}
}

func TestHostPingFails(t *testing.T) {
	pinger = func(net.IP, time.Duration) (bool, time.Duration) { return false, 0 }
	t.Cleanup(func() { pinger = defaultPinger })

	h := loadHost(t, "hosts:\n- hostname: 127.0.0.1\n  ping_count: 2\n")
	h.Poll(NewLimiter(1), nil)

	if h.Status() != PollStatusFailed {
		t.Errorf("status %v, want failed", h.Status())
	}
	mfs := gather(t, h)
	if v := value(t, mfs, "poller_host_routable_boolean"); v != 0 {
		t.Errorf("routable %v, want 0", v)
	}
	if v := value(t, mfs, "poller_host_latency_microseconds"); !math.IsInf(v, 1) {
		t.Errorf("latency %v, want +Inf", v)
	}
	if v := counterByResult(mfs, "poller_host_ping_count_total", MetricLabelFailed); v != 2 {
		t.Errorf("ping_count_total{failed} %v, want 2", v)
	}
}

func TestHostDisablePingAndUnresolvable(t *testing.T) {
	t.Parallel()
	h := loadHost(t, hostConfig(""))
	if v := value(t, gather(t, h), "poller_host_latency_microseconds"); !math.IsNaN(v) {
		t.Errorf("latency %v before polling, want NaN", v)
	}
	h.Poll(NewLimiter(1), nil)
	if !math.IsNaN(float64(h.Status())) {
		t.Errorf("status %v with ping disabled, want unknown", h.Status())
	}

	// Not a valid DNS name, so it never resolves, whatever the resolver does
	// with unknown names.
	h = loadHost(t, "hosts:\n- hostname: no..such..host\n  disable_ping: true\n")
	h.Poll(NewLimiter(1), nil)
	mfs := gather(t, h)
	if v := value(t, mfs, "poller_host_resolvable_boolean"); v != 0 {
		t.Errorf("resolvable %v, want 0", v)
	}
	if h.IP() != "" {
		t.Errorf("IP %q, want none", h.IP())
	}
}

// Poll requeues the host once its poll frequency has passed.
func TestHostRequeue(t *testing.T) {
	t.Parallel()
	h := loadHost(t, "hosts:\n- hostname: 127.0.0.1\n  disable_ping: true\n  poll_frequency: 100ms\n")
	queue := make(chan *Host, 1)
	start := time.Now()
	h.Poll(NewLimiter(1), queue)
	if got := <-queue; got != h {
		t.Fatal("a different host was requeued")
	}
	if d := time.Since(start); d < 90*time.Millisecond {
		t.Errorf("requeued after %v, want after the 100ms poll frequency", d)
	}
	if h.NextPoll() > 0 || h.SincePoll() < 90*time.Millisecond {
		t.Errorf("NextPoll %v SincePoll %v", h.NextPoll(), h.SincePoll())
	}

	// An overdue host is requeued at once.
	h = loadHost(t, "hosts:\n- hostname: 127.0.0.1\n  disable_ping: true\n  poll_frequency: 1ms\n")
	start = time.Now()
	h.Poll(NewLimiter(1), queue)
	<-queue
	if d := time.Since(start); d > time.Second {
		t.Errorf("overdue host requeued after %v", d)
	}
}

// Repeated checks would export the same metrics and fail every scrape.
func TestHostSkipsDuplicateChecks(t *testing.T) {
	t.Parallel()
	h := loadHost(t, hostConfig(`
basic_checks:
- {name: ssh, proto: tcp, port: 22}
- {name: ssh, proto: tcp, port: 22}
challenge_response_checks:
- {name: ssh, proto: tcp, port: 22, response: SSH}
- {name: ssh, proto: tcp, port: 22, response: SSH}
http_checks:
- {name: ssh, proto: tcp, port: 22}
- {name: ssh, proto: tcp, port: 22}
- {name: ssh, proto: tcp, port: 23}
`))
	if len(h.Pollers) != 4 {
		t.Fatalf("%d pollers, want 4 (one of each repeat, and port 23)", len(h.Pollers))
	}

	collector := NewServiceStatusMetrics(nil)
	collector.AddPoller(h.Pollers...)
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(h, collector)
	if _, err := reg.Gather(); err != nil {
		t.Errorf("gather: %v", err)
	}
}

// Scrapes and the web UI read poll state while polls write it; run with
// -race, this fails on any unsynchronised access.
func TestHostPollWhileCollecting(t *testing.T) {
	t.Parallel()
	port := echoServer(t)
	webPort := httpServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello") }, nil)
	h := loadHost(t, hostConfig(fmt.Sprintf(`
basic_checks:
- {name: tcp, proto: tcp, port: %[1]d, timeout: 1s}
challenge_response_checks:
- {name: banner, proto: tcp, port: %[1]d, timeout: 1s, response: hello}
http_checks:
- {name: web, proto: tcp, port: %[2]d, timeout: 1s, response: hello}
`, port, webPort)))
	collector := NewServiceStatusMetrics(nil)
	collector.AddPoller(h.Pollers...)
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(h, collector)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := reg.Gather(); err != nil {
				t.Errorf("gather: %v", err)
				return
			}
			// What the index page reads.
			_, _, _, _ = h.IP(), h.Status(), h.Latency(), h.NextPoll()
			for _, p := range h.Pollers {
				_ = p.Status()
			}
		}
	}()
	for i := 0; i < 5; i++ {
		h.Poll(NewLimiter(1), nil)
	}
	close(stop)
	wg.Wait()

	for _, p := range h.Pollers {
		if p.Status() != PollStatusSuccess {
			t.Errorf("%s: status %v, want success", p.Name(), p.Status())
		}
	}
}

func TestNewHostNil(t *testing.T) {
	t.Parallel()
	if NewHost(nil) != nil {
		t.Error("NewHost(nil) returned a host")
	}
}

// A proxy setting that slips past config validation fails the poll; it
// doesn't crash the exporter.
func TestBasicServiceBadProxy(t *testing.T) {
	t.Parallel()
	for _, proxy := range []string{"ftp://proxy.example", "http://[::1"} {
		cfg := &config.HostConfig{Hostname: "127.0.0.1"}
		cfg.BasicChecks = []*config.BasicServiceConfig{{Name: "x", Protocol: "tcp", Port: 1}}
		cfg.BasicChecks[0].Proxy = proxy
		p := NewHost(cfg).Pollers[0]
		p.Poll()
		if p.Status() != PollStatusFailed {
			t.Errorf("proxy %q: status %v, want failed", proxy, p.Status())
		}
	}
}

func TestBasicService(t *testing.T) {
	t.Parallel()
	l, port := listen(t)
	serve(t, l, func(net.Conn) {})
	closed, closedPort := listen(t)
	_ = closed.Close()

	h := loadHost(t, hostConfig(fmt.Sprintf(`
basic_checks:
- {name: open, proto: tcp, port: %d, timeout: 1s, extra_labels: {}}
- {name: closed, proto: tcp, port: %d, timeout: 1s}
`, port, closedPort)))
	open, shut := h.Pollers[0], h.Pollers[1]
	if !math.IsNaN(float64(open.Status())) {
		t.Errorf("status %v before polling, want unknown", open.Status())
	}
	open.Poll()
	shut.Poll()
	if open.Status() != PollStatusSuccess {
		t.Errorf("open port: status %v", open.Status())
	}
	if shut.Status() != PollStatusFailed {
		t.Errorf("closed port: status %v", shut.Status())
	}
	if open.Name() != "open" || open.Proto() != "tcp" || open.Port() != uint64(port) || open.Host() != h {
		t.Errorf("accessors: %s %s %d", open.Name(), open.Proto(), open.Port())
	}
	if got := open.Labels()["name"]; got != "open" {
		t.Errorf("name label %q", got)
	}
	if len(open.LogFields()) != 4 {
		t.Errorf("LogFields %v", open.LogFields())
	}
	if v := value(t, gather(t, shut), "poller_service_port_open_boolean"); v != 0 {
		t.Errorf("port_open %v, want 0", v)
	}
}

// Extra labels from the host and the check label the check's metrics.
func TestExtraLabels(t *testing.T) {
	t.Parallel()
	h := loadHost(t, `
host_defaults:
  extra_labels: {site: ""}
  service_defaults:
    extra_labels: {team: ""}
hosts:
- hostname: 127.0.0.1
  disable_ping: true
  extra_labels: {site: syd}
  basic_checks: [{name: x, proto: tcp, port: 1, extra_labels: {team: ops}}]
`)
	labels := h.Pollers[0].Labels()
	if labels["site"] != "syd" || labels["team"] != "ops" {
		t.Errorf("labels %v", labels)
	}
	if got := labelValues(gather(t, h), "poller_host_resolvable_boolean", "site"); len(got) != 1 || got[0] != "syd" {
		t.Errorf("host metric site labels %v", got)
	}
}

// A host whose poll outlasts its poll frequency is requeued at once.
func TestHostOverdue(t *testing.T) {
	t.Parallel()
	l, port := listen(t)
	serve(t, l, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	h := loadHost(t, fmt.Sprintf(`
hosts:
- hostname: 127.0.0.1
  disable_ping: true
  poll_frequency: 1ms
  challenge_response_checks: [{name: slow, proto: tcp, port: %d, timeout: 50ms, response: never}]
`, port))
	queue := make(chan *Host, 1)
	start := time.Now()
	h.Poll(NewLimiter(1), queue)
	<-queue
	if d := time.Since(start); d > time.Second {
		t.Errorf("requeued after %v", d)
	}
	if h.NextPoll() > 0 {
		t.Errorf("NextPoll %v, want overdue", h.NextPoll())
	}
}
