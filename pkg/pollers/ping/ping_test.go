package ping

import (
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// fakeSocket answers echo requests the way the kernel delivers replies to a
// raw ICMP socket, after first delivering the packets in noise.
type fakeSocket struct {
	t       *testing.T
	network string
	answer  bool     // reply to echo requests
	noise   []packet // delivered before any reply
	readErr []error  // returned by ReadFrom before anything else
	failSet bool     // SetReadDeadline fails
	failW   bool     // WriteTo fails
	mu      sync.Mutex
	queue   []packet
	dl      time.Time
	closed  bool
}

type packet struct {
	data []byte
	from net.Addr
}

func (s *fakeSocket) SetReadDeadline(t time.Time) error {
	if s.failSet {
		return errors.New("deadline not supported")
	}
	s.dl = t
	return nil
}

func (s *fakeSocket) WriteTo(b []byte, dst net.Addr) (int, error) {
	if s.failW {
		return 0, errors.New("network unreachable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queue = append(s.queue, s.noise...)
	if s.answer {
		s.queue = append(s.queue, packet{s.replyTo(b), dst})
	}
	return len(b), nil
}

// replyTo builds the kernel's reply to an echo request.
func (s *fakeSocket) replyTo(b []byte) []byte {
	proto, replyType := 1, icmp.Type(ipv4.ICMPTypeEchoReply)
	if s.network == "ip6:ipv6-icmp" {
		proto, replyType = 58, ipv6.ICMPTypeEchoReply
	}
	msg, err := icmp.ParseMessage(proto, b)
	if err != nil {
		s.t.Errorf("request does not parse: %v", err)
		return nil
	}
	msg.Type = replyType
	out, _ := msg.Marshal(nil)
	if proto == 58 {
		// The kernel fills in the ICMPv6 checksum over a pseudo-header.
		out[2], out[3] = 0xbe, 0xef
	}
	return out
}

func (s *fakeSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.readErr) > 0 {
		err := s.readErr[0]
		s.readErr = s.readErr[1:]
		return 0, nil, err
	}
	if len(s.queue) == 0 {
		s.mu.Unlock()
		time.Sleep(time.Until(s.dl))
		s.mu.Lock()
		return 0, nil, os.ErrDeadlineExceeded
	}
	p := s.queue[0]
	s.queue = s.queue[1:]
	return copy(b, p.data), p.from, nil
}

func (s *fakeSocket) Close() error {
	s.closed = true
	return nil
}

// useSocket makes Ping use sock, checking it listens on the right network.
func useSocket(t *testing.T, sock *fakeSocket, wantNetwork string) {
	t.Helper()
	sock.t = t
	sock.network = wantNetwork
	listen = func(network, _ string) (packetConn, error) {
		if network != wantNetwork {
			t.Errorf("listened on %s, want %s", network, wantNetwork)
		}
		return sock, nil
	}
	t.Cleanup(func() {
		listen = defaultListen
		if !sock.closed {
			t.Error("socket not closed")
		}
	})
}

var defaultListen = listen

func TestPingIPv4(t *testing.T) {
	ip := net.ParseIP("192.0.2.1")
	sock := &fakeSocket{answer: true, noise: []packet{
		{[]byte("from elsewhere"), &net.IPAddr{IP: net.ParseIP("192.0.2.99")}},
		{[]byte("not the reply"), &net.IPAddr{IP: ip}},
	}}
	useSocket(t, sock, "ip4:icmp")

	ok, latency := Ping(ip, time.Second)
	if !ok || latency <= 0 || latency > time.Second {
		t.Errorf("Ping = %v, %v; want success", ok, latency)
	}
}

func TestPingIPv6(t *testing.T) {
	sock := &fakeSocket{answer: true}
	useSocket(t, sock, "ip6:ipv6-icmp")
	if ok, _ := Ping(net.ParseIP("2001:db8::1"), time.Second); !ok {
		t.Error("IPv6 ping failed")
	}
}

func TestPingNoReply(t *testing.T) {
	sock := &fakeSocket{noise: []packet{{[]byte("short"), &net.IPAddr{IP: net.ParseIP("192.0.2.1")}}}}
	useSocket(t, sock, "ip4:icmp")
	start := time.Now()
	ok, _ := Ping(net.ParseIP("192.0.2.1"), 50*time.Millisecond)
	if ok {
		t.Error("ping succeeded with no reply")
	}
	if d := time.Since(start); d < 40*time.Millisecond || d > time.Second {
		t.Errorf("gave up after %v, want at the 50ms deadline", d)
	}
}

func TestPingReadErrors(t *testing.T) {
	// A passing error is retried.
	sock := &fakeSocket{answer: true, readErr: []error{errors.New("transient")}}
	useSocket(t, sock, "ip4:icmp")
	if ok, _ := Ping(net.ParseIP("192.0.2.1"), time.Second); !ok {
		t.Error("ping failed after a passing read error")
	}
}

func TestPingPersistentReadError(t *testing.T) {
	errs := make([]error, 1<<20)
	for i := range errs {
		errs[i] = errors.New("broken")
	}
	sock := &fakeSocket{answer: true, readErr: errs}
	useSocket(t, sock, "ip4:icmp")
	done := make(chan bool)
	go func() {
		ok, _ := Ping(net.ParseIP("192.0.2.1"), 20*time.Millisecond)
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Error("ping succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Ping spun past its deadline on a persistent read error")
	}
}

func TestPingSocketFailures(t *testing.T) {
	ip := net.ParseIP("192.0.2.1")
	for name, sock := range map[string]*fakeSocket{
		"deadline": {failSet: true, answer: true},
		"write":    {failW: true},
	} {
		t.Run(name, func(t *testing.T) {
			useSocket(t, sock, "ip4:icmp")
			if ok, _ := Ping(ip, time.Second); ok {
				t.Error("ping succeeded")
			}
		})
	}

	listen = func(string, string) (packetConn, error) { return nil, errors.New("operation not permitted") }
	t.Cleanup(func() { listen = defaultListen })
	if ok, _ := Ping(ip, time.Second); ok {
		t.Error("ping succeeded without a socket")
	}
}

func TestPingInvalidIP(t *testing.T) {
	listen = func(string, string) (packetConn, error) {
		t.Error("listened for an invalid IP")
		return nil, errors.New("unexpected")
	}
	t.Cleanup(func() { listen = defaultListen })
	if ok, _ := Ping(net.IP{1, 2, 3}, time.Second); ok {
		t.Error("ping succeeded for an invalid IP")
	}
}

// With a raw socket available, Ping reaches loopback for real; without
// one, it reports failure rather than crashing.
func TestPingRealSocket(t *testing.T) {
	for ip, network := range map[string]string{"127.0.0.1": "ip4:icmp", "::1": "ip6:ipv6-icmp"} {
		ok, _ := Ping(net.ParseIP(ip), time.Second)
		sock, err := icmp.ListenPacket(network, "")
		if err != nil {
			t.Logf("no raw %s socket (%v): only checked that %s fails cleanly", network, err, ip)
			if ok {
				t.Errorf("ping of %s succeeded without a raw socket", ip)
			}
			continue
		}
		_ = sock.Close()
		if !ok {
			t.Errorf("ping of %s failed with a raw socket available", ip)
		}
	}
}

func TestICMPSequence(t *testing.T) {
	a, b := getICMPSequence(), getICMPSequence()
	if b != a+1 {
		t.Errorf("sequence %d then %d", a, b)
	}
}
