package pollers

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"regexp"
	"testing"
	"time"

	"github.com/wrouesnel/poller_exporter/pkg/config"
)

// chunkReader returns its chunks one Read at a time, then err.
type chunkReader struct {
	chunks [][]byte
	err    error
	delay  time.Duration // before the first chunk
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if r.delay > 0 {
		time.Sleep(r.delay)
		r.delay = 0
	}
	if len(r.chunks) == 0 {
		return 0, r.err
	}
	n := copy(p, r.chunks[0])
	r.chunks[0] = r.chunks[0][n:]
	if len(r.chunks[0]) == 0 {
		r.chunks = r.chunks[1:]
	}
	return n, nil
}

func chunks(s ...string) [][]byte {
	out := make([][]byte, len(s))
	for i, c := range s {
		out[i] = []byte(c)
	}
	return out
}

func literal(s string) *string { return &s }

func TestTryReadMatch(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		cfg      config.ChallengeResponseConfig
		reader   *chunkReader
		want     Status
		wantSize float64
	}{
		{
			name:     "literal split across reads",
			cfg:      config.ChallengeResponseConfig{ResponseLiteral: literal("SSH-2.0"), MaxBytes: 4096},
			reader:   &chunkReader{chunks: chunks("SS", "H-", "2.0-server\r\n"), err: io.EOF},
			want:     PollStatusSuccess,
			wantSize: 16, // every byte read, up to and including the read that matched
		},
		{
			name:     "regex split across reads",
			cfg:      config.ChallengeResponseConfig{ResponseRegex: &config.Regexp{Regexp: regexp.MustCompile(`^220 .*ESMTP`)}, MaxBytes: 4096},
			reader:   &chunkReader{chunks: chunks("220 mail.", "example ES", "MTP ready\r\n"), err: io.EOF},
			want:     PollStatusSuccess,
			wantSize: 30,
		},
		{
			name:     "binary prefix",
			cfg:      config.ChallengeResponseConfig{ResponseBinary: []byte{0x00, 0xff}, MaxBytes: 4096},
			reader:   &chunkReader{chunks: [][]byte{{0x00}, {0xff, 0x01}}, err: io.EOF},
			want:     PollStatusSuccess,
			wantSize: 3,
		},
		{
			name:     "no match before close",
			cfg:      config.ChallengeResponseConfig{ResponseLiteral: literal("OK"), MaxBytes: 4096},
			reader:   &chunkReader{chunks: chunks("NOPE"), err: io.EOF},
			want:     PollStatusFailed,
			wantSize: 4,
		},
		{
			name:     "stops at max_bytes",
			cfg:      config.ChallengeResponseConfig{ResponseLiteral: literal("xxxxMATCH"), MaxBytes: 4},
			reader:   &chunkReader{chunks: chunks("xxxx", "MATCH"), err: io.EOF},
			want:     PollStatusFailed,
			wantSize: 4,
		},
		{
			name:     "max_bytes 0 reads until close",
			cfg:      config.ChallengeResponseConfig{ResponseRegex: &config.Regexp{Regexp: regexp.MustCompile(`MATCH`)}, MaxBytes: 0},
			reader:   &chunkReader{chunks: chunks("ab", "cd", "efMATCH"), err: io.EOF},
			want:     PollStatusSuccess,
			wantSize: 11,
		},
		{
			name:     "read error before any byte",
			cfg:      config.ChallengeResponseConfig{ResponseLiteral: literal("OK"), MaxBytes: 4096},
			reader:   &chunkReader{err: errors.New("connection reset")},
			want:     PollStatusFailed,
			wantSize: 0,
		},
		{
			name:     "nothing to match",
			cfg:      config.ChallengeResponseConfig{MaxBytes: 4096},
			reader:   &chunkReader{chunks: chunks("data"), err: io.EOF},
			want:     PollStatusUnknown,
			wantSize: 0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			status, size, _ := TryReadMatch(tc.reader, &tc.cfg)
			if !sameStatus(status, tc.want) {
				t.Errorf("status %v, want %v", status, tc.want)
			}
			if size != tc.wantSize {
				t.Errorf("size %v, want %v", size, tc.wantSize)
			}
		})
	}
}

func TestTryReadMatchTimeToFirstByte(t *testing.T) {
	t.Parallel()
	cfg := config.ChallengeResponseConfig{ResponseLiteral: literal("OK"), MaxBytes: 4096}
	_, _, ttb := TryReadMatch(&chunkReader{chunks: chunks("OK"), delay: 20 * time.Millisecond}, &cfg)
	if ttb < 20*time.Millisecond || ttb > time.Second {
		t.Errorf("time to first byte %v, want about 20ms", ttb)
	}

	_, _, ttb = TryReadMatch(&chunkReader{err: io.EOF}, &cfg)
	if ttb != 0 {
		t.Errorf("time to first byte %v with no bytes, want 0", ttb)
	}
}

func sameStatus(a, b Status) bool {
	return a == b || (math.IsNaN(float64(a)) && math.IsNaN(float64(b)))
}

// A service that sends its banner in pieces, after reading a challenge.
func TestChallengeResponseService(t *testing.T) {
	t.Parallel()
	l, port := listen(t)
	serve(t, l, func(c net.Conn) {
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "HELO\n" {
			return
		}
		for _, part := range []string{"25", "0 he", "llo\r\n"} {
			_, _ = c.Write([]byte(part))
			time.Sleep(5 * time.Millisecond)
		}
	})

	h := loadHost(t, hostConfig(fmt.Sprintf(`
challenge_response_checks:
- name: smtp
  proto: tcp
  port: %d
  timeout: 2s
  challenge: "HELO\n"
  response: "250 hello"
`, port)))
	p := h.Pollers[0]
	p.Poll()

	if p.Status() != PollStatusSuccess {
		t.Fatalf("status %v, want success", p.Status())
	}
	mfs := gather(t, p)
	if v := value(t, mfs, "poller_service_response_size_bytes"); v != 11 {
		t.Errorf("response size %v, want 11", v)
	}
	if v := value(t, mfs, "poller_service_writeable_boolean"); v != 1 {
		t.Errorf("writeable %v, want 1", v)
	}
	if v := counterByResult(mfs, "poller_service_response_total", MetricLabelSuccess); v != 1 {
		t.Errorf("response_total{successful} %v, want 1", v)
	}
	if v := value(t, mfs, "poller_service_port_open_boolean"); v != 1 {
		t.Errorf("port_open %v, want 1", v)
	}
}

func TestChallengeResponseServiceClosedPort(t *testing.T) {
	t.Parallel()
	l, port := listen(t)
	_ = l.Close()

	h := loadHost(t, hostConfig(fmt.Sprintf(`
challenge_response_checks:
- name: banner
  proto: tcp
  port: %d
  timeout: 1s
  response: "hello"
`, port)))
	p := h.Pollers[0]
	p.Poll()

	if p.Status() != PollStatusFailed {
		t.Fatalf("status %v, want failed", p.Status())
	}
	mfs := gather(t, p)
	if v := value(t, mfs, "poller_service_response_success_boolean"); !math.IsNaN(v) {
		t.Errorf("responsive %v, want NaN with no connection", v)
	}
}

// A check that only sends reports whether it could; one that neither sends
// nor reads reports whether it connected.
func TestChallengeResponseServiceWithoutResponse(t *testing.T) {
	t.Parallel()
	got := make(chan []byte, 1)
	l, port := listen(t)
	serve(t, l, func(c net.Conn) {
		b, _ := io.ReadAll(c)
		got <- b
	})

	h := loadHost(t, hostConfig(fmt.Sprintf(`
challenge_response_checks:
- {name: send, proto: tcp, port: %[1]d, timeout: 1s, challenge_b64: AP8B}
- {name: connect, proto: tcp, port: %[1]d, timeout: 1s}
`, port)))
	send, connect := h.Pollers[0], h.Pollers[1]

	send.Poll()
	if send.Status() != PollStatusSuccess {
		t.Errorf("send: status %v, want success", send.Status())
	}
	if b := <-got; string(b) != "\x00\xff\x01" {
		t.Errorf("sent %q, want the binary challenge", b)
	}
	mfs := gather(t, send)
	if v := value(t, mfs, "poller_service_response_success_boolean"); !math.IsNaN(v) {
		t.Errorf("send: response matched %v, want NaN", v)
	}

	connect.Poll()
	if connect.Status() != PollStatusSuccess {
		t.Errorf("connect: status %v, want success", connect.Status())
	}
	if b := <-got; len(b) != 0 {
		t.Errorf("connect: sent %q, want nothing", b)
	}
	if v := value(t, gather(t, connect), "poller_service_writeable_boolean"); !math.IsNaN(v) {
		t.Errorf("connect: writeable %v, want NaN", v)
	}
}
