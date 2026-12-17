package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/wrouesnel/multihttp"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// unixClient returns an HTTP client that talks to the unix socket at path.
func unixClient(path string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", path)
			},
		},
	}
}

// get fetches path from the exporter, with credentials if user is set.
func get(t *testing.T, client *http.Client, path, user, password string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://exporter"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if user != "" {
		req.SetBasicAuth(user, password)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// waitUp waits until the exporter answers on its socket.
func waitUp(t *testing.T, client *http.Client, done <-chan int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case code := <-done:
			t.Fatalf("exporter exited with %d before serving", code)
		default:
		}
		if resp, err := client.Get("http://exporter/"); err == nil {
			resp.Body.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("exporter never started serving")
}

// writeConfig writes a config listening on a unix socket, and returns the
// config's path and the socket's.
func writeConfig(t *testing.T, body string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "web.sock")
	path := filepath.Join(dir, "config.yml")
	cfg := fmt.Sprintf("web:\n  listen: [\"unix://%s\"]\n%s", sock, body)
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, sock
}

// The exporter serves metrics, the index, build info and static files
// behind its authentication, polls its hosts, and exits 0 when stopped.
func TestRunServesAndStops(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	port := target.Addr().(*net.TCPAddr).Port

	path, sock := writeConfig(t, fmt.Sprintf(`
  auth:
    basic_auth:
    - {username: admin, password: hunter2}
hosts:
- hostname: 127.0.0.1
  disable_ping: true
  basic_checks: [{name: target, proto: tcp, port: %[1]d, timeout: 1s}]
- hostname: 127.0.0.1
  basic_checks: [{name: repeat, proto: tcp, port: %[1]d}]
`, port))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- run(ctx, []string{"--config", path, "--log-level", "debug"}, io.Discard, io.Discard) }()
	client := unixClient(sock)
	waitUp(t, client, done)

	if code, _ := get(t, client, "/metrics", "", ""); code != http.StatusUnauthorized {
		t.Errorf("/metrics without credentials: %d, want 401", code)
	}

	// The first poll may not have finished yet.
	var metrics string
	for i := 0; i < 100 && !strings.Contains(metrics, `poller_service_status_boolean{`); i++ {
		_, metrics = get(t, client, "/metrics", "admin", "hunter2")
		time.Sleep(20 * time.Millisecond)
	}
	for _, want := range []string{`name="target"`, "go_goroutines", "process_start_time_seconds"} {
		if !strings.Contains(metrics, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}
	if strings.Contains(metrics, `name="repeat"`) {
		t.Error("the repeated host was polled")
	}

	code, index := get(t, client, "/", "admin", "hunter2")
	if code != http.StatusOK || !strings.Contains(index, "127.0.0.1") || !strings.Contains(index, "target") {
		t.Errorf("index: %d\n%s", code, index)
	}
	if strings.Contains(index, "hunter2") {
		t.Error("index shows the password")
	}

	code, body := get(t, client, "/buildinfo", "admin", "hunter2")
	var info debug.BuildInfo
	if code != http.StatusOK || json.Unmarshal([]byte(body), &info) != nil || info.GoVersion == "" {
		t.Errorf("/buildinfo: %d %s", code, body)
	}

	if code, body := get(t, client, "/static/js/bootstrap.min.js", "admin", "hunter2"); code != http.StatusOK || len(body) < 1000 {
		t.Errorf("static file: %d, %d bytes", code, len(body))
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit code %d after stopping, want 0", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("exporter didn't stop")
	}
	if _, err := os.Stat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("socket left behind: %v", err)
	}
}

func TestRunFailures(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()

	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for name, path := range map[string]string{
		"missing file":         filepath.Join(dir, "missing.yml"),
		"invalid config":       write("invalid.yml", "collector: {max_connections: 0}\n"),
		"no usable credential": write("auth.yml", "web:\n  auth:\n    basic_auth: [{username: admin}]\n"),
		"busy port":            write("busy.yml", fmt.Sprintf("web:\n  listen: [\"tcp://%s\"]\n", busy.Addr())),
	} {
		if code := run(context.Background(), []string{"--config", path}, io.Discard, io.Discard); code != 1 {
			t.Errorf("%s: exit code %d, want 1", name, code)
		}
	}
}

func TestRunCommandLine(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"--version"}, &stdout, &stderr); code != 0 || strings.TrimSpace(stdout.String()) == "" {
		t.Errorf("--version: exit %d, printed %q", code, stdout.String())
	}

	stdout.Reset()
	if code := run(context.Background(), []string{"--help"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "--config") {
		t.Errorf("--help: exit %d, printed %q", code, stdout.String())
	}

	if code := run(context.Background(), []string{"--bogus"}, &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "unknown flag --bogus") {
		t.Errorf("--bogus: exit %d, printed %q", code, stderr.String())
	}
}

// main stops on SIGTERM and exits 0.
func TestMainStopsOnSignal(t *testing.T) {
	path, sock := writeConfig(t, "")
	exited := make(chan int, 1)
	exit = func(code int) { exited <- code }
	oldArgs := os.Args
	os.Args = []string{"poller_exporter", "--config", path}
	t.Cleanup(func() {
		exit = os.Exit
		os.Args = oldArgs
	})

	go main()
	waitUp(t, unixClient(sock), exited)
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-exited:
		if code != 0 {
			t.Errorf("exit code %d, want 0", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("main didn't stop on SIGTERM")
	}
}

// A listener failing while the exporter runs stops it, with a failure.
func TestWaitForShutdownListenerFails(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan *multihttp.ListenerError, 2)
	errCh <- &multihttp.ListenerError{Listener: l, Error: errors.New("accept failed")}
	errCh <- &multihttp.ListenerError{Listener: l, Error: errors.New("and again")}

	core, logs := observer.New(zap.ErrorLevel)
	if code := waitForShutdown(context.Background(), zap.New(core), []net.Listener{l}, errCh); code != 1 {
		t.Errorf("exit code %d after a listener failed, want 1", code)
	}
	if _, err := l.Accept(); err == nil {
		t.Error("listener left open")
	}
	close(errCh)
	deadline := time.Now().Add(5 * time.Second)
	for logs.FilterMessage("Error from listener").Len() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := logs.FilterMessage("Error from listener").Len(); n != 2 {
		t.Errorf("%d listener errors logged, want 2", n)
	}

	// Listeners that end without an error aren't a failure, and closing an
	// already closed listener is only a warning.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	core, logs = observer.New(zap.WarnLevel)
	ended := make(chan *multihttp.ListenerError)
	close(ended)
	if code := waitForShutdown(ctx, zap.New(core), []net.Listener{l}, ended); code != 0 {
		t.Errorf("exit code %d after a clean stop, want 0", code)
	}
	if logs.FilterMessage("Error closing listener during shutdown").Len() != 1 {
		t.Error("close error not logged")
	}
}

// A clean shutdown closes the listeners, which stops their servers with
// net.ErrClosed: that isn't logged as a listener error.
func TestWaitForShutdownCleanStopLogsNoError(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Unbuffered, so once the sentinel is received the server's own error
	// has been handled.
	errCh := make(chan *multihttp.ListenerError)
	go func() {
		//nolint:gosec // the test only needs Serve's error
		errCh <- &multihttp.ListenerError{Listener: l, Error: http.Serve(l, http.NotFoundHandler())}
		errCh <- &multihttp.ListenerError{Listener: l, Error: errors.New("sentinel")}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	core, logs := observer.New(zap.ErrorLevel)
	if code := waitForShutdown(ctx, zap.New(core), []net.Listener{l}, errCh); code != 0 {
		t.Errorf("exit code %d after a clean stop, want 0", code)
	}
	deadline := time.Now().Add(5 * time.Second)
	for logs.Len() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	for _, entry := range logs.All() {
		if err, _ := entry.ContextMap()["error"].(string); err != "sentinel" {
			t.Errorf("logged %q (error %q) on a clean shutdown", entry.Message, err)
		}
	}
	if logs.Len() != 1 {
		t.Errorf("%d errors logged, want only the sentinel", logs.Len())
	}
}

type failingWriter struct{ httptest.ResponseRecorder }

func (*failingWriter) Write([]byte) (int, error) { return 0, errors.New("client went away") }

func TestRouterErrors(t *testing.T) {
	core, logs := observer.New(zap.ErrorLevel)
	undo := zap.ReplaceGlobals(zap.New(core))
	readBuildInfo = func() (*debug.BuildInfo, bool) { return nil, false }
	t.Cleanup(func() {
		undo()
		readBuildInfo = debug.ReadBuildInfo
	})
	router := newRouter("/metrics", prometheus.NewRegistry(), "", nil)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/buildinfo", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("/buildinfo without build info: %d, want 500", rec.Code)
	}

	w := &failingWriter{*httptest.NewRecorder()}
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if logs.FilterMessage("Error rendering template").Len() != 1 {
		t.Error("a failed render wasn't logged")
	}
}
