// Prometheus remote-endpoint poller exporter.
// Implements asynchronous remote polling for network endpoints.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/alecthomas/kong"
	"github.com/eknkc/amber"
	"github.com/julienschmidt/httprouter"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/samber/lo"
	"github.com/wrouesnel/multihttp" //nolint: typecheck
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/wrouesnel/poller_exporter/assets"
	"github.com/wrouesnel/poller_exporter/pkg/config"
	"github.com/wrouesnel/poller_exporter/pkg/middleware/auth"
	"github.com/wrouesnel/poller_exporter/pkg/pollers"
	"github.com/wrouesnel/poller_exporter/version"
)

type options struct {
	Version   kong.VersionFlag `help:"Show version number"`
	LogLevel  string           `default:"info"                enum:"debug,info,warning,error"        help:"Logging Level"`
	LogFormat string           `default:"console"             enum:"console,json"                    help:"Logging format"`
	Config    string           `default:"poller_exporter.yml" help:"File to load poller config from"`
}

// exit ends the process. Tests replace it.
var exit = os.Exit //nolint:gochecknoglobals

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		zap.L().Info("Caught signal - exiting", zap.String("signal", sig.String()))
		cancel()
	}()
	exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// run runs the exporter with the given command line until ctx is done or a
// listener fails, and returns the exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var opts options
	exitCode := -1
	// The struct is fixed, so this can't fail.
	parser := lo.Must(kong.New(&opts,
		kong.Vars{"version": version.Version},
		kong.Writers(stdout, stderr),
		kong.Exit(func(code int) {
			if exitCode < 0 {
				exitCode = code
			}
		}),
	))
	_, err := parser.Parse(args)
	parser.FatalIfErrorf(err)
	if exitCode >= 0 {
		// --help, --version or a usage error.
		return exitCode
	}

	// Configure logging. Kong has checked both options against the values
	// zap accepts.
	logConfig := zap.NewProductionConfig()
	logConfig.Encoding = opts.LogFormat
	var logLevel zapcore.Level
	lo.Must0(logLevel.UnmarshalText([]byte(opts.LogLevel)))
	logConfig.Level = zap.NewAtomicLevelAt(logLevel)
	log := lo.Must(logConfig.Build())

	// Replace the global logger to enable logging
	zap.ReplaceGlobals(log)

	return serve(ctx, log.With(zap.String("config_file", opts.Config)), opts.Config)
}

// serve loads the config file, starts polling and serving, and waits until
// ctx is done or a listener fails. It returns the exit code.
func serve(ctx context.Context, appLog *zap.Logger, configFile string) int {
	appLog.Info("Parsing configuration")
	configBytes, err := os.ReadFile(configFile)
	if err != nil {
		appLog.Error("Error loading config", zap.Error(err))
		return 1
	}

	cfg, err := config.Load(configBytes)
	if err != nil {
		appLog.Error("Error loading config", zap.Error(err))
		return 1
	}

	// Load has parsed the same bytes.
	sanitizedCfg := lo.Must(config.LoadAndSanitizeConfig(configBytes))

	registry := prometheus.NewRegistry()
	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}), //nolint:exhaustruct
	)

	appLog.Info("Initialize the host pollers")
	monitoredHosts := setupHosts(cfg, registry)

	handler, err := auth.SetupAuthHandler(cfg.Web.Auth, newRouter(cfg.Web.TelemetryPath, registry, sanitizedCfg, monitoredHosts))
	if err != nil {
		appLog.Error("Failed while setting up authenticator handler", zap.Error(err))
		return 1
	}

	listeners, errCh, err := multihttp.Listen(listenAddresses(cfg.Web), handler)
	if err != nil {
		appLog.Error("Error setting up listeners", zap.Error(err))
		return 1
	}

	startPolling(cfg, monitoredHosts)

	return waitForShutdown(ctx, appLog, listeners, errCh)
}

// setupHosts creates the hosts' pollers and registers their metrics.
func setupHosts(cfg *config.Config, registry prometheus.Registerer) []*pollers.Host {
	// We don't allow duplicate hosts, but also don't want to fail just due
	// to a typo, so keep track and skip duplicates here.
	seenHosts := make(map[string]bool)

	// The status checker needs to know which labels can appear so it can set them.
	customServiceLabels := lo.Union(lo.Keys(cfg.HostDefault.ExtraLabels), lo.Keys(cfg.HostDefault.ServiceDefaults.ExtraLabels))
	statusCollector := pollers.NewServiceStatusMetrics(customServiceLabels)
	registry.MustRegister(statusCollector)

	monitoredHosts := make([]*pollers.Host, 0, len(cfg.Hosts))
	for _, hostCfg := range cfg.Hosts {
		hostLog := zap.L().With(zap.String("hostname", hostCfg.Hostname))
		if seenHosts[hostCfg.Hostname] {
			hostLog.Warn("Discarding repeat configuration of same hostname")
			continue
		}
		seenHosts[hostCfg.Hostname] = true
		hostLog.Debug("Setting up poller for hostname")
		host := pollers.NewHost(hostCfg)
		statusCollector.AddPoller(host.Pollers...)
		monitoredHosts = append(monitoredHosts, host)
		registry.MustRegister(host)
	}
	return monitoredHosts
}

// startPolling starts the dispatcher, which polls each host as it comes
// due, and queues every host for its first poll.
func startPolling(cfg *config.Config, monitoredHosts []*pollers.Host) {
	connectionLimiter := pollers.NewLimiter(cfg.Collector.MaxConnections)
	hostQueue := make(chan *pollers.Host)
	go func() {
		for host := range hostQueue {
			go host.Poll(connectionLimiter, hostQueue)
		}
	}()
	go func() {
		for _, host := range monitoredHosts {
			hostQueue <- host
		}
	}()
}

// readBuildInfo returns the binary's build information. Tests replace it.
var readBuildInfo = debug.ReadBuildInfo //nolint:gochecknoglobals

// newRouter returns the web UI and metrics handler.
func newRouter(telemetryPath string, gatherer prometheus.Gatherer, sanitizedCfg string, monitoredHosts []*pollers.Host) *httprouter.Router {
	// The template is embedded, so it always compiles.
	tmpl := amber.MustCompile(string(lo.Must(assets.Assets.ReadFile("web/templates/index.amber"))), amber.Options{
		PrettyPrint:       true,
		LineNumbers:       false,
		VirtualFilesystem: nil,
	})

	router := httprouter.New()
	router.Handler("GET", telemetryPath,
		promhttp.HandlerFor(gatherer, promhttp.HandlerOpts{
			// Opt into OpenMetrics to support exemplars.
			EnableOpenMetrics: true,
		})) //nolint:exhaustruct
	// Static asset handling
	router.Handler("GET", "/static/*filepath",
		http.FileServer(http.FS(lo.Must(fs.Sub(assets.Assets, "web")))))

	router.GET("/buildinfo", func(w http.ResponseWriter, _ *http.Request, _ httprouter.Params) {
		info, ok := readBuildInfo()
		if !ok {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		// BuildInfo is plain data, so it always encodes.
		_, _ = w.Write(lo.Must(json.Marshal(info)))
	})

	router.GET("/", func(w http.ResponseWriter, _ *http.Request, _ httprouter.Params) {
		data := struct {
			Version       string
			DisplayConfig string
			Hosts         *[]*pollers.Host
		}{
			Version:       version.Version,
			DisplayConfig: sanitizedCfg,
			Hosts:         &monitoredHosts,
		}
		if err := tmpl.Execute(w, &data); err != nil {
			zap.L().Error("Error rendering template", zap.Error(err))
		}
	})
	return router
}

// waitForShutdown waits until ctx is done or a listener fails, closes the
// listeners, and returns the exit code: 1 if a listener failed.
func waitForShutdown(ctx context.Context, appLog *zap.Logger, listeners []net.Listener, errCh <-chan *multihttp.ListenerError) int {
	webCtx, webCancel := context.WithCancel(ctx)
	defer webCancel()

	// Closing the listeners below makes each server stop with
	// net.ErrClosed: that is the shutdown itself, not a failure.
	var closing atomic.Bool
	failed := make(chan struct{})
	go func() {
		for listenerErr := range errCh {
			if closing.Load() && errors.Is(listenerErr.Error, net.ErrClosed) {
				continue
			}
			appLog.Error("Error from listener",
				zap.Error(listenerErr.Error),
				zap.String("listener_addr", listenerErr.Listener.Addr().String()))
			select {
			case <-failed:
			default:
				close(failed)
				webCancel()
			}
		}
	}()
	<-webCtx.Done()

	// Check this before closing the listeners: closing them may report
	// errors too.
	var listenerFailed bool
	select {
	case <-failed:
		listenerFailed = true
	default:
	}
	closing.Store(true)
	for _, listener := range listeners {
		if err := listener.Close(); err != nil {
			appLog.Warn("Error closing listener during shutdown", zap.Error(err))
		}
	}
	if listenerFailed {
		appLog.Error("Exiting after a listener failed")
		return 1
	}
	appLog.Info("Exiting")
	return 0
}

// listenAddresses returns the listen addresses with web.read_header_timeout
// applied to each that doesn't set its own: without one, a client can hold a
// connection open forever by never finishing its request headers.
func listenAddresses(web *config.WebConfig) []string {
	return lo.Map(web.Listen, func(t config.URL, _ int) string {
		if web.ReadHeaderTimeout <= 0 || t.Query().Has("readheadertimeout") {
			return t.String()
		}
		u := *t.URL
		q := u.Query()
		q.Set("readheadertimeout", time.Duration(web.ReadHeaderTimeout).String())
		u.RawQuery = q.Encode()
		return u.String()
	})
}
