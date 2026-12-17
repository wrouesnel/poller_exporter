package pollers

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/samber/lo"

	"github.com/pkg/errors"
	"go.uber.org/atomic"
	"shanhu.io/virgo/counting"

	"github.com/wrouesnel/poller_exporter/pkg/config"

	"go.uber.org/zap"

	"math"
	"net/url"

	"github.com/prometheus/client_golang/prometheus"
)

// HTTPService is a degenerate ChallengeResponse service which does specific
// status code checking and always reads all the bytes it's sent. However a
// challenge response poller is quite different to using the HTTP client library
// so an HTTPService only inherits challenge-response configuration, and a basic
// poller for connections - it does not actually a challenge-response service.
type HTTPService struct {
	ChallengeResponseMetricSet
	// Metrics
	responseReceived prometheus.Gauge       // Returns 1 if some type of HTTP response was received
	responseSuccess  prometheus.Gauge       // Returns 1 if the HTTP status code was successful
	responseCount    *prometheus.CounterVec // Cumulative count of success and failed responses
	redirectCount    prometheus.Gauge       // Number of redirects before receiving a response body

	mu    sync.Mutex
	state httpState

	config config.HTTPServiceConfig

	basePoller BasePoller // HTTP service *is not* a base poller but needs to be able to call it.
	Poller                // but it is a Poller
}

// httpState is the outcome of an HTTP poll, published whole like
// challengeResponseState.
type httpState struct {
	challengeResponseState

	lastResponseStatus int   // last status code: -1 before the first poll, 0 for no response
	lastRedirectCount  int64 // last redirect count
}

func (hs *HTTPService) getState() httpState {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	return hs.state
}

func (hs *HTTPService) setState(st httpState) {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	hs.state = st
}

//nolint:funlen
func NewHTTPService(host *Host, opts config.HTTPServiceConfig) *HTTPService {
	if opts.Verb == "" {
		opts.Verb = "GET"
	}

	constantLabels := prometheus.Labels{
		"poller_type": PollerTypeHTTP,
		"hostname":    host.Hostname,
		"name":        opts.Name,
		"protocol":    opts.Protocol,
		"port":        fmt.Sprintf("%d", opts.Port),
	}

	// HTTP checks need TLS SNI to line up. If a URL has been specified with a
	// non-blank hostname, then supply that by default if no SNI name is specified.
	tlsSniName := ""
	if opts.TLSServerNameIndication != nil {
		tlsSniName = *opts.TLSServerNameIndication
	}

	if opts.URL.URL != nil {
		if opts.URL.Hostname() != "" && tlsSniName == "" {
			tlsSniName = opts.URL.Hostname()
		}
	}

	if tlsSniName != "" {
		opts.TLSServerNameIndication = &tlsSniName
	}

	basePoller := NewBasicService(host, opts.BasicServiceConfig, constantLabels)

	newService := HTTPService{
		ChallengeResponseMetricSet: NewChallengeResponseMetricSet(constantLabels),

		responseReceived: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace:   Namespace,
			Subsystem:   "service",
			Name:        "http_response_received_bool",
			Help:        "Was an HTTP response received?",
			ConstLabels: constantLabels,
		}),

		responseSuccess: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace:   Namespace,
			Subsystem:   "service",
			Name:        "http_response_success_bool",
			Help:        "Was the HTTP response code successful",
			ConstLabels: constantLabels,
		}),

		responseCount: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace:   Namespace,
				Subsystem:   "service",
				Name:        "http_response_result_total",
				Help:        "Cumulative count of HTTP response checks",
				ConstLabels: constantLabels,
			},
			[]string{"result"},
		),

		redirectCount: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace:   Namespace,
			Subsystem:   "service",
			Name:        "http_redirects_count",
			Help:        "Number of redirects from the last request",
			ConstLabels: constantLabels,
		}),

		state: httpState{
			challengeResponseState: challengeResponseState{
				serviceChallengeable: PollStatusUnknown,
				serviceResponsive:    PollStatusUnknown,
			},
			lastResponseStatus: -1,
			lastRedirectCount:  -1,
		},

		config:     opts,
		basePoller: basePoller,
		Poller:     basePoller,
	}

	return &newService
}

// checkResponse returns whether a response status is a success.
func (hs *HTTPService) checkResponse(lastResponseStatus int) Status {
	if _, ok := hs.config.SuccessStatuses[lastResponseStatus]; ok {
		return PollStatusSuccess
	}
	if lastResponseStatus == -1 {
		return PollStatusUnknown
	}
	// Anything that's not 0 is also allowed if not defined
	if len(hs.config.SuccessStatuses) == 0 && lastResponseStatus != 0 {
		return PollStatusSuccess
	}

	return PollStatusFailed
}

// Return true if the last polled status was one of the allowed statuses.
func (hs *HTTPService) Status() Status {
	// Check underlying connection succeeeded
	if hs.basePoller.Status() == PollStatusFailed || hs.basePoller.Status() == PollStatusUnknown {
		return hs.basePoller.Status()
	}
	return hs.checkResponse(hs.getState().lastResponseStatus)
}

func (hs *HTTPService) Describe(ch chan<- *prometheus.Desc) {
	hs.responseReceived.Describe(ch)
	hs.responseSuccess.Describe(ch)
	hs.responseCount.Describe(ch)
	hs.redirectCount.Describe(ch)

	// Collect the challenge response metrics
	hs.ChallengeResponseMetricSet.Describe(ch)

	hs.basePoller.Describe(ch) // Call base describe
}

func (hs *HTTPService) Collect(ch chan<- prometheus.Metric) {
	st := hs.getState()
	// Was *any* response received?
	switch {
	case st.lastResponseStatus > 0:
		hs.responseReceived.Set(1)
	case st.lastResponseStatus == 0:
		hs.responseReceived.Set(0)
	default:
		hs.responseReceived.Set(math.NaN())
	}
	// Check if the response was a success code
	hs.responseSuccess.Set(float64(hs.Status()))
	// Set the redirect count
	hs.redirectCount.Set(float64(st.lastRedirectCount))

	st.setMetrics(&hs.ChallengeResponseMetricSet)

	hs.responseReceived.Collect(ch)
	hs.responseSuccess.Collect(ch)
	hs.responseCount.Collect(ch)
	hs.redirectCount.Collect(ch)

	// Collect the challenge response metrics
	hs.ChallengeResponseMetricSet.Collect(ch)

	// Parent status (challenge response metrics)
	hs.basePoller.Collect(ch)
}

// isReader Returns true if challenger is setup to read responses.
func (hs *HTTPService) isReader() bool {
	return (hs.config.ResponseRegex != nil || hs.config.ResponseBinary != nil || hs.config.ResponseLiteral != nil)
}

// isWriter returns true if the challenger is setup to write requests.
func (hs *HTTPService) isWriter() bool {
	return (hs.config.ChallengeString != nil || hs.config.ChallengeBinary != nil)
}

//nolint:funlen,cyclop
func (hs *HTTPService) Poll() {
	l := hs.log().With(zap.String("verb", hs.config.Verb.String()),
		zap.String("hostname", hs.Host().Hostname),
		zap.Uint64("port", hs.Port()),
	)

	var st httpState
	defer func() { hs.setState(st) }()

	l.Debug("Getting network connection from base poller")
	conn := hs.basePoller.doPoll()
	if conn == nil {
		// If no connection after poll, set metrics to fail statuses and exit.
		st.noChallenge()
		st.noResponse()
		return
	}
	defer func() {
		if err := conn.Close(); err != nil {
			// This happens normally, ignore it.
			if !errors.Is(err, net.ErrClosed) {
				l.Info("Error closing connection", zap.String("error", err.Error()))
			}
		}
	}()

	// HTTP is hard to trace - use the counting conn so we can get request size.
	connCounters := counting.NewConnCounters()
	// It wraps the raw connection: the HTTP transport closes it when it
	// follows a redirect, and the redirected request still needs the poll's
	// context, so only the deferred conn.Close above releases that.
	countingConn := conn.wrap(counting.NewConn(conn.Conn, connCounters))
	countingConn.cancel = nil

	// Get the URL
	var url url.URL
	var hostHeader string
	if hs.config.URL.URL != nil {
		url = *hs.config.URL.URL
		// This is deliberate - the Go library will "helpfully" re-establish
		// the connection if TLS wasn't already on the connection - which we don't want.
		url.Scheme = "http"
		hostHeader = url.Host
	} else {
		l.Debug("Using default URL for HTTP poller")
		// Build a default URL from the hostname and port, so relative
		// redirects stay on the port. The Host header is the bare hostname.
		url.Host = net.JoinHostPort(hs.Host().Hostname, fmt.Sprintf("%d", hs.Port()))
		url.Scheme = "http"
		hostHeader = hs.Host().Hostname
	}

	l = l.With(zap.String("uri", url.String()))

	// Get the headers
	headers := make(http.Header)
	for _, headerMap := range hs.config.Headers {
		for name, value := range headerMap {
			headers.Add(name, value)
		}
	}

	l.Debug("Creating new HTTP client for request")
	client, redirectCount := NewHTTPClient(countingConn,
		hs.config.EnableRedirects, hs.config.HTTPMaxRedirects,
		httpTLSConfig{
			TLSEnable:               hs.config.TLSEnable,
			TLSVerifyFailOk:         hs.config.TLSVerifyFailOk,
			TLSServerNameIndication: hs.config.TLSServerNameIndication,
			TLSCertificatePin:       hs.config.TLSCertificatePin,
			TLSCACerts:              hs.config.TLSCACerts,
		},
		lo.Keys(headers),
	)

	// Get the challenge
	var bodyWriter io.ReadCloser
	if hs.isWriter() {
		var challenge []byte
		switch {
		case hs.config.ChallengeBinary != nil:
			challenge = hs.config.ChallengeBinary
		case hs.config.ChallengeString != nil:
			challenge = []byte(*hs.config.ChallengeString)
		}
		bodyWriter = io.NopCloser(bytes.NewBuffer(challenge))
	}

	// Construct the request. Its context carries the poll's deadline to any
	// connection a redirect dials.
	httpRequest := (&http.Request{
		Method: hs.config.Verb.String(),
		URL:    &url,
		Header: headers,
		Body:   bodyWriter,
		Host:   hostHeader,
	}).WithContext(conn.Context())

	if authCfg := hs.config.RequestAuth.BasicAuth; authCfg != nil {
		l.Debug("Request configured with BasicAuth")
		httpRequest.SetBasicAuth(authCfg.Username, authCfg.Password)
	}

	st.serviceChallengeStart = time.Now() // Start time from initial request
	l.Debug("Executing HTTP request")
	resp, err := client.Do(httpRequest)
	st.serviceChallengeSize = float64(connCounters.Write.Count())
	st.serviceChallengeDuration = time.Since(st.serviceChallengeStart)
	if err != nil {
		l.Info("Error making HTTP request to host ", zap.String("hostname", hs.Host().Hostname), zap.Error(err))
		st.lastResponseStatus = 0
		st.lastRedirectCount = redirectCount.Load()
		st.serviceChallengeable = PollStatusFailed
		st.serviceResponsive = PollStatusFailed
		hs.responseCount.WithLabelValues(MetricLabelFailed).Inc()
		st.countResults(&hs.ChallengeResponseMetricSet)
		return
	}

	defer resp.Body.Close()
	l.Debug("HTTP response",
		zap.Int("http_status_code", resp.StatusCode),
		zap.String("http_status", resp.Status))
	// Service responded - set status code
	st.lastResponseStatus = resp.StatusCode
	// Get the redirect count after the request
	st.lastRedirectCount = redirectCount.Load()
	st.serviceChallengeable = PollStatusSuccess

	// Handle counters
	if hs.checkResponse(st.lastResponseStatus) == PollStatusSuccess {
		hs.responseCount.WithLabelValues(MetricLabelSuccess).Inc()
	} else {
		hs.responseCount.WithLabelValues(MetricLabelFailed).Inc()
	}

	// Do response body matching
	if hs.isReader() {
		st.serviceResponsive, st.serviceResponseSize, st.serviceResponseTTB = TryReadMatch(resp.Body, &hs.config.ChallengeResponseConfig)
		st.serviceResponseDuration = time.Since(st.serviceChallengeStart)
	} else {
		// If we're not a reader, then responsiveNess is unknown again.
		st.noResponse()
	}

	st.countResults(&hs.ChallengeResponseMetricSet)
	l.Debug("Finished HTTP poll")
}

var (
	ErrTooManyRedirects  = errors.New("Too many redirects")
	ErrRedirectDowngrade = errors.New("redirect from HTTPS to plain HTTP refused")
)

// httpTLSConfig is a local struct used to pass TLS config parameters to the HTTP client creator function.
// This is necessary because in the case of redirects to TLS enabled servers, we need to pass through
// the underlying TLS config in order to get sensible polling.
type httpTLSConfig struct {
	TLSEnable               bool
	TLSVerifyFailOk         bool
	TLSServerNameIndication *string
	TLSCertificatePin       *config.TLSCertificateMap
	TLSCACerts              config.TLSCertificatePool
}

// NewHTTPClient returns an HTTP client which talks over the already established
// connection. On a redirect to another host (or port), it drops the
// Authorization header and the named headers (the check's own), so their
// credentials go only where they were configured for.
//
//nolint:funlen,cyclop
func NewHTTPClient(conn *PollConnection, enableRedirects bool, maxRedirects int64, tlsOptions httpTLSConfig, ownHeaders []string) (*http.Client, *atomic.Int64) {
	redirectCount := atomic.NewInt64(0)
	connectionUsed := atomic.NewBool(false)
	clientDialer := conn.Dialer()
	originalHost := ""
	if remote, _, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
		originalHost = remote
	}
	if tlsOptions.TLSServerNameIndication != nil {
		originalHost = *tlsOptions.TLSServerNameIndication
	}

	dialContextFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		l := zap.L().With(
			zap.String("network", network),
			zap.String("addr", addr),
			zap.Bool("http_redirect_conn", true),
		)

		if connectionUsed.Load() {
			// If the connection was already used then the HTTP client will close it.
			// Our contract with the user is if they want redirects they want to see
			// if the HTTP winds up somewhere sensible - but for that we need to
			// allow connections to other locations while still respecting the
			// deadline on the poll as it was originally established.
			// PollConnection implements net.Conn but carries a deadline through
			// for us to dial new connections with.
			newConn, err := clientDialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err //nolint:wrapcheck
			}
			if err := newConn.SetDeadline(conn.deadline); err != nil {
				l.Debug("Error setting deadline on new connection for HTTP transport", zap.Error(err))
				_ = newConn.Close()
				return nil, err //nolint:wrapcheck
			}
			return newConn, nil
		}
		connectionUsed.Store(true)
		return conn, nil
	}

	dialTLSContextFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		// If the redirect is to a TLS endpoint, then we want to carry through the
		// TLS settings from the underlying poller. This requires us to partially
		// reimplemnt the TLS poller checks, but we won't record the outcome - intermediately
		// broken TLS isn't something we bother checking since redirects can go anywhere.

		l := zap.L().With(
			zap.String("network", network),
			zap.String("addr", addr),
			zap.Bool("http_redirect_conn", true),
		)

		// Start by invoking the underlying connection
		conn, err := dialContextFn(ctx, network, addr)
		if err != nil {
			return nil, err
		}

		// Now do the TLS setup
		tlsConfig := &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec
		}

		// Use the check's SNI name for its own host, and the target's name for
		// a redirect to any other.
		tlsSNIName := ""
		if tlsOptions.TLSServerNameIndication != nil {
			tlsSNIName = *tlsOptions.TLSServerNameIndication
		}
		if host, _, err := net.SplitHostPort(addr); err == nil && host != originalHost && net.ParseIP(host) == nil {
			tlsSNIName = host
		}
		tlsConfig.ServerName = tlsSNIName

		tlsConn := tls.Client(conn, tlsConfig)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err //nolint:wrapcheck
		}

		// Execute a manual TLS certificate check. Log all steps since with redirects it
		// might be interesting to see what we're checking.
		hostcert := tlsConn.ConnectionState().PeerCertificates[0]
		logCertificate(l, 0, hostcert)

		intermediates := x509.NewCertPool()
		for idx, cert := range tlsConn.ConnectionState().PeerCertificates[1:] {
			logCertificate(l, idx+1, cert)
			intermediates.AddCert(cert)
		}

		opts := x509.VerifyOptions{
			DNSName:       tlsSNIName,
			Intermediates: intermediates,
			Roots:         tlsOptions.TLSCACerts.CertPool,
		}

		if _, err := hostcert.Verify(opts); err != nil {
			l.Debug("TLS verify failure", zap.Error(err))
			if !tlsOptions.TLSVerifyFailOk {
				_ = tlsConn.Close()
				return nil, err //nolint:wrapcheck
			}
		}

		if tlsOptions.TLSCertificatePin != nil {
			if !tlsOptions.TLSCertificatePin.HasCert(hostcert) {
				l.Debug("Connection failed due to TLS certificate pin not matching")
				_ = tlsConn.Close()
				return nil, errors.New("TLS certificate pin did not match")
			}
		}

		// TLS connection for redirects succeeded.
		return tlsConn, nil
	}

	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// via holds the requests made so far, so this is the redirect count.
			redirectCount.Store(int64(len(via)))
			if !enableRedirects {
				// Report the redirect response itself.
				return http.ErrUseLastResponse
			}
			if int64(len(via)) > maxRedirects {
				return errors.Wrapf(ErrTooManyRedirects, "Stopped after %v redirects", maxRedirects)
			}
			if tlsOptions.TLSEnable {
				// Requests go out as http:// over the poller's own TLS
				// connection, so a relative redirect resolves to http:// as
				// well: send it over TLS. An explicit http:// is a downgrade.
				if location, err := url.Parse(req.Response.Header.Get("Location")); err == nil && location.Scheme == "http" {
					return ErrRedirectDowngrade
				}
				if req.URL.Scheme == "http" {
					req.URL.Scheme = "https"
				}
			}
			if req.URL.Host != via[0].URL.Host {
				req.Header.Del("Authorization")
				for _, name := range ownHeaders {
					req.Header.Del(name)
				}
			}
			return nil
		},
		Transport: &http.Transport{
			DisableKeepAlives: true,
			MaxConnsPerHost:   1,
			DialContext:       dialContextFn,
			DialTLSContext:    dialTLSContextFn,
		},
	}, redirectCount
}
