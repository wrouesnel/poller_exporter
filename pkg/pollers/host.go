package pollers

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/wrouesnel/poller_exporter/pkg/config"

	"go.uber.org/zap"

	"math"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/wrouesnel/poller_exporter/pkg/pollers/ping"
)

// Hosts are the top of a service hierarchy and contain a number of pollers.
// If the host fails to be resolvable or routable, then all pollers beneath it
// stop returning data (specifically they return NaN).
type Host struct {
	Pollers []Poller // List of services to poll

	// Instantaneous metrics (easy to alert against)
	NumPolls      prometheus.Counter // Number of times polls have been attempted
	LastPollTime  prometheus.Gauge   // Time of last poll
	Resolvable    prometheus.Gauge   // Is the hostname resolvable (IP is always true)
	PathReachable prometheus.Gauge   // Is the host IP routable?
	PingLatency   prometheus.Gauge   // Latency to contact host - NaN if unavailable

	// Tally metrics (more accurate but harder)
	ResolvableCount *prometheus.CounterVec // success/failure count
	ReachableCount  *prometheus.CounterVec // success/failure count
	PingResultCount *prometheus.CounterVec // cumulative count of pings
	LatencyCount    prometheus.Counter     // cumulative latency from successful polls

	// mu guards the poll state below, which a poll writes while a scrape or
	// the web UI reads it.
	mu          sync.Mutex
	ip          string        // Resolved IP address (from last poll)
	lastPoll    time.Time     // Time we last polled
	pingStatus  Status        // Last known ping result
	pingLatency time.Duration // Last known ping time

	*config.HostConfig
}

//nolint:funlen
func NewHost(opts *config.HostConfig) *Host {
	// Sanity check
	if opts == nil {
		zap.L().Error("Received nil hostConfig specification")
		return nil
	}

	hostLabels := prometheus.Labels{"hostname": opts.Hostname}
	if opts.ExtraLabels != nil {
		for labelKey, labelValue := range opts.ExtraLabels {
			hostLabels[labelKey] = labelValue
		}
	}

	// Setup the host
	newHost := Host{
		NumPolls: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace:   Namespace,
			Subsystem:   "host",
			Name:        "polls_total",
			Help:        "Number of times this host has been polled by the exporter",
			ConstLabels: hostLabels,
		}),
		LastPollTime: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace:   Namespace,
			Subsystem:   "host",
			Name:        "last_poll_time",
			Help:        "Last time this host was polled by the exporter",
			ConstLabels: hostLabels,
		}),
		Resolvable: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace:   Namespace,
			Subsystem:   "host",
			Name:        "resolvable_boolean",
			Help:        "Did the last attempt to DNS resolve this host succeed?",
			ConstLabels: hostLabels,
		}),
		PathReachable: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace:   Namespace,
			Subsystem:   "host",
			Name:        "routable_boolean",
			Help:        "Is the resolved IP address routable on this hosts network",
			ConstLabels: hostLabels,
		}),
		PingLatency: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace:   Namespace,
			Subsystem:   "host",
			Name:        "latency_microseconds",
			Help:        "service latency in microseconds",
			ConstLabels: hostLabels,
		}),
		// Cumulative counters
		ResolvableCount: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace:   Namespace,
				Subsystem:   "host",
				Name:        "resolvable_total",
				Help:        "cumulative successful DNS resolutions",
				ConstLabels: hostLabels,
			},
			[]string{"result"},
		),
		ReachableCount: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace:   Namespace,
				Subsystem:   "host",
				Name:        "routable_total",
				Help:        "cumulative successful network route resolutions",
				ConstLabels: hostLabels,
			},
			[]string{"result"},
		),
		PingResultCount: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace:   Namespace,
				Subsystem:   "host",
				Name:        "ping_count_total",
				Help:        "cumulative number of pings sent to the host",
				ConstLabels: hostLabels,
			},
			[]string{"result"},
		),
		LatencyCount: prometheus.NewCounter(
			prometheus.CounterOpts{
				Namespace:   Namespace,
				Subsystem:   "host",
				Name:        "latency_seconds_total",
				Help:        "cumulative service latency in seconds",
				ConstLabels: hostLabels,
			},
		),

		lastPoll:    time.Time{},
		pingStatus:  PollStatusUnknown,
		pingLatency: time.Duration(math.MaxInt64),

		HostConfig: opts,
		Pollers:    make([]Poller, 0, len(opts.BasicChecks)+len(opts.ChallengeResponseChecks)+len(opts.HTTPChecks)),
	}

	// Default everything to NaN since we don't know them
	// newHost.NumPolls.Set(0) // Don't need to reset the counter
	newHost.Resolvable.Set(math.NaN())
	newHost.PathReachable.Set(math.NaN())
	newHost.PingLatency.Set(math.NaN())
	newHost.LastPollTime.Set(math.NaN())

	// Setup it's services. Two checks of one type with the same name,
	// protocol and port would export the same metrics, which fails the whole
	// scrape, so keep the first and skip the rest, as for repeated hosts.
	seen := map[string]bool{}
	addPoller := func(pollerType string, svc config.BasicServiceConfig, newPoller func() Poller) {
		key := fmt.Sprintf("%s/%s/%s/%d", pollerType, svc.Name, svc.Protocol, svc.Port)
		if seen[key] {
			newHost.log().Warn("Discarding repeat configuration of the same check",
				zap.String("poller_type", pollerType), zap.String("name", svc.Name),
				zap.String("proto", svc.Protocol), zap.Uint64("port", svc.Port))
			return
		}
		seen[key] = true
		newHost.Pollers = append(newHost.Pollers, newPoller())
	}

	for _, basicCfg := range opts.BasicChecks {
		addPoller(PollerTypeBasic, *basicCfg, func() Poller { return NewBasicService(&newHost, *basicCfg, nil) })
	}

	for _, crCfg := range opts.ChallengeResponseChecks {
		addPoller(PollerTypeChallengeResponse, crCfg.BasicServiceConfig, func() Poller { return NewChallengeResponseService(&newHost, *crCfg) })
	}

	for _, httpCfg := range opts.HTTPChecks {
		addPoller(PollerTypeHTTP, httpCfg.BasicServiceConfig, func() Poller { return NewHTTPService(&newHost, *httpCfg) })
	}

	return &newHost
}

func (s *Host) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pingStatus
}

// IP is the address the hostname resolved to on the last poll, or "".
func (s *Host) IP() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ip
}

func (s *Host) Latency() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pingLatency
}

func (s *Host) LastPoll() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastPoll
}

func (s *Host) SincePoll() time.Duration {
	return time.Since(s.LastPoll())
}

// Return the expected time till the next poll is attempted.
func (s *Host) NextPoll() time.Duration {
	return time.Until(s.LastPoll().Add(time.Duration(s.PollFrequency)))
}

func (s *Host) Describe(ch chan<- *prometheus.Desc) {
	s.log().Debug("Describe Host Metric", zap.String("host", s.Hostname))
	s.NumPolls.Describe(ch)
	s.LastPollTime.Describe(ch)
	s.Resolvable.Describe(ch)
	s.PathReachable.Describe(ch)
	s.PingLatency.Describe(ch)

	s.ResolvableCount.Describe(ch)
	s.ReachableCount.Describe(ch)
	s.PingResultCount.Describe(ch)
	s.LatencyCount.Describe(ch)

	for _, poller := range s.Pollers {
		poller.Describe(ch)
	}
}

func (s *Host) Collect(ch chan<- prometheus.Metric) {
	s.log().Debug("Collecting Host Metric", zap.String("host", s.Hostname))

	s.NumPolls.Collect(ch)
	s.LastPollTime.Collect(ch)
	s.Resolvable.Collect(ch)

	pingStatus, pingLatency := s.Status(), s.Latency()

	// Reachable?
	s.PathReachable.Set(float64(pingStatus))
	s.PathReachable.Collect(ch)

	//Latency
	switch pingStatus {
	case PollStatusFailed:
		s.PingLatency.Set(math.Inf(1))
	case PollStatusSuccess:
		s.PingLatency.Set(float64(pingLatency / time.Microsecond))
	default: // unknown (NaN)
		s.PingLatency.Set(math.NaN())
	}
	s.PingLatency.Collect(ch)

	s.ResolvableCount.Collect(ch)
	s.ReachableCount.Collect(ch)
	s.PingResultCount.Collect(ch)
	s.LatencyCount.Collect(ch)

	for _, poller := range s.Pollers {
		poller.Collect(ch)
	}
}

// Polls this host, and queues up the next poll.
func (s *Host) Poll(limiter *Limiter, hostQueue chan<- *Host) {
	// Mark the start of the poller and increment the count
	now := time.Now()
	s.mu.Lock()
	s.lastPoll = now
	s.mu.Unlock()
	s.LastPollTime.Set(float64(now.Unix()))
	s.NumPolls.Inc()

	// Use the connection limiter in this closure so we can ensure an unlock
	func() {
		limiter.Lock()
		defer limiter.Unlock()

		var err error

		// Is host resolvable ?
		ipAddrs, err := net.LookupHost(s.Hostname)
		if err != nil {
			s.Resolvable.Set(0)
			s.ResolvableCount.WithLabelValues(MetricLabelFailed).Inc()
			return
		}
		s.mu.Lock()
		s.ip = ipAddrs[0]
		s.mu.Unlock()
		s.Resolvable.Set(1)
		s.ResolvableCount.WithLabelValues(MetricLabelSuccess).Inc()
		s.log().Debug("Resolved hostname")

		// Can the host be reached by ICMP?
		if !s.PingDisable {
			s.doPing()
		} else {
			s.setPing(PollStatusUnknown, s.Latency())
		}

		// Call poller methods
		for _, poller := range s.Pollers {
			s.log().Debug("Invoking Poller", zap.String("poller_name", poller.Name()))
			poller.Poll()
		}
	}()

	// Schedule a requeue of ourselves
	if hostQueue != nil {
		timeToNext := s.NextPoll()
		if timeToNext <= 0 {
			s.log().Debug("Host overdue, queuing immediately", zap.Duration("time_to_next", timeToNext))
		} else {
			s.log().Debug("Host pending, waiting to requeue", zap.Duration("time_to_next", timeToNext))
			<-time.After(timeToNext)
			s.log().Debug("Poll time finished, requeuing")
		}
		hostQueue <- s
	}
}

// Do an ICMP ping.
func (s *Host) doPing() {
	// Try pinging the host up to PingCount times till it responds.
	// possibly we should calculate dropped packets, but there's lots of
	// reasons it could happen and better ways to do it too.
	ip := net.ParseIP(s.IP())
	for i := uint64(0); i < s.PingCount; i++ {
		s.log().Debug("Pinging")
		ok, latency := pinger(ip, time.Duration(s.PingTimeout))
		if ok {
			s.LatencyCount.Add(latency.Seconds())
			s.PingResultCount.WithLabelValues(MetricLabelSuccess).Inc()
			s.log().Info("PollStatusSuccess ICMP ECHO", zap.Duration("pingLatency", latency))
			s.ReachableCount.WithLabelValues(MetricLabelSuccess).Inc()
			s.setPing(PollStatusSuccess, latency)
			return
		}
		s.PingResultCount.WithLabelValues(MetricLabelFailed).Inc()
	}

	s.log().Info("PollStatusFailed ICMP ECHO", zap.Uint64("pings", s.PingCount))
	s.ReachableCount.WithLabelValues(MetricLabelFailed).Inc()
	s.setPing(PollStatusFailed, s.Latency())
}

func (s *Host) setPing(status Status, latency time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pingStatus = status
	s.pingLatency = latency
}

// pinger sends an ICMP echo. Tests replace it, as real pings need privileges.
var pinger = defaultPinger //nolint:gochecknoglobals

var defaultPinger = ping.Ping //nolint:gochecknoglobals

func (s *Host) log() *zap.Logger {
	return zap.L().With(zap.String("host", s.Hostname), zap.String("ip", s.IP()))
}
