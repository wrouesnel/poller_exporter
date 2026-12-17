package pollers

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"time"

	"github.com/wrouesnel/poller_exporter/pkg/cachedconstants"

	"github.com/wrouesnel/poller_exporter/pkg/config"

	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
)

// ChallengeResponseMetricSet implements the actual challenge-response metrics.
type ChallengeResponseMetricSet struct {
	ServiceRequestSuccessful       prometheus.Gauge // Indicates if the service could be successfully sent data
	ServiceRequestSize             prometheus.Gauge // Number of bytes sent to the service
	ServiceChallengeStartTimeStamp prometheus.Gauge // Timestamp when the most recent service challenge started
	ServiceChallengeTime           prometheus.Gauge // Time it took to send the challenge

	ServiceResponseTimeToFirstByte prometheus.Gauge // Time it took the service to send anything

	ServiceRespondedSuccessfully prometheus.Gauge // Indicates if the service responded with expected data
	ServiceResponseSize          prometheus.Gauge // Number of bytes read before response match
	ServiceResponseDuration      prometheus.Gauge // Time in microseconds to read the response bytes

	ServiceRequestCount                 *prometheus.CounterVec // Cumulative count of service requests
	ServiceRespondedCount               *prometheus.CounterVec // Cumulative count of service responses
	ServiceResponseTimeToFirstByteCount prometheus.Counter     // Cumulative count of service responses
}

func (crms *ChallengeResponseMetricSet) Describe(ch chan<- *prometheus.Desc) {
	crms.ServiceRequestSuccessful.Describe(ch)
	crms.ServiceRequestSize.Describe(ch)
	crms.ServiceChallengeStartTimeStamp.Describe(ch)
	crms.ServiceChallengeTime.Describe(ch)
	crms.ServiceResponseTimeToFirstByte.Describe(ch)
	crms.ServiceRespondedSuccessfully.Describe(ch)
	crms.ServiceResponseSize.Describe(ch)
	crms.ServiceResponseDuration.Describe(ch)
	crms.ServiceRequestCount.Describe(ch)
	crms.ServiceRespondedCount.Describe(ch)
	crms.ServiceResponseTimeToFirstByteCount.Describe(ch)
}
func (crms *ChallengeResponseMetricSet) Collect(ch chan<- prometheus.Metric) {
	crms.ServiceRequestSuccessful.Collect(ch)
	crms.ServiceRequestSize.Collect(ch)
	crms.ServiceChallengeStartTimeStamp.Collect(ch)
	crms.ServiceChallengeTime.Collect(ch)
	crms.ServiceResponseTimeToFirstByte.Collect(ch)
	crms.ServiceRespondedSuccessfully.Collect(ch)
	crms.ServiceResponseSize.Collect(ch)
	crms.ServiceResponseDuration.Collect(ch)
	crms.ServiceRequestCount.Collect(ch)
	crms.ServiceRespondedCount.Collect(ch)
	crms.ServiceResponseTimeToFirstByteCount.Collect(ch)
}

// NewChallengeResponseMetricSet initializes a new set of metrics with the given constant labels.
//
//nolint:funlen
func NewChallengeResponseMetricSet(constantLabels prometheus.Labels) ChallengeResponseMetricSet {
	metricSet := ChallengeResponseMetricSet{
		ServiceRequestSuccessful: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Namespace:   Namespace,
				Subsystem:   "service",
				Name:        "writeable_boolean",
				Help:        "true (1) if the service could be sent data, 0 for failed, NaN for unknown",
				ConstLabels: constantLabels,
			},
		),
		ServiceRequestSize: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Namespace:   Namespace,
				Subsystem:   "service",
				Name:        "request_size_bytes",
				Help:        "Number of bytes sent to the service",
				ConstLabels: constantLabels,
			},
		),
		ServiceChallengeStartTimeStamp: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Namespace:   Namespace,
				Subsystem:   "service",
				Name:        "request_timestamp_seconds",
				Help:        "Timestamp when the service challenge was initiated",
				ConstLabels: constantLabels,
			},
		),
		ServiceChallengeTime: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Namespace:   Namespace,
				Subsystem:   "service",
				Name:        "request_time_microseconds",
				Help:        "Time it took to send the request to the service",
				ConstLabels: constantLabels,
			},
		),
		ServiceResponseTimeToFirstByte: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Namespace:   Namespace,
				Subsystem:   "service",
				Name:        "response_time_to_first_byte_microseconds",
				Help:        "Time it took for the first response byte to arrive",
				ConstLabels: constantLabels,
			},
		),
		ServiceRespondedSuccessfully: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Namespace:   Namespace,
				Subsystem:   "service",
				Name:        "response_success_boolean",
				Help:        "true (1) if the target port responded with expected data, 0 for failed, NaN for unknown",
				ConstLabels: constantLabels,
			},
		),
		ServiceResponseSize: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Namespace:   Namespace,
				Subsystem:   "service",
				Name:        "response_size_bytes",
				Help:        "Number of bytes the service responded with before request was satisified",
				ConstLabels: constantLabels,
			},
		),
		ServiceResponseDuration: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Namespace:   Namespace,
				Subsystem:   "service",
				Name:        "response_time_microseconds",
				Help:        "Time the response took to be received in microseconds.",
				ConstLabels: constantLabels,
			},
		),
		ServiceRequestCount: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace:   Namespace,
				Subsystem:   "service",
				Name:        "writeable_total",
				Help:        "cumulative count of service request success and failures",
				ConstLabels: constantLabels,
			},
			[]string{"result"},
		),
		ServiceRespondedCount: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace:   Namespace,
				Subsystem:   "service",
				Name:        "response_total",
				Help:        "cumulative count of service response successes and failures",
				ConstLabels: constantLabels,
			},
			[]string{"result"},
		),
		ServiceResponseTimeToFirstByteCount: prometheus.NewCounter(
			prometheus.CounterOpts{
				Namespace:   Namespace,
				Subsystem:   "service",
				Name:        "request_time_to_first_byte_seconds_total",
				Help:        "cumulative count of time the service has taken to send its first byte",
				ConstLabels: constantLabels,
			},
		),
	}
	return metricSet
}

// challengeResponseState is the outcome of a challenge-response poll. A poll
// builds one, then publishes it whole, so a scrape never sees half a poll.
type challengeResponseState struct {
	serviceChallengeable     Status        // Service can be successfully challenged
	serviceChallengeSize     float64       // Number of bytes sent to the service
	serviceChallengeStart    time.Time     // Time the service challenge began
	serviceChallengeDuration time.Duration // Time service took to receive challenge

	serviceResponseTTB time.Duration // Duration from end-of-challenge to first byte of response

	serviceResponsive       Status        // Service responds when challenged
	serviceResponseSize     float64       // Number of bytes service responded with
	serviceResponseDuration time.Duration // Duration to receive total response (upto MaxBytes)
}

// noResponse marks the response as not looked for.
func (st *challengeResponseState) noResponse() {
	st.serviceResponsive = PollStatusUnknown
	st.serviceResponseSize = math.NaN()
	st.serviceResponseDuration = 0
	st.serviceResponseTTB = 0
}

// noChallenge marks the challenge as not sent.
func (st *challengeResponseState) noChallenge() {
	st.serviceChallengeable = PollStatusUnknown
	st.serviceChallengeSize = math.NaN()
	st.serviceChallengeDuration = 0
}

// setMetrics sets the metric set's gauges from the state.
func (st *challengeResponseState) setMetrics(crms *ChallengeResponseMetricSet) {
	crms.ServiceChallengeStartTimeStamp.Set(float64(st.serviceChallengeStart.Unix()))
	crms.ServiceRequestSuccessful.Set(float64(st.serviceChallengeable))
	crms.ServiceRequestSize.Set(st.serviceChallengeSize)
	crms.ServiceChallengeTime.Set(microsecondsOrNaN(st.serviceChallengeDuration))
	crms.ServiceResponseTimeToFirstByte.Set(microsecondsOrNaN(st.serviceResponseTTB))
	crms.ServiceRespondedSuccessfully.Set(float64(st.serviceResponsive))
	crms.ServiceResponseSize.Set(st.serviceResponseSize)
	crms.ServiceResponseDuration.Set(microsecondsOrNaN(st.serviceResponseDuration))
}

// countResults adds the state's outcome to the metric set's counters.
func (st *challengeResponseState) countResults(crms *ChallengeResponseMetricSet) {
	if st.serviceChallengeable == PollStatusSuccess {
		crms.ServiceRequestCount.WithLabelValues(MetricLabelSuccess).Inc()
	} else {
		crms.ServiceRequestCount.WithLabelValues(MetricLabelFailed).Inc()
	}

	if st.serviceResponsive == PollStatusSuccess {
		crms.ServiceRespondedCount.WithLabelValues(MetricLabelSuccess).Inc()
	} else {
		crms.ServiceRespondedCount.WithLabelValues(MetricLabelFailed).Inc()
	}

	if st.serviceResponseTTB != 0 {
		crms.ServiceResponseTimeToFirstByteCount.Add(st.serviceResponseTTB.Seconds())
	}
}

// microsecondsOrNaN returns d in microseconds, or NaN for 0: nothing takes
// no time, so 0 means it wasn't measured.
func microsecondsOrNaN(d time.Duration) float64 {
	if d == 0 {
		return math.NaN()
	}
	return float64(d / time.Microsecond)
}

// ChallengeResponseService implements a bare challenge-response service.
type ChallengeResponseService struct {
	ChallengeResponseMetricSet

	mu    sync.Mutex
	state challengeResponseState

	config config.ChallengeResponseConfig
	BasePoller
}

func (crs *ChallengeResponseService) getState() challengeResponseState {
	crs.mu.Lock()
	defer crs.mu.Unlock()
	return crs.state
}

func (crs *ChallengeResponseService) setState(st challengeResponseState) {
	crs.mu.Lock()
	defer crs.mu.Unlock()
	crs.state = st
}

func NewChallengeResponseService(host *Host, opts config.ChallengeResponseConfig) *ChallengeResponseService {
	constantLabels := prometheus.Labels{
		"poller_type": PollerTypeChallengeResponse,
		"hostname":    host.Hostname,
		"name":        opts.Name,
		"protocol":    opts.Protocol,
		"port":        fmt.Sprintf("%d", opts.Port),
	}

	basePoller := NewBasicService(host, opts.BasicServiceConfig, constantLabels)

	newService := ChallengeResponseService{
		ChallengeResponseMetricSet: NewChallengeResponseMetricSet(constantLabels),

		state: challengeResponseState{
			serviceChallengeable: PollStatusUnknown,
			serviceResponsive:    PollStatusUnknown,
		},

		BasePoller: basePoller,
		config:     opts,
	}

	return &newService
}

// isReader Returns true if challenger is setup to read responses.
func (crs *ChallengeResponseService) isReader() bool {
	return (crs.config.ResponseRegex != nil || crs.config.ResponseBinary != nil || crs.config.ResponseLiteral != nil)
}

// isWriter returns true if the challenger is setup to write requests.
func (crs *ChallengeResponseService) isWriter() bool {
	return (crs.config.ChallengeString != nil || crs.config.ChallengeBinary != nil)
}

// Status is used by the web-UI for quick inspections.
func (crs *ChallengeResponseService) Status() Status {
	if crs.BasePoller.Status() == PollStatusFailed || crs.BasePoller.Status() == PollStatusUnknown {
		return crs.BasePoller.Status()
	}

	st := crs.getState()
	if crs.isReader() {
		return st.serviceResponsive
	}

	if crs.isWriter() {
		return st.serviceChallengeable
	}

	return crs.BasePoller.Status()
}

func (crs *ChallengeResponseService) PollerType() string {
	return PollerTypeChallengeResponse
}

// Describe returns the Prometheus metrics description.
func (crs *ChallengeResponseService) Describe(ch chan<- *prometheus.Desc) {
	crs.ChallengeResponseMetricSet.Describe(ch)
	// Parent collectors
	crs.BasePoller.Describe(ch)
}

func (crs *ChallengeResponseService) Collect(ch chan<- prometheus.Metric) {
	st := crs.getState()
	st.setMetrics(&crs.ChallengeResponseMetricSet)

	// Collect metric set
	crs.ChallengeResponseMetricSet.Collect(ch)
	// Parent collectors
	crs.BasePoller.Collect(ch)
}

func (crs *ChallengeResponseService) doPoll() net.Conn {
	// Call the parent poller (TLS or basic service)
	conn := crs.BasePoller.doPoll()

	var st challengeResponseState
	// If no connection after poll, set metrics to fail statuses and exit.
	if conn == nil {
		st.noChallenge()
		st.noResponse()
		crs.setState(st)
		return nil
	}

	st.serviceChallengeStart = time.Now()
	switch {
	case crs.isWriter():
		st.serviceChallengeSize, st.serviceChallengeable = crs.Challenge(conn)
		st.serviceChallengeDuration = time.Since(st.serviceChallengeStart)
		switch {
		case !crs.isReader():
			st.noResponse()
		case st.serviceChallengeable == PollStatusSuccess:
			st.serviceResponsive, st.serviceResponseSize, st.serviceResponseTTB = TryReadMatch(conn, &crs.config)
			st.serviceResponseDuration = time.Since(st.serviceChallengeStart)
		default:
			st.serviceResponsive = PollStatusFailed
		}
	case crs.isReader():
		st.noChallenge()
		st.serviceResponsive, st.serviceResponseSize, st.serviceResponseTTB = TryReadMatch(conn, &crs.config)
		st.serviceResponseDuration = time.Since(st.serviceChallengeStart)
	default:
		st.noChallenge()
		st.noResponse()
	}

	st.countResults(&crs.ChallengeResponseMetricSet)
	crs.setState(st)

	crs.log().Debug("Finished challenge_response poll.")
	return conn
}

func (crs *ChallengeResponseService) Poll() {
	conn := crs.doPoll()
	if conn != nil {
		crs.log().Info("Success")
		if err := conn.Close(); err != nil {
			crs.log().Info("Error closing connection", zap.String("error", err.Error()))
		}
	}
}

// Challenge sends the challenge to the service connection, and returns in
// Prometheus form the number of bytes and result.
func (crs *ChallengeResponseService) Challenge(conn io.Writer) (float64, Status) {
	var challenge []byte
	switch {
	case crs.config.ChallengeBinary != nil:
		challenge = crs.config.ChallengeBinary
	case crs.config.ChallengeString != nil:
		challenge = []byte(*crs.config.ChallengeString)
	default:
		// this normally shouldn't happen, but this function cannot return an
		// error so we must send something.
		challenge = []byte("")
	}

	challengeBytes, err := conn.Write(challenge)
	if err != nil {
		crs.log().Info("Connection error doing ChallengeResponse check", zap.Error(err))
		return float64(challengeBytes), PollStatusFailed
	}
	return float64(challengeBytes), PollStatusSuccess
}

// TryReadMatch reads from conn until the response matches, the connection
// closes or fails (such as at its deadline), or max_bytes have been read
// (0 for no limit). It returns whether it matched, the number of bytes read,
// and the time to the first byte.
func TryReadMatch(conn io.Reader, config *config.ChallengeResponseConfig) (Status, float64, time.Duration) {
	l := zap.L()

	var matches func([]byte) bool
	switch {
	case config.ResponseRegex != nil:
		matches = config.ResponseRegex.Match
	case config.ResponseBinary != nil:
		matches = func(b []byte) bool { return bytes.HasPrefix(b, config.ResponseBinary) }
	case config.ResponseLiteral != nil:
		literal := []byte(*config.ResponseLiteral)
		matches = func(b []byte) bool { return bytes.HasPrefix(b, literal) }
	default:
		return PollStatusUnknown, 0, 0
	}

	var allBytes []byte
	readBuf := make([]byte, cachedconstants.PageSize())
	var serviceResponseTTB time.Duration
	startWaitTFB := time.Now()

	for {
		nbytes, err := conn.Read(readBuf)
		if nbytes > 0 && serviceResponseTTB == 0 {
			serviceResponseTTB = time.Since(startWaitTFB)
		}
		allBytes = append(allBytes, readBuf[:nbytes]...)

		if matches(allBytes) {
			l.Debug("Matched response", zap.Int("bytes_till_match", len(allBytes)))
			return PollStatusSuccess, float64(len(allBytes)), serviceResponseTTB
		}

		if err != nil {
			l.Info("Connection error doing ChallengeResponse check", zap.Error(err))
			break
		}

		if config.MaxBytes > 0 && uint64(len(allBytes)) >= config.MaxBytes {
			l.Info("Maximum read bytes exceeded during check",
				zap.Int("bytes_read_without_match", len(allBytes)),
				zap.Uint64("max_bytes_till_fail", config.MaxBytes))
			break
		}
	}

	return PollStatusFailed, float64(len(allBytes)), serviceResponseTTB
}
