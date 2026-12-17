package pollers

import (
	"crypto/tls"
	"crypto/x509"
	"math"
	"net"

	"github.com/samber/lo"

	"github.com/wrouesnel/poller_exporter/pkg/config"

	"go.uber.org/zap"

	"github.com/prometheus/client_golang/prometheus"
)

// A TLS protected service. This can be any type of service, and simply adds
// certificate metrics to the base service. As a result it is not directly
// instantiated.
type TLSService struct {
	CertificateNotAfter   *prometheus.GaugeVec   // Epoch time the SSL certificate expires
	CertificateNotBefore  *prometheus.GaugeVec   // Epoch time the SSL certificate is not valid before
	CertificateValid      *prometheus.GaugeVec   // Whether the certificate validates to this host
	CertificateValidCount *prometheus.CounterVec // Cumulative count of SSL validations

	CertificateMatchesPin prometheus.Gauge // Whether the certificate matches the pinned certificate list

	tlsVerifyFailOk bool                      // Status can be OK if TLS verify fails.
	tlsSniName      string                    // SNI name if status is not okay
	tlsRootCAs      *x509.CertPool            // Certificate pool to validate the service with
	tlsPinMap       *config.TLSCertificateMap // TLS certificates which are considered pinned

	statusTLS *atomicStatus // tracks whether the current TLS status is verified

	BasePoller
}

func (s *TLSService) Status() Status {
	if s.BasePoller.Status() == PollStatusSuccess {
		// Port is Open. Check if certificate verified.
		return s.statusTLS.Load()
	}
	return s.BasePoller.Status()
}

func (s *TLSService) Describe(ch chan<- *prometheus.Desc) {
	s.CertificateNotAfter.Describe(ch)
	s.CertificateNotBefore.Describe(ch)
	s.CertificateValid.Describe(ch)
	s.CertificateValidCount.Describe(ch)

	s.CertificateMatchesPin.Describe(ch)

	// Do basic service collection
	s.BasePoller.Describe(ch)
}

func (s *TLSService) Collect(ch chan<- prometheus.Metric) {
	s.CertificateNotAfter.Collect(ch)
	s.CertificateNotBefore.Collect(ch)
	s.CertificateValid.Collect(ch)
	s.CertificateValidCount.Collect(ch)

	s.CertificateMatchesPin.Collect(ch)

	// Do basic service collection
	s.BasePoller.Collect(ch)
}

// Poll but for the SSL service.
func (s *TLSService) Poll() {
	conn := s.doPoll()
	if conn != nil {
		s.log().Info("Success")
		if err := conn.Close(); err != nil {
			s.log().Info("Error closing connection", zap.String("error", err.Error()))
		}
	}
}

func (s *TLSService) doPoll() *PollConnection {
	conn := s.BasePoller.doPoll()
	if conn == nil {
		return nil
	}

	// Upgrade to TLS connection
	conn = s.scrapeTLS(conn)
	return conn
}

// resetCertificateMetrics clears the certificate metrics, so they describe
// only the certificate of the latest poll, if it got one. They are labelled
// by the peer's common name, which the peer chooses: keeping old series
// would let it create any number of them, and leave stale values behind.
func (s *TLSService) resetCertificateMetrics() {
	s.CertificateNotAfter.Reset()
	s.CertificateNotBefore.Reset()
	s.CertificateValid.Reset()
	s.CertificateMatchesPin.Set(math.NaN())
}

// Scrape TLS data from a dialed connection. On failure it closes conn and
// returns nil.
func (s *TLSService) scrapeTLS(conn *PollConnection) *PollConnection {
	s.log().Debug("Establish TLS connnection",
		zap.String("tls_sni_name", s.tlsSniName),
		zap.Bool("tls_verify_fail_ok", s.tlsVerifyFailOk))
	tlsConfig := &tls.Config{
		ServerName:         s.tlsSniName,
		InsecureSkipVerify: true, //nolint:gosec
	}
	// TLS goes over the raw connection: closing the TLS connection mustn't
	// release the poll's context, which the returned PollConnection owns.
	tlsConn := tls.Client(conn.Conn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		s.log().Debug("TLS handshake failed", zap.Error(err))
		s.resetCertificateMetrics()
		s.statusTLS.Store(PollStatusFailed)
		_ = conn.Close()
		return nil
	}

	hostcert := tlsConn.ConnectionState().PeerCertificates[0]
	logCertificate(s.log(), 0, hostcert)

	intermediates := x509.NewCertPool()
	for idx, cert := range tlsConn.ConnectionState().PeerCertificates[1:] {
		logCertificate(s.log(), idx+1, cert)
		intermediates.AddCert(cert)
	}

	opts := x509.VerifyOptions{
		DNSName:       s.tlsSniName,
		Intermediates: intermediates,
		Roots:         s.tlsRootCAs,
	}

	s.resetCertificateMetrics()
	status := PollStatusSuccess
	if _, err := hostcert.Verify(opts); err != nil {
		s.log().Debug("TLS verify failure", zap.Error(err))
		s.CertificateValid.WithLabelValues(hostcert.Subject.CommonName).Set(0)
		s.CertificateValidCount.WithLabelValues(MetricLabelFailed).Inc()
		if !s.tlsVerifyFailOk {
			status = PollStatusFailed
		}
	} else {
		s.log().Debug("TLS verify success")
		s.CertificateValid.WithLabelValues(hostcert.Subject.CommonName).Set(1)
		s.CertificateValidCount.WithLabelValues(MetricLabelSuccess).Inc()
	}

	s.CertificateNotAfter.WithLabelValues(hostcert.Subject.CommonName).Set(float64(hostcert.NotAfter.Unix()))
	s.CertificateNotBefore.WithLabelValues(hostcert.Subject.CommonName).Set(float64(hostcert.NotBefore.Unix()))

	if s.tlsPinMap != nil {
		if s.tlsPinMap.HasCert(hostcert) {
			s.log().Debug("Set status okay due to pinned certificate matching")
			s.CertificateMatchesPin.Set(1)
			status = PollStatusSuccess
		} else {
			s.log().Debug("Set status failed due to pinned certificate NOT matching")
			s.CertificateMatchesPin.Set(0)
			status = PollStatusFailed
		}
	}
	s.statusTLS.Store(status)

	return conn.wrap(tlsConn)
}

// logCertificate logs a certificate of a peer's chain at debug level.
func logCertificate(l *zap.Logger, chainIdx int, cert *x509.Certificate) {
	l.Debug("Peer certificate",
		zap.Int("chain_idx", chainIdx),
		zap.String("x509_subject", cert.Subject.CommonName),
		zap.Strings("x509_dns_names", cert.DNSNames),
		zap.Strings("x509_ip_addrs", lo.Map(cert.IPAddresses, func(ip net.IP, _ int) string { return ip.String() })))
}
