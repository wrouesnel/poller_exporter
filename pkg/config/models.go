package config

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/wrouesnel/poller_exporter/pkg/certutils"

	"github.com/samber/lo"

	"github.com/pkg/errors"
	"go.uber.org/zap"
)

const (
	TLSCertificatePoolMaxNonFileEntryReturn int = 50
)

var (
	ErrInvalidInputType = errors.New("invalid input type for decoder")
)

// HTTPStatusRange is a range of HTTP status codes which can be specifid in YAML using human-friendly ranging notation.
type HTTPStatusRange map[int]bool

// FromString initializes a new HTTPStatusRange from the given string specifier
//
//nolint:cyclop
func (hsr *HTTPStatusRange) FromString(ranges string) error {
	const HTTPStatusRangeBase int = 10
	const HTTPStatusRangeBitSize int = 32
	*hsr = make(HTTPStatusRange)
	var statusCodes []int
	fields := strings.Fields(ranges)

	for _, v := range fields {
		code, err := strconv.ParseInt(v, HTTPStatusRangeBase, HTTPStatusRangeBitSize)
		if err == nil {
			if err := validStatusCode(code); err != nil {
				return err
			}
			statusCodes = append(statusCodes, int(code))
			continue
		}
		// Didn't work, but might be a range
		if strings.Count(v, "-") == 0 || strings.Count(v, "-") > 1 {
			return errors.New("HTTPStatusRange.FromString: not a valid range")
		}
		// Is a range.
		statusRange := strings.Split(v, "-")
		startCode, err := strconv.ParseInt(statusRange[0], HTTPStatusRangeBase, HTTPStatusRangeBitSize)
		if err != nil {
			return errors.Wrapf(err, "HTTPStatusRange.FromString failed: startCode: %s", v)
		}

		endCode, err := strconv.ParseInt(statusRange[1], HTTPStatusRangeBase, HTTPStatusRangeBitSize)
		if err != nil {
			return errors.Wrapf(err, "HTTPStatusRange.FromString failed: endCode: %s", v)
		}

		if err := validStatusCode(startCode); err != nil {
			return err
		}
		if err := validStatusCode(endCode); err != nil {
			return err
		}

		// Loop over the codes in sequential order
		if startCode < endCode {
			for i := startCode; i < endCode+1; i++ {
				statusCodes = append(statusCodes, int(i))
			}
		} else {
			for i := startCode; i > endCode-1; i-- {
				statusCodes = append(statusCodes, int(i))
			}
		}
	}

	for _, v := range statusCodes {
		(*hsr)[v] = true
	}
	return nil
}

// validStatusCode bounds status codes to three digits, which is what HTTP
// allows, and keeps a mistyped range from allocating millions of entries.
func validStatusCode(code int64) error {
	if code < 100 || code > 999 {
		return errors.Errorf("HTTPStatusRange.FromString: status code %d is not a 3-digit HTTP status", code)
	}
	return nil
}

// UnmarshalText implements the encoding.TextUnmarshaler.
func (hsr *HTTPStatusRange) UnmarshalText(text []byte) error {
	return hsr.FromString(string(text))
}

// MarshalText implements the encoding.TextMarshaler: the codes as single
// codes and runs, such as "200-299 304".
func (hsr HTTPStatusRange) MarshalText() ([]byte, error) {
	var codes []int
	for code, ok := range hsr {
		if ok {
			codes = append(codes, code)
		}
	}
	sort.Ints(codes)

	output := []string{}
	for start := 0; start < len(codes); {
		end := start
		for end+1 < len(codes) && codes[end+1] == codes[end]+1 {
			end++
		}
		if end == start {
			output = append(output, strconv.Itoa(codes[start]))
		} else {
			output = append(output, fmt.Sprintf("%d-%d", codes[start], codes[end]))
		}
		start = end + 1
	}
	return []byte(strings.Join(output, " ")), nil
}

// HTTPVerb wraps string to ensure that verbs are uppercase. It doesn't check if they're
// valid to allow people to do stupid things with them if they want.
type HTTPVerb string

func (d HTTPVerb) String() string {
	return string(d)
}

// MarshalText implements the encoding.TextMarshaler interface.
func (d *HTTPVerb) MarshalText() ([]byte, error) {
	return []byte(*d), nil
}

// UnmarshalText implements the encoding.TextUnmarshaler interface.
func (d *HTTPVerb) UnmarshalText(text []byte) error {
	*d = HTTPVerb(strings.ToUpper(string(text)))
	switch *d {
	case http.MethodGet,
		http.MethodHead,
		http.MethodPost,
		http.MethodPut,
		http.MethodPatch,
		http.MethodDelete,
		http.MethodConnect,
		http.MethodOptions,
		http.MethodTrace:
		return nil
	default:
		return errors.Wrapf(ErrInvalidInputType, "HTTPVerb.UnmarshalText: invalid HTTP verb")
	}
}

// Bytes implements a custom []byte slice implemented TextMarshaller so base64
// binary content can be passed n.
type Bytes []byte

// MarshalText implements the encoding.TextMarshaler interface.
func (d *Bytes) MarshalText() ([]byte, error) {
	return []byte(base64.StdEncoding.EncodeToString(*d)), nil
}

// UnmarshalText implements the encoding.TextUnmarshaler interface.
func (d *Bytes) UnmarshalText(text []byte) error {
	decoded, err := base64.StdEncoding.DecodeString(string(text))
	*d = decoded
	return errors.Wrapf(err, "Bytes.UnmarshalText: base64 decoding failed")
}

// Regexp encapsulates a regexp.Regexp and makes it YAML marshallable.
type Regexp struct {
	*regexp.Regexp
}

// MarshalText implements the encoding.TextMarshaler interface.
func (r *Regexp) MarshalText() ([]byte, error) {
	return []byte(r.String()), nil
}

// UnmarshalText implements the encoding.TextUnmarshaler interface.
func (r *Regexp) UnmarshalText(text []byte) error {
	var err error
	r.Regexp, err = regexp.Compile(string(text))
	if err != nil {
		return errors.Wrapf(err, "UnmarshalText failed: %v", string(text))
	}
	return nil
}

// URL is a custom URL type that allows validation at configuration load time.
type URL struct {
	*url.URL
}

func NewURL(url string) (URL, error) {
	u := URL{nil}
	err := u.UnmarshalText([]byte(url))
	return u, err
}

// UnmarshalYAML implements the yaml.Unmarshaler interface for URLs.
func (u *URL) UnmarshalText(text []byte) error {
	urlp, err := url.Parse(string(text))

	if err != nil {
		return errors.Wrap(err, "URL.UnmarshalText failed")
	}
	u.URL = urlp
	return nil
}

// MarshalYAML implements the yaml.Marshaler interface for URLs.
func (u *URL) MarshalText() ([]byte, error) {
	if u.URL != nil {
		return []byte(u.String()), nil
	}
	return []byte(""), nil
}

// TLSCertificateMap encodes a list of certificates and stores them in a hashmap
// for easy lookups. It is similar to the standard library CertPool.
type Sum224 [sha256.Size224]byte
type TLSCertificateMap struct {
	certMap  map[Sum224]*x509.Certificate
	original []string
}

func (t *TLSCertificateMap) GetCerts() []*x509.Certificate {
	if t.certMap == nil {
		return []*x509.Certificate{}
	}

	return lo.MapToSlice(t.certMap, func(_ Sum224, v *x509.Certificate) *x509.Certificate {
		return v
	})
}

func (t *TLSCertificateMap) HasCert(cert *x509.Certificate) bool {
	if t.certMap == nil {
		return false
	}
	_, found := t.certMap[sha256.Sum224(cert.Raw)]
	return found
}

// AddCert adds a certificate to the map. A nil certificate is ignored.
func (t *TLSCertificateMap) AddCert(cert *x509.Certificate) {
	if cert == nil {
		return
	}
	if t.certMap == nil {
		t.certMap = make(map[Sum224]*x509.Certificate)
	}
	t.certMap[sha256.Sum224(cert.Raw)] = cert
}

// certEntries returns a certificate list setting as strings.
func certEntries(input interface{}) ([]string, error) {
	list, ok := input.([]interface{})
	if !ok {
		return nil, errors.Wrapf(ErrInvalidInputType, "expected a list of certificates, got %T", input)
	}
	entries := make([]string, len(list))
	for i, item := range list {
		entry, ok := item.(string)
		if !ok {
			return nil, errors.Wrapf(ErrInvalidInputType, "certificate list item %d is %T, not a string", i, item)
		}
		entries[i] = entry
	}
	return entries, nil
}

// readPEMEntry returns the PEM of a certificate list entry, which is either a
// file path or the PEM itself, and a short description of it for errors.
//
//nolint:nonamedreturns
func readPEMEntry(entry string) (pem []byte, sample string, err error) {
	if _, statErr := os.Stat(entry); statErr == nil {
		pem, err = os.ReadFile(entry)
		if err != nil {
			return nil, entry, errors.Wrapf(err, "could not read certificate file: %s", entry)
		}
		return pem, entry, nil
	}
	if len(entry) > TLSCertificatePoolMaxNonFileEntryReturn {
		return []byte(entry), entry[:TLSCertificatePoolMaxNonFileEntryReturn], nil
	}
	return []byte(entry), entry, nil
}

// MapStructureDecode implements unmarshalling for TLSCertificateMap. Every
// entry must hold at least one certificate: a mistyped path would otherwise
// turn pinning off.
func (t *TLSCertificateMap) MapStructureDecode(input interface{}) error {
	entries, err := certEntries(input)
	if err != nil {
		return errors.Wrapf(err, "TLSCertificateMap.MapStructureDecode")
	}

	for idx, entry := range entries {
		pem, sample, err := readPEMEntry(entry)
		if err != nil {
			return err
		}
		certificates, err := certutils.LoadCertificatesFromPem(pem)
		if err != nil || len(certificates) == 0 {
			return errors.Wrapf(ErrInvalidPEMFile, "failed at item %v: %v", idx, sample)
		}
		for _, cert := range certificates {
			t.AddCert(cert)
		}
	}

	t.original = entries
	return nil
}

// TLSCertificatePool is our custom type for decoding a certificate pool out of
// YAML.
type TLSCertificatePool struct {
	*x509.CertPool
	original []string
}

// systemCertPool returns the system's trusted certificates. Tests replace it.
var systemCertPool = x509.SystemCertPool //nolint:gochecknoglobals

// MapStructureDecode implements the yaml.Unmarshaler interface for tls_cacerts.
func (t *TLSCertificatePool) MapStructureDecode(input interface{}) error {
	entries, err := certEntries(input)
	if err != nil {
		return errors.Wrapf(err, "TLSCertificatePool.MapStructureDecode")
	}

	t.CertPool = x509.NewCertPool()
	if lo.Contains(entries, TLSCACertsSystem) {
		rootCAs, err := systemCertPool()
		if err != nil {
			zap.L().Warn("could not fetch system certificate pool", zap.Error(err))
		} else {
			t.CertPool = rootCAs
		}
	}

	for idx, entry := range entries {
		if entry == TLSCACertsSystem {
			continue
		}
		pem, sample, err := readPEMEntry(entry)
		if err != nil {
			return err
		}
		if ok := t.AppendCertsFromPEM(pem); !ok {
			return errors.Wrapf(ErrInvalidPEMFile, "failed at item %v: %v", idx, sample)
		}
	}

	t.original = entries
	return nil
}
