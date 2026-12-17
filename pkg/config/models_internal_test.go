package config

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wrouesnel/poller_exporter/pkg/certutils"
)

func TestHTTPStatusRangeParse(t *testing.T) {
	t.Parallel()
	var hsr HTTPStatusRange
	for _, bad := range []string{"1-2-3", "abc", "x-200", "200-x", "200-", "-200"} {
		if err := hsr.FromString(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	// A reversed range means the same as the forward one.
	if err := hsr.UnmarshalText([]byte("299-200")); err != nil {
		t.Fatal(err)
	}
	if len(hsr) != 100 || !hsr[200] || !hsr[299] {
		t.Errorf("299-200 gave %d codes", len(hsr))
	}
}

func TestHTTPStatusRangeMarshal(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                        "",
		"200":                     "200",
		"404 200 201 202":         "200-202 404",
		"200-299 301 302 304 500": "200-299 301-302 304 500",
	} {
		var hsr HTTPStatusRange
		if err := hsr.FromString(in); err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		got, err := hsr.MarshalText()
		if err != nil || string(got) != want {
			t.Errorf("%q marshals to %q (%v), want %q", in, got, err, want)
		}
	}
	got, _ := HTTPStatusRange{200: true, 201: false}.MarshalText()
	if string(got) != "200" {
		t.Errorf("a false entry was marshalled: %q", got)
	}
}

func TestHTTPVerb(t *testing.T) {
	t.Parallel()
	var v HTTPVerb
	if err := v.UnmarshalText([]byte("post")); err != nil || v.String() != "POST" {
		t.Errorf("post gave %q, %v", v, err)
	}
	if b, _ := v.MarshalText(); string(b) != "POST" {
		t.Errorf("marshals to %q", b)
	}
	if err := v.UnmarshalText([]byte("FETCH")); !errors.Is(err, ErrInvalidInputType) {
		t.Errorf("FETCH: %v", err)
	}
}

func TestRegexpAndURL(t *testing.T) {
	t.Parallel()
	var r Regexp
	if err := r.UnmarshalText([]byte("(")); err == nil {
		t.Error("invalid regexp accepted")
	}

	var u URL
	if b, _ := u.MarshalText(); string(b) != "" {
		t.Errorf("empty URL marshals to %q", b)
	}
	if _, err := NewURL("http://[::1"); err == nil {
		t.Error("invalid URL accepted")
	}
	u, err := NewURL("https://example.com/x?y=1")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := u.MarshalText(); string(b) != "https://example.com/x?y=1" {
		t.Errorf("URL marshals to %q", b)
	}
}

func loadCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := certutils.LoadCertificatesFromPem(b)
	if err != nil || len(certs) == 0 {
		t.Fatalf("%s: %v", path, err)
	}
	return certs[0]
}

func TestTLSCertificateMap(t *testing.T) {
	t.Parallel()
	some := loadCert(t, "test_data/tls_cacerts/some.crt")
	other := loadCert(t, "test_data/tls_cacerts/other.crt")

	var m TLSCertificateMap
	if len(m.GetCerts()) != 0 || m.HasCert(some) {
		t.Error("empty map has certificates")
	}
	m.AddCert(nil)
	m.AddCert(some)
	m.AddCert(some)
	if !m.HasCert(some) || m.HasCert(other) || len(m.GetCerts()) != 1 {
		t.Errorf("after adding one certificate twice: %d certificates", len(m.GetCerts()))
	}
}

func TestCertificateListDecoding(t *testing.T) {
	t.Parallel()
	pem, err := os.ReadFile("test_data/tls_cacerts/some.crt")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	notPEM := filepath.Join(dir, "not.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("x", 80)

	for _, decoder := range []MapStructureDecoder{&TLSCertificateMap{}, &TLSCertificatePool{}} {
		name := fmt.Sprintf("%T", decoder)

		if err := decoder.MapStructureDecode([]interface{}{string(pem), "test_data/tls_cacerts/other.crt"}); err != nil {
			t.Errorf("%s: valid list: %v", name, err)
		}
		for desc, input := range map[string]interface{}{
			"not a list":           "test_data/tls_cacerts/some.crt",
			"not strings":          []interface{}{5},
			"a directory":          []interface{}{dir},
			"a file of no PEM":     []interface{}{notPEM},
			"a mistyped path":      []interface{}{"test_data/tls_cacerts/smoe.crt"},
			"a long non-PEM entry": []interface{}{long},
		} {
			err := decoder.MapStructureDecode(input)
			if err == nil {
				t.Errorf("%s: %s accepted", name, desc)
				continue
			}
			if strings.Contains(err.Error(), long) {
				t.Errorf("%s: error repeats the whole entry: %v", name, err)
			}
		}
	}
}

func TestTLSCertificatePoolSystem(t *testing.T) {
	// Not parallel: replaces systemCertPool.
	t.Cleanup(func() { systemCertPool = x509.SystemCertPool })
	some := loadCert(t, "test_data/tls_cacerts/some.crt")

	system := x509.NewCertPool()
	system.AddCert(some)
	systemCertPool = func() (*x509.CertPool, error) { return system, nil }
	var pool TLSCertificatePool
	if err := pool.MapStructureDecode([]interface{}{TLSCACertsSystem}); err != nil {
		t.Fatal(err)
	}
	if !pool.Equal(system) {
		t.Error("pool is not the system pool")
	}

	// Without a system pool, the listed certificates are still used.
	systemCertPool = func() (*x509.CertPool, error) { return nil, errors.New("no system roots") }
	if err := pool.MapStructureDecode([]interface{}{TLSCACertsSystem, "test_data/tls_cacerts/other.crt"}); err != nil {
		t.Fatal(err)
	}
	want := x509.NewCertPool()
	want.AddCert(loadCert(t, "test_data/tls_cacerts/other.crt"))
	if !pool.Equal(want) {
		t.Error("pool doesn't hold just the listed certificate")
	}
}
