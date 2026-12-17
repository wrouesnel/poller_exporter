package certutils

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

func TestLoadCertificatesFromPem(t *testing.T) {
	t.Parallel()
	some, err := os.ReadFile("../config/test_data/tls_cacerts/some.crt")
	if err != nil {
		t.Fatal(err)
	}
	other, err := os.ReadFile("../config/test_data/tls_cacerts/other.crt")
	if err != nil {
		t.Fatal(err)
	}
	key := []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
	withHeaders := []byte("-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END CERTIFICATE-----\n")

	// Other blocks are skipped, and trailing text ignored.
	input := bytes.Join([][]byte{key, some, withHeaders, other, []byte("trailing text")}, []byte("\n"))
	certs, err := LoadCertificatesFromPem(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 2 {
		t.Fatalf("%d certificates, want 2", len(certs))
	}

	certs, err = LoadCertificatesFromPem([]byte("not PEM"))
	if err != nil || len(certs) != 0 {
		t.Errorf("non-PEM gave %d certificates, %v", len(certs), err)
	}

	bad := []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
	certs, err = LoadCertificatesFromPem(bytes.Join([][]byte{some, bad}, []byte("\n")))
	if !errors.Is(err, ErrCouldParsePemCertificateBytes) || len(certs) != 1 {
		t.Errorf("bad certificate: %d certificates, %v", len(certs), err)
	}
}
