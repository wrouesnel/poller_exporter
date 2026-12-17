package auth_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/wrouesnel/poller_exporter/pkg/config"
	"github.com/wrouesnel/poller_exporter/pkg/middleware/auth"
)

func TestBasicAuth(t *testing.T) {
	t.Parallel()

	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler, err := auth.SetupAuthHandler(&config.AuthConfig{
		BasicAuthCredentials: []config.BasicAuthConfig{
			{Username: "admin", Password: "first"},
			{Username: "admin", Password: "second"},
			{Username: "nopass"},
		},
	}, next)
	if err != nil {
		t.Fatalf("SetupAuthHandler: %v", err)
	}

	cases := []struct {
		name     string
		username string
		password string
		noAuth   bool
		want     int
	}{
		{name: "no credentials", noAuth: true, want: http.StatusUnauthorized},
		{name: "unknown user", username: "nobody", password: "first", want: http.StatusUnauthorized},
		{name: "wrong password", username: "admin", password: "wrong", want: http.StatusUnauthorized},
		{name: "first password", username: "admin", password: "first", want: http.StatusOK},
		{name: "second password", username: "admin", password: "second", want: http.StatusOK},
		{name: "prefix of a password", username: "admin", password: "firs", want: http.StatusUnauthorized},
		{name: "empty password", username: "admin", password: "", want: http.StatusUnauthorized},
		// A credential with no password is ignored, so it can't log in with
		// an empty password.
		{name: "passwordless credential", username: "nopass", password: "", want: http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			if !tc.noAuth {
				req.SetBasicAuth(tc.username, tc.password)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Errorf("status %d, want %d", rec.Code, tc.want)
			}
			if tc.want == http.StatusUnauthorized && rec.Header().Get("WWW-Authenticate") == "" {
				t.Errorf("401 without a WWW-Authenticate header")
			}
		})
	}
}

func TestNoUsableCredentials(t *testing.T) {
	t.Parallel()

	_, err := auth.SetupAuthHandler(&config.AuthConfig{
		BasicAuthCredentials: []config.BasicAuthConfig{{Username: "nopass"}},
	}, http.NotFoundHandler())
	if !errors.Is(err, auth.ErrNoUsableCredentials) {
		t.Errorf("err = %v, want ErrNoUsableCredentials", err)
	}
}

func TestNoAuthConfigured(t *testing.T) {
	t.Parallel()

	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	for name, cfg := range map[string]*config.AuthConfig{"no credentials": {}, "no auth section": nil} {
		handler, err := auth.SetupAuthHandler(cfg, next)
		if err != nil {
			t.Fatalf("%s: SetupAuthHandler: %v", name, err)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status %d, want %d", name, rec.Code, http.StatusOK)
		}
	}
}
