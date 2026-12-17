package auth

import (
	"context"
	"crypto/subtle"
	"net/http"

	"github.com/pkg/errors"
	"github.com/shaj13/go-guardian/v2/auth"
	"github.com/shaj13/go-guardian/v2/auth/strategies/union"
	"github.com/wrouesnel/poller_exporter/pkg/config"
	"go.uber.org/zap"

	"github.com/shaj13/go-guardian/v2/auth/strategies/basic"
)

var (
	ErrInvalidUser         = errors.New("Invalid user")
	ErrInvalidCredentials  = errors.New("Invalid credentials")
	ErrNoUsableCredentials = errors.New("basic auth is configured but no credential has a password")
)

// basicValidator generates a basic auth validator function from the supplied map.
//
//nolint:unparam
func basicValidator(userMap map[string][]string) (basic.AuthenticateFunc, error) {
	return func(ctx context.Context, r *http.Request, username, password string) (auth.Info, error) {
		storedPasswords, ok := userMap[username]
		if !ok {
			return nil, ErrInvalidUser
		}
		// Compare against every stored password in constant time, so the
		// response time doesn't reveal how much of a password matched.
		matched := 0
		for _, stored := range storedPasswords {
			matched |= subtle.ConstantTimeCompare([]byte(stored), []byte(password))
		}
		if matched == 1 {
			return auth.NewDefaultUser(username, username, nil, nil), nil
		}
		return nil, ErrInvalidCredentials
	}, nil
}

func passthru(next http.Handler) http.HandlerFunc {
	zap.L().With(zap.String("subsystem", "auth")).Info("Authentication not configured")
	return func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
	}
}

// SetupAuthHandler returns a handler which implements the given AuthConfig object.
func SetupAuthHandler(config *config.AuthConfig, next http.Handler) (http.HandlerFunc, error) {
	if config == nil {
		return passthru(next), nil
	}

	l := zap.L().With(zap.String("subsystem", "auth"))

	if len(config.BasicAuthCredentials) == 0 {
		return passthru(next), nil
	}

	l.Info("Configuring basic authentication")
	authMap := map[string][]string{}
	for _, credential := range config.BasicAuthCredentials {
		// A credential without a password is ignored, as documented: it would
		// otherwise accept an empty password.
		if credential.Password == "" {
			l.Warn("Ignoring basic auth credential with no password", zap.String("username", credential.Username))
			continue
		}
		authMap[credential.Username] = append(authMap[credential.Username], credential.Password)
	}
	if len(authMap) == 0 {
		return nil, ErrNoUsableCredentials
	}

	validator, err := basicValidator(authMap)
	if err != nil {
		return nil, errors.Wrap(err, "basic validator configuration failed")
	}

	strategy := union.New(basic.New(validator))

	return func(w http.ResponseWriter, r *http.Request) {
		l.Debug("Authentication Middleware")
		user, err := strategy.Authenticate(r.Context(), r)
		// Any failure, including missing credentials, is a 401: the union
		// strategy wraps its strategies' errors, and returns no user with them.
		if err != nil || user == nil {
			l.Debug("Authentication Failed", zap.Error(err))
			w.Header().Set("WWW-Authenticate", `Basic realm="poller_exporter", charset="UTF-8"`)
			code := http.StatusUnauthorized
			http.Error(w, http.StatusText(code), code)
			return
		}

		l.Debug("Authentication Success", zap.String("user", user.GetUserName()))
		next.ServeHTTP(w, r)
	}, nil
}
