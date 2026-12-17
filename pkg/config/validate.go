package config

import (
	"net/url"

	"github.com/pkg/errors"
)

var (
	ErrInvalidConfig = errors.New("invalid configuration")
)

// proxySchemes are the proxy URL schemes a dialer is registered for: x/net's
// SOCKS5, and HTTP CONNECT (registered by the pollers package).
var proxySchemes = map[string]bool{"http": true, "socks5": true, "socks5h": true} //nolint:gochecknoglobals

// ValidateProxy checks a proxy setting: "direct", "environment", or a proxy
// URL with a supported scheme and a host.
func ValidateProxy(proxy string) error {
	switch proxy {
	case "", ProxyDirect, ProxyEnvironment:
		return nil
	}
	u, err := url.Parse(proxy)
	if err != nil {
		// The error can include the URL, and so its password.
		return errors.Wrap(ErrInvalidConfig, "proxy is not a valid URL")
	}
	if !proxySchemes[u.Scheme] {
		return errors.Wrapf(ErrInvalidConfig, "proxy scheme %q is not supported: use http or socks5", u.Scheme)
	}
	if u.Host == "" {
		return errors.Wrap(ErrInvalidConfig, "proxy URL has no host")
	}
	return nil
}

// validate checks what decoding can't: values that would otherwise fail, or
// misbehave, only once polling starts.
func validate(cfg *Config) error {
	if cfg.Collector == nil || cfg.Collector.MaxConnections < 1 {
		return errors.Wrap(ErrInvalidConfig, "collector.max_connections must be at least 1")
	}

	check := func(where string, settings *BasicServiceSettings) error {
		if err := ValidateProxy(settings.Proxy); err != nil {
			return errors.Wrapf(err, "%s", where)
		}
		return nil
	}

	if cfg.HostDefault != nil {
		if err := check("host_defaults.service_defaults", &cfg.HostDefault.ServiceDefaults.BasicServiceSettings); err != nil {
			return err
		}
	}
	for _, host := range cfg.Hosts {
		if err := check(host.Hostname+": service_defaults", &host.ServiceDefaults.BasicServiceSettings); err != nil {
			return err
		}
		for _, svc := range host.BasicChecks {
			if err := check(host.Hostname+": "+svc.Name, &svc.BasicServiceSettings); err != nil {
				return err
			}
		}
		for _, svc := range host.ChallengeResponseChecks {
			if err := check(host.Hostname+": "+svc.Name, &svc.BasicServiceSettings); err != nil {
				return err
			}
		}
		for _, svc := range host.HTTPChecks {
			if err := check(host.Hostname+": "+svc.Name, &svc.BasicServiceSettings); err != nil {
				return err
			}
		}
	}
	return nil
}

// dropNilValues removes keys with no value ("key:" with nothing after it)
// from a decoded config map and the maps nested in it, so an empty section
// means the same as a missing one: its defaults.
func dropNilValues(m map[string]interface{}) {
	for k, v := range m {
		switch t := v.(type) {
		case nil:
			delete(m, k)
		case map[string]interface{}:
			dropNilValues(t)
		case []interface{}:
			for _, item := range t {
				if im, ok := item.(map[string]interface{}); ok {
					dropNilValues(im)
				}
			}
		}
	}
}

// asMap and asList return a config map's section as its expected type, or an
// error naming it.
func asMap(v interface{}, what string) (map[string]interface{}, error) {
	if v == nil {
		return map[string]interface{}{}, nil
	}
	m, ok := v.(map[string]interface{})
	if !ok {
		return nil, errors.Wrapf(ErrInvalidConfig, "%s must be a map", what)
	}
	return m, nil
}

func asList(v interface{}, what string) ([]interface{}, error) {
	if v == nil {
		return nil, nil
	}
	l, ok := v.([]interface{})
	if !ok {
		return nil, errors.Wrapf(ErrInvalidConfig, "%s must be a list", what)
	}
	return l, nil
}
