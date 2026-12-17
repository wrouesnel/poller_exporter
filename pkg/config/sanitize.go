package config

import (
	"net/url"
	"regexp"
	"strings"
)

// Redacted replaces secrets in the configuration shown to users.
const Redacted = "<redacted>"

// sanitizeConfigMap replaces, in place, the secrets in a decoded configuration
// map: the value of every password key, every HTTP header value (headers
// carry tokens and cookies as often as anything else), and in URLs, the
// password and the values of query parameters that look like credentials.
// Keys match in any case, as config decoding does.
func sanitizeConfigMap(configMap map[string]interface{}) {
	for k, v := range configMap {
		switch strings.ToLower(k) {
		case "password":
			configMap[k] = Redacted
		case "http_headers":
			configMap[k] = redactHeaders(v)
		default:
			configMap[k] = sanitizeValue(v)
		}
	}
}

func sanitizeValue(v interface{}) interface{} {
	switch t := v.(type) {
	case map[string]interface{}:
		sanitizeConfigMap(t)
		return t
	case []interface{}:
		for i := range t {
			t[i] = sanitizeValue(t[i])
		}
		return t
	case string:
		return redactURL(t)
	default:
		return v
	}
}

// redactHeaders replaces every header value in an http_headers list (a list
// of maps of header name to value).
func redactHeaders(v interface{}) interface{} {
	headerMaps, ok := v.([]interface{})
	if !ok {
		return Redacted
	}
	for _, headerMap := range headerMaps {
		if m, ok := headerMap.(map[string]interface{}); ok {
			for name := range m {
				m[name] = Redacted
			}
		}
	}
	return headerMaps
}

// secretQueryParam matches query parameter names that usually carry
// credentials.
var secretQueryParam = regexp.MustCompile(`(?i)token|key|secret|pass|auth|sig|credential`) //nolint:gochecknoglobals

// userinfo matches the userinfo of something URL-shaped, for strings that
// url.Parse rejects.
var userinfo = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*://)[^/?#@]*@`) //nolint:gochecknoglobals

// redactURL hides the password and secret-looking query parameter values of
// a URL, leaving any other string unchanged.
func redactURL(s string) string {
	if !strings.Contains(s, "://") {
		return s
	}
	u, err := url.Parse(s)
	if err != nil {
		// Unparseable, but it may still hold credentials: hide all userinfo.
		return userinfo.ReplaceAllString(s, "${1}"+Redacted+"@")
	}
	changed := false
	if u.User != nil {
		if _, hasPassword := u.User.Password(); hasPassword {
			u.User = url.UserPassword(u.User.Username(), Redacted)
			changed = true
		}
	}
	if u.RawQuery != "" {
		q := u.Query()
		queryChanged := false
		for name := range q {
			if secretQueryParam.MatchString(name) {
				q[name] = []string{Redacted}
				queryChanged = true
			}
		}
		if queryChanged {
			u.RawQuery = q.Encode()
			changed = true
		}
	}
	if !changed {
		return s
	}
	// url.String escapes the placeholder's angle brackets.
	return strings.ReplaceAll(u.String(), url.QueryEscape(Redacted), Redacted)
}
