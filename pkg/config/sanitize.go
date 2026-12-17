package config

import (
	"net/url"
	"strings"
)

// Redacted replaces secrets in the configuration shown to users.
const Redacted = "<redacted>"

// sanitizeConfigMap replaces, in place, the secrets in a decoded configuration
// map: the value of every password key, every HTTP header value (headers
// carry tokens and cookies as often as anything else), and the password of
// any URL with userinfo, such as a proxy URL.
func sanitizeConfigMap(configMap map[string]interface{}) {
	for k, v := range configMap {
		switch k {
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

// redactURL hides the password of a URL with userinfo, leaving any other
// string unchanged.
func redactURL(s string) string {
	if !strings.Contains(s, "@") {
		return s
	}
	u, err := url.Parse(s)
	if err != nil || u.User == nil {
		return s
	}
	if _, hasPassword := u.User.Password(); !hasPassword {
		return s
	}
	u.User = url.UserPassword(u.User.Username(), Redacted)
	// url.String would escape the placeholder's angle brackets.
	return strings.Replace(u.String(), url.QueryEscape(Redacted), Redacted, 1)
}
