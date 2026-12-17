package config

import (
	"strings"

	. "gopkg.in/check.v1"
)

type SanitizeSuite struct{}

var _ = Suite(&SanitizeSuite{})

const secretsConfig = `
web:
  auth:
    basic_auth:
      - username: admin
        password: web-secret
host_defaults:
  service_defaults:
    proxy: http://proxyuser:proxy-url-secret@proxy.example:3128
    proxy_auth:
      username: proxyuser
      password: proxy-auth-secret
hosts:
  - hostname: example.com
    http_checks:
      - name: api
        port: 443
        url: https://urluser:url-secret@example.com/health
        http_headers:
          - Authorization: Bearer header-secret
          - X-Api-Key: header-key-secret
        auth:
          basic_auth:
            username: checkuser
            password: check-secret
      - name: plain
        port: 80
        url: http://example.com/no-creds
`

func (s *SanitizeSuite) TestSecretsAreRedacted(c *C) {
	out, err := LoadAndSanitizeConfig([]byte(secretsConfig))
	c.Assert(err, IsNil)

	for _, secret := range []string{
		"web-secret", "proxy-url-secret", "proxy-auth-secret", "url-secret",
		"header-secret", "header-key-secret", "check-secret",
	} {
		c.Check(strings.Contains(out, secret), Equals, false, Commentf("%s leaked:\n%s", secret, out))
	}

	// What isn't secret is still shown, so the page stays useful.
	for _, shown := range []string{
		"username: admin",
		"http://proxyuser:<redacted>@proxy.example:3128",
		"https://urluser:<redacted>@example.com/health",
		"Authorization: <redacted>",
		"X-Api-Key: <redacted>",
		"http://example.com/no-creds",
		"hostname: example.com",
	} {
		c.Check(strings.Contains(out, shown), Equals, true, Commentf("%q missing:\n%s", shown, out))
	}
}

func (s *SanitizeSuite) TestRedactURL(c *C) {
	for in, want := range map[string]string{
		"http://user:pass@host:1/p?q=1": "http://user:<redacted>@host:1/p?q=1",
		"http://user@host/":             "http://user@host/",
		"http://host/":                  "http://host/",
		"not a url but has @ in it":     "not a url but has @ in it",
		"mailto:someone@example.com":    "mailto:someone@example.com",
		"%zz@":                          "%zz@",
		"http://u:p@h/?api_key=k1&x=1":  "http://u:<redacted>@h/?api_key=<redacted>&x=1",
		"http://h/?Token=t&page=2":      "http://h/?Token=<redacted>&page=2",
		"http://h/?page=2&sort=a":       "http://h/?page=2&sort=a",
		// url.Parse rejects these, but the credentials are still hidden.
		"http://u:p@h:bad port/":    "http://<redacted>@h:bad port/",
		"socks5://u:p w@[::1/":      "socks5://<redacted>@[::1/",
		"http://h:bad port/no-cred": "http://h:bad port/no-cred",
	} {
		c.Check(redactURL(in), Equals, want, Commentf("input %q", in))
	}
}

func (s *SanitizeSuite) TestKeysMatchInAnyCase(c *C) {
	m := map[string]interface{}{
		"Password":     "p1",
		"PASSWORD":     "p2",
		"HTTP_Headers": []interface{}{map[string]interface{}{"Authorization": "a"}},
	}
	sanitizeConfigMap(m)
	c.Check(m["Password"], Equals, Redacted)
	c.Check(m["PASSWORD"], Equals, Redacted)
	c.Check(m["HTTP_Headers"], DeepEquals, []interface{}{map[string]interface{}{"Authorization": Redacted}})
}

func (s *SanitizeSuite) TestHeadersNotAList(c *C) {
	m := map[string]interface{}{"http_headers": "Authorization: Bearer x"}
	sanitizeConfigMap(m)
	c.Check(m["http_headers"], Equals, Redacted)
}

func (s *SanitizeSuite) TestNonStringValuesUntouched(c *C) {
	m := map[string]interface{}{"n": 5, "b": true, "l": []interface{}{1, "http://u:p@h/"}}
	sanitizeConfigMap(m)
	c.Check(m["n"], Equals, 5)
	c.Check(m["b"], Equals, true)
	c.Check(m["l"], DeepEquals, []interface{}{1, "http://u:<redacted>@h/"})
}
