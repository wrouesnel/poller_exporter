package config

import (
	"errors"

	. "gopkg.in/check.v1"
)

type ValidateSuite struct{}

var _ = Suite(&ValidateSuite{})

// An empty section means its defaults, as a missing one does.
func (s *ValidateSuite) TestEmptySections(c *C) {
	for _, yml := range []string{
		"hosts:\n",
		"host_defaults:\nhosts: []\n",
		"web:\nhosts:\n- hostname: a\n",
		"hosts:\n- hostname: a\n  service_defaults:\n",
		"hosts:\n- hostname: a\n  basic_checks:\n  http_checks:\n  challenge_response_checks:\n",
	} {
		cfg, err := Load([]byte(yml))
		c.Assert(err, IsNil, Commentf("%q", yml))
		c.Check(cfg.Web.Listen, Not(HasLen), 0, Commentf("%q: defaults not applied", yml))
	}
}

func (s *ValidateSuite) TestWrongSectionTypes(c *C) {
	for _, yml := range []string{
		"hosts: 5\n",
		"hosts:\n- 5\n",
		"host_defaults: 5\n",
		"hosts:\n- hostname: a\n  basic_checks: 5\n",
		"hosts:\n- hostname: a\n  basic_checks:\n  - 5\n",
	} {
		_, err := Load([]byte(yml))
		c.Check(err, NotNil, Commentf("%q", yml))
	}
}

func (s *ValidateSuite) TestMaxConnections(c *C) {
	for _, n := range []string{"0", "-1"} {
		_, err := Load([]byte("collector:\n  max_connections: " + n + "\n"))
		c.Check(errors.Is(err, ErrInvalidConfig), Equals, true, Commentf("max_connections %s: %v", n, err))
	}
	cfg, err := Load([]byte("collector:\n  max_connections: 1\n"))
	c.Assert(err, IsNil)
	c.Check(cfg.Collector.MaxConnections, Equals, 1)
}

func (s *ValidateSuite) TestProxies(c *C) {
	for proxy, ok := range map[string]bool{
		"direct":                true,
		"environment":           true,
		"http://proxy:3128":     true,
		"http://u:p@proxy:3128": true,
		"socks5://proxy:1080":   true,
		"socks5h://proxy:1080":  true,
		"https://proxy:3128":    false,
		"ftp://proxy":           false,
		"proxy:3128":            false,
		"http://":               false,
		"http://u:secret@[::1":  false,
	} {
		c.Check(ValidateProxy(proxy) == nil, Equals, ok, Commentf("%q", proxy))
	}
	// The error doesn't repeat an unparseable URL, with its password.
	err := ValidateProxy("http://u:secret@[::1")
	c.Check(err, ErrorMatches, "proxy is not a valid URL.*")

	// Every place a proxy can be set is checked.
	for _, yml := range []string{
		"host_defaults:\n  service_defaults:\n    proxy: ftp://x\n",
		"hosts:\n- hostname: a\n  service_defaults:\n    proxy: ftp://x\n",
		"hosts:\n- hostname: a\n  basic_checks:\n  - {name: b, port: 1, proxy: ftp://x}\n",
		"hosts:\n- hostname: a\n  challenge_response_checks:\n  - {name: b, port: 1, response: x, proxy: ftp://x}\n",
		"hosts:\n- hostname: a\n  http_checks:\n  - {name: b, port: 1, proxy: ftp://x}\n",
	} {
		_, err := Load([]byte(yml))
		c.Check(errors.Is(err, ErrInvalidConfig), Equals, true, Commentf("%q: %v", yml, err))
	}
}

func (s *ValidateSuite) TestValidateNoCollector(c *C) {
	c.Check(validate(&Config{}), NotNil)
}

func (s *ValidateSuite) TestHTTPStatusRangeBounds(c *C) {
	var hsr HTTPStatusRange
	for _, bad := range []string{"99", "1000", "100-50000000", "0-200", "200-1000"} {
		c.Check(hsr.FromString(bad), NotNil, Commentf("%q", bad))
	}
	c.Assert(hsr.FromString("100-999"), IsNil)
	c.Check(hsr, HasLen, 900)
}
