package pollers

import (
	"net/url"
	"testing"

	"github.com/wrouesnel/poller_exporter/pkg/config"
)

func TestWithProxyAuth(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		proxy string
		auth  *config.BasicAuthConfig
		want  string
	}{
		{name: "no proxy_auth", proxy: "http://p:3128", want: "http://p:3128"},
		{name: "no proxy_auth keeps URL creds", proxy: "http://u:pw@p:3128", want: "http://u:pw@p:3128"},
		{name: "empty username ignored", proxy: "http://p:3128", auth: &config.BasicAuthConfig{Password: "pw"}, want: "http://p:3128"},
		{name: "username and password", proxy: "http://p:3128", auth: &config.BasicAuthConfig{Username: "u", Password: "pw"}, want: "http://u:pw@p:3128"},
		{name: "username only", proxy: "socks5://p:1080", auth: &config.BasicAuthConfig{Username: "u"}, want: "socks5://u@p:1080"},
		{name: "replaces URL creds", proxy: "http://old:old@p:3128", auth: &config.BasicAuthConfig{Username: "u", Password: "pw"}, want: "http://u:pw@p:3128"},
		{name: "escapes special characters", proxy: "http://p:3128", auth: &config.BasicAuthConfig{Username: "u@x", Password: "p:w/"}, want: "http://u%40x:p%3Aw%2F@p:3128"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in, err := url.Parse(tc.proxy)
			if err != nil {
				t.Fatal(err)
			}
			before := in.String()
			got := withProxyAuth(in, tc.auth)
			if got.String() != tc.want {
				t.Errorf("got %s, want %s", got, tc.want)
			}
			if in.String() != before {
				t.Errorf("input URL modified: %s", in)
			}
		})
	}
}
