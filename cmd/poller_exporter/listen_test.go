package main

import (
	"net/url"
	"testing"
	"time"

	"github.com/prometheus/common/model"
	"github.com/wrouesnel/poller_exporter/pkg/config"
)

func TestListenAddresses(t *testing.T) {
	t.Parallel()
	parse := func(s string) config.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return config.URL{URL: u}
	}
	web := &config.WebConfig{
		ReadHeaderTimeout: model.Duration(2 * time.Second),
		Listen: []config.URL{
			parse("tcp://0.0.0.0:9115"),
			parse("tcps://0.0.0.0:9116?tlscert=c.pem&tlskey=k.pem"),
			parse("unix:///run/x.sock?readheadertimeout=7s"),
		},
	}
	want := []string{
		"tcp://0.0.0.0:9115?readheadertimeout=2s",
		"tcps://0.0.0.0:9116?readheadertimeout=2s&tlscert=c.pem&tlskey=k.pem",
		"unix:///run/x.sock?readheadertimeout=7s", // its own setting wins
	}
	got := listenAddresses(web)
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("address %d: got %s, want %s", i, got[i], want[i])
		}
	}

	web.ReadHeaderTimeout = 0
	if got := listenAddresses(web); got[0] != "tcp://0.0.0.0:9115" {
		t.Errorf("no timeout configured: got %s", got[0])
	}
}
