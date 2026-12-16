//go:build mage

// The project's build: poller_exporter's (magebuild, from golang-template), as
// its targets, with what differs here in Configure.
package main

import (
	//mage:import
	"github.com/wrouesnel/poller_exporter/magebuild"
)

func init() {
	magebuild.Configure(magebuild.Config{})
}
