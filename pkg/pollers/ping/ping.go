package ping

import (
	"bytes"
	"net"
	"os"
	"sync"
	"time"

	"github.com/pkg/errors"

	"go.uber.org/zap"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

//nolint:gochecknoglobals
var (
	icmpSequence      uint16
	icmpSequenceMutex sync.Mutex
)

func isIPv4(ip net.IP) bool {
	return len(ip.To4()) == net.IPv4len
}

func isIPv6(ip net.IP) bool {
	return len(ip) == net.IPv6len
}

func getICMPSequence() uint16 {
	icmpSequenceMutex.Lock()
	defer icmpSequenceMutex.Unlock()
	icmpSequence++
	return icmpSequence
}

// packetConn is the part of an ICMP socket Ping uses.
type packetConn interface {
	WriteTo(b []byte, dst net.Addr) (int, error)
	ReadFrom(b []byte) (int, net.Addr, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// listen opens an ICMP socket. Tests replace it: raw sockets need privileges.
//
//nolint:gochecknoglobals
var listen = func(network, address string) (packetConn, error) {
	return icmp.ListenPacket(network, address)
}

// echoMessages returns the echo request to send to ip and the reply to
// expect, with the network and address to listen on. ok is false if ip is
// neither IPv4 nor IPv6.
//
//nolint:nonamedreturns
func echoMessages(ip net.IP, id int, seq uint16) (network, address string, request, reply []byte, ok bool) {
	var requestType, replyType icmp.Type
	switch {
	case isIPv4(ip):
		network, address = "ip4:icmp", "0.0.0.0"
		requestType, replyType = ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply
	case isIPv6(ip):
		network, address = "ip6:ipv6-icmp", "::"
		requestType, replyType = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
	default:
		return "", "", nil, nil, false
	}
	body := &icmp.Echo{ID: id, Seq: int(seq), Data: []byte("poller_exporter")}
	// An echo body always marshals.
	request, _ = (&icmp.Message{Type: requestType, Body: body}).Marshal(nil)
	reply, _ = (&icmp.Message{Type: replyType, Body: body}).Marshal(nil)
	return network, address, request, reply, true
}

// isReply reports whether packet is the expected echo reply. The kernel
// checksums ICMPv6 over a pseudo-header, so it is left out of the comparison.
func isReply(packet, reply []byte, ip net.IP) bool {
	if len(packet) != len(reply) {
		return false
	}
	if isIPv4(ip) {
		return bytes.Equal(packet, reply)
	}
	return bytes.Equal(packet[:2], reply[:2]) && bytes.Equal(packet[4:], reply[4:])
}

// Ping sends a single ICMP echo to an IP and returns success and latency information.
// Borrowed from BrianBrazil's blackbox exporter.
//
//nolint:nonamedreturns
func Ping(ip net.IP, maxRTT time.Duration) (success bool, latency time.Duration) {
	log := zap.L().With(zap.String("ip_address", ip.String()))
	deadline := time.Now().Add(maxRTT)

	network, address, request, reply, ok := echoMessages(ip, os.Getpid()&0xffff, getICMPSequence()) //nolint:gomnd
	if !ok {
		log.Warn("IP did not match any known types?")
		return false, 0
	}

	socket, err := listen(network, address)
	if err != nil {
		log.Warn("Error listening to socket", zap.Error(err))
		return false, 0
	}
	defer socket.Close()

	if err := socket.SetReadDeadline(deadline); err != nil {
		log.Warn("Error setting socket deadline", zap.Error(err))
		return false, 0
	}

	sendTime := time.Now()
	if _, err := socket.WriteTo(request, &net.IPAddr{IP: ip}); err != nil {
		log.Warn("Error writing to socket", zap.Error(err))
		return false, 0
	}

	receiveBuffer := make([]byte, 1500) //nolint:gomnd
	for {
		nBytes, peer, err := socket.ReadFrom(receiveBuffer)
		if err != nil {
			var nerr net.Error
			if errors.As(err, &nerr) && nerr.Timeout() {
				log.Info("Timeout reading from socket", zap.Error(err))
				return false, 0
			}
			// Retry until the deadline, but don't spin on an error that
			// keeps coming back.
			log.Warn("Error reading from socket", zap.Error(err))
			if !time.Now().Before(deadline) {
				return false, 0
			}
			continue
		}
		if peer.String() != ip.String() {
			continue
		}
		if isReply(receiveBuffer[:nBytes], reply, ip) {
			return true, time.Since(sendTime)
		}
	}
}
