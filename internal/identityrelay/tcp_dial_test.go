package identityrelay

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestPublicTCPDialRejectsPrivateDNSAnswers(t *testing.T) {
	d := publicTCPDialer()
	d.Resolver = relayTestResolver(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "dualstack.relay.test.:443")
	if err == nil {
		conn.Close()
		t.Fatal("relay allowed a non-public DNS destination")
	}
	if !strings.Contains(err.Error(), "relay destination is not a public address") {
		t.Fatalf("expected socket destination policy to reject DNS answers: %v", err)
	}
}

func TestPublicTCPDialerFastFallback(t *testing.T) {
	v4, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer v4.Close()
	port := v4.Addr().(*net.TCPAddr).Port
	v6, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback, Port: port})
	if err != nil {
		t.Skipf("local IPv6 loopback unavailable: %v", err)
	}
	defer v6.Close()
	target := net.JoinHostPort("dualstack.relay.test.", strconv.Itoa(port))
	resolver := relayTestResolver(t)

	for _, tt := range []struct {
		name           string
		stall4, stall6 bool
		want4          bool
	}{
		{name: "IPv6 works"},
		{name: "IPv6 stalls", stall6: true, want4: true},
		{name: "both stall", stall6: true, stall4: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := publicTCPDialer()
			d.Resolver = resolver
			var attempted4, attempted6 atomic.Bool
			// This fixture uses only local listeners. The separate policy test
			// exercises the real guard; here we model stuck connects while
			// Go's resolver, fallback scheduling, and TCP sockets stay real.
			d.ControlContext = func(ctx context.Context, network, _ string, _ syscall.RawConn) error {
				switch network {
				case "tcp6":
					attempted6.Store(true)
					if tt.stall6 {
						<-ctx.Done()
						return ctx.Err()
					}
				case "tcp4":
					attempted4.Store(true)
					if tt.stall4 {
						<-ctx.Done()
						return ctx.Err()
					}
				}
				return nil
			}

			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			conn, err := d.DialContext(ctx, "tcp", target)
			if tt.stall4 && tt.stall6 {
				if conn != nil {
					conn.Close()
				}
				if err == nil || ctx.Err() != context.DeadlineExceeded || !attempted4.Load() || !attempted6.Load() {
					t.Fatalf("want failed dial within shared deadline after both families; err=%v context=%v v4=%v v6=%v", err, ctx.Err(), attempted4.Load(), attempted6.Load())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if got := conn.RemoteAddr().(*net.TCPAddr).IP.To4() != nil; got != tt.want4 || !attempted6.Load() {
				t.Fatalf("wrong family: %s; IPv6 attempted: %v", conn.RemoteAddr(), attempted6.Load())
			}
			server := v6
			if tt.want4 {
				server = v4
			}
			if err := server.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			accepted, err := server.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			accepted.Close()
		})
	}
}

func relayTestResolver(t *testing.T) *net.Resolver {
	t.Helper()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, peer, err := server.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if msg.Unpack(buf[:n]) != nil || len(msg.Questions) != 1 {
				continue
			}
			q := msg.Questions[0]
			msg.Header.Response = true
			msg.Header.RecursionAvailable = true
			msg.Additionals = nil
			header := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}
			switch q.Type {
			case dnsmessage.TypeA:
				msg.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}}}
			case dnsmessage.TypeAAAA:
				msg.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}}}}
			}
			if wire, err := msg.Pack(); err == nil {
				server.WriteToUDP(wire, peer)
			}
		}
	}()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", server.LocalAddr().String())
	}}
}
