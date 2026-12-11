package identityrelay_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/identityrelay/lab"
)

func TestPacketRelayTrustUsageAndRevocation(t *testing.T) {
	f := lab.New(t)
	keys := map[uint64]string{101: "subscriber-101", 202: "subscriber-202", 303: "not-on-exit-list"}
	r := f.SourceRuntime(t, 24, keys)
	other := f
	other.Client = f.Other
	untrusted := other.SourceRuntime(t, 24, keys)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, tc := range []struct {
		name string
		dial func() (net.Conn, error)
	}{
		{"foreign peer", func() (net.Conn, error) { return untrusted.DialPacket(ctx, 24, 101, f.PacketOrigin) }},
		{"exit-ineligible user", func() (net.Conn, error) { return r.DialPacket(ctx, 24, 303, f.PacketOrigin) }},
		{"unprovisioned node", func() (net.Conn, error) { return r.DialPacket(ctx, 15, 101, f.PacketOrigin) }},
		{"wrong target", func() (net.Conn, error) { return r.DialPacket(ctx, 24, 101, lab.EchoUDP(t)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if c, err := tc.dial(); err == nil {
				c.Close()
				t.Fatal("request unexpectedly granted")
			}
		})
	}
	select {
	case u := <-f.Usage:
		t.Fatalf("rejected request created usage %+v", u)
	default:
	}

	c, e := r.DialPacket(ctx, 24, 101, f.PacketOrigin)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	expect := []byte("payload")
	if _, e = c.Write(expect); e != nil {
		t.Fatal(e)
	}
	wrong, e := net.ResolveUDPAddr("udp", lab.EchoUDP(t))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = c.WriteTo([]byte("must not forward"), wrong); e == nil {
		t.Fatal("packet to a different target was not rejected")
	}
	var b [128]byte
	if n, e := c.Read(b[:]); e != nil || string(b[:n]) != string(expect) {
		t.Fatalf("echo=%q error=%v", b[:n], e)
	}
	f.Revoke(101)
	if _, e = c.Read(b[:]); e == nil {
		t.Fatal("revoked user retained packet flow")
	} else if ne, ok := e.(net.Error); ok && ne.Timeout() {
		t.Fatalf("relay missed revocation: %v", e)
	}
	select {
	case u := <-f.Usage:
		if u.UserID != 101 || u.Up != int64(len(expect)) || u.Down != int64(len(expect)) {
			t.Fatalf("unexpected usage %+v", u)
		}
	case <-time.After(time.Second):
		t.Fatal("missing packet usage")
	}
}
