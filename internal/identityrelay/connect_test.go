package identityrelay_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/identityrelay/lab"
)

func TestMutualTLSRelayConcurrentIdentityAndUsage(t *testing.T) {
	f := lab.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for id, payload := range map[uint64]string{101: "ABCD", 202: "WXYZ"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, e := f.Client.Dial(ctx, id, f.Origin)
			if e != nil {
				t.Error(e)
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, e = c.Write([]byte(payload)); e != nil {
				t.Error(e)
				return
			}
			b := make([]byte, 4)
			if _, e = io.ReadFull(c, b); e != nil || string(b) != payload {
				t.Errorf("wrong payload: %q %v", b, e)
			}
		}()
	}
	wg.Wait()
	seen := map[uint64]bool{}
	for range 2 {
		select {
		case u := <-f.Usage:
			if seen[u.UserID] || u.Up != 4 || u.Down != 4 {
				t.Errorf("wrong usage %+v", u)
			}
			seen[u.UserID] = true
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if !seen[101] || !seen[202] {
		t.Fatalf("wrong attribution: %v", seen)
	}
}

func TestRejectUnknownPeerAndUser(t *testing.T) {
	f := lab.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, e := f.NoCert.Dial(ctx, 101, f.Origin); e == nil {
		c.Close()
		t.Error("accepted without certificate")
	}
	if c, e := f.Other.Dial(ctx, 101, f.Origin); e == nil {
		c.Close()
		t.Error("accepted unapproved peer")
	}
	if c, e := f.Client.Dial(ctx, 303, f.Origin); e == nil {
		c.Close()
		t.Error("accepted unauthorized user")
	}
	select {
	case u := <-f.Usage:
		t.Fatalf("rejected connection recorded: %+v", u)
	default:
	}
}

func TestRevocationStopsOpenStreamAndRejectsNew(t *testing.T) {
	f := lab.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := f.Client.Dial(ctx, 101, f.Origin)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = c.Write([]byte("LIVE")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err = io.ReadFull(c, b); err != nil || string(b) != "LIVE" {
		t.Fatalf("wrong echo: %q %v", b, err)
	}
	f.Revoke(101)
	if _, err = c.Read(b); err == nil {
		t.Fatal("revoked connection still readable")
	} else if e, ok := err.(interface{ Timeout() bool }); ok && e.Timeout() {
		t.Fatal("revocation did not close open stream")
	}
	if c2, e := f.Client.Dial(ctx, 101, f.Origin); e == nil {
		c2.Close()
		t.Fatal("revoked user still authenticates")
	}
	c3, e := f.Client.Dial(ctx, 202, f.Origin)
	if e != nil {
		t.Fatalf("unrelated user disconnected: %v", e)
	}
	c3.Close()
}

func TestServerRejectsWireRequestWithoutClientCertificate(t *testing.T) {
	f := lab.New(t)
	d := net.Dialer{Timeout: 2 * time.Second}
	c, e := tls.DialWithDialer(&d, "tcp", f.NoCert.Address, f.NoCert.TLS)
	// TLS 1.3 can surface rejection on the first application read.
	if e != nil {
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	_, e = io.WriteString(c, "CONNECT "+f.Origin+" HTTP/1.1\r\nHost: "+f.Origin+"\r\nX-Xboard-Relay-User: 101\r\n\r\n")
	if e != nil {
		return
	}
	r, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e == nil && r.StatusCode == http.StatusOK {
		t.Fatal("server accepted a claimed user over unauthenticated connection")
	}
	select {
	case u := <-f.Usage:
		t.Fatalf("unexpected usage: %+v", u)
	default:
	}
}
