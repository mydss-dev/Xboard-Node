package identityrelay_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/identityrelay"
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

// The test's TCP forwarder stands in for an operator-controlled provider NAT.
// It deliberately does not terminate TLS, so the real exit verifies the peer.
func TestRuntimeBehindDifferentExternalPort(t *testing.T) {
	f := lab.New(t)
	dir := t.TempDir()
	paths := map[string]string{}
	for name, data := range map[string]string{"certificate": f.ServerPEM, "key": f.ServerKeyPEM, "ca": f.CAPEM} {
		paths[name] = filepath.Join(dir, name+".pem")
		if err := os.WriteFile(paths[name], []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	pin := sha256.Sum256(f.Client.TLS.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
	internal := fmt.Sprintf("127.0.0.1:%d", lab.Port(t))
	profile := map[int]any{24: map[string]any{"certificate": paths["certificate"], "key": paths["key"], "ca": paths["ca"],
		"listen": internal, "peers": map[string]int{hex.EncodeToString(pin[:]): 23}}}
	data, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "relay.json")
	if err = os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	r, err := identityrelay.Load(file, 24)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	go func() { _ = r.Serve() }()
	outside, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { outside.Close() })
	go func() {
		for {
			from, err := outside.Accept()
			if err != nil {
				return
			}
			go func() {
				defer from.Close()
				to, err := net.DialTimeout("tcp", internal, time.Second)
				if err != nil {
					return
				}
				defer to.Close()
				go func() { _, _ = io.Copy(to, from); to.Close() }()
				_, _ = io.Copy(from, to)
			}()
		}
	}()

	for name, fixture := range map[string]identityrelay.Client{"authorized": f.Client, "wrong-peer": f.Other, "no-certificate": f.NoCert} {
		t.Run(name, func(t *testing.T) {
			transport := &http.Transport{TLSClientConfig: fixture.TLS.Clone()}
			t.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
			resp, err := client.Get("https://" + outside.Addr().String() + "/")
			if resp != nil {
				resp.Body.Close()
			}
			if name == "authorized" {
				// GET is not a supported relay method. Reaching the app and
				// getting 400 proves the mutual TLS handshake traversed NAT.
				if err != nil || resp.StatusCode != http.StatusBadRequest {
					t.Fatalf("authorized peer failed: %v %v", resp, err)
				}
			} else if err == nil {
				t.Fatalf("unexpected TLS acceptance: %s", name)
			}
		})
	}
}

func TestRuntimeReportsRealLinkChecksWithoutChangingRouting(t *testing.T) {
	f := lab.New(t)
	r := f.SourceRuntime(t, 24, map[uint64]string{101: "test-user"})
	ctx := context.Background()
	c, err := r.Dial(ctx, 24, 101, f.Origin)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	old := r.LinkChecks()[24]
	if old.State != "ok" || old.LastSuccessAt == 0 {
		t.Fatalf("accepted mTLS not observed: %+v", old)
	}

	foreign := lab.New(t)
	badPort := uint16(lab.PortOf(t, foreign.Client.Address))
	if c, err = r.Dial(ctx, 24, 101, f.Origin, badPort); err == nil {
		c.Close()
		t.Fatal("unexpected trust of unrelated CA")
	}
	bad := r.LinkChecks()[24]
	if bad.State != "certificate" || bad.LastSuccessAt != old.LastSuccessAt {
		t.Fatalf("wrong bad-certificate observation: %+v", bad)
	}

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(closed.Addr().(*net.TCPAddr).Port)
	closed.Close()
	if c, err = r.Dial(ctx, 24, 101, f.Origin, port); err == nil {
		c.Close()
		t.Fatal("unexpected connection to closed listener")
	}
	failed := r.LinkChecks()[24]
	if failed.State != "unreachable" || failed.LastSuccessAt != old.LastSuccessAt {
		t.Fatalf("wrong offline observation: %+v", failed)
	}
}
