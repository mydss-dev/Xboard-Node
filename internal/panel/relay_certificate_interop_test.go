package panel

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/identityrelay"
	"github.com/cedar2025/xboard-node/internal/identityrelay/lab"
)

func TestRelayEnrollmentAgainstRealLaravelFixture(t *testing.T) {
	dir := os.Getenv("XBOARD_RELAY_INTEROP_FIXTURE")
	if dir == "" {
		t.Skip("isolated Laravel fixture not started")
	}
	host, err := url.Parse("http://127.0.0.1:19771")
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(host))
	defer api.Close()
	agent := func(machine, node int) *Client {
		c := NewClient(config.PanelConfig{URL: api.URL, Token: fmt.Sprintf("isolation-only-token-%d", node), MachineID: machine, NodeID: node})
		c.httpClient = api.Client()
		return c
	}
	serverCA := filepath.Join(dir, "issuer.pem")
	leafPath := func(n int) string { return filepath.Join(dir, fmt.Sprintf("node-%d.pem", n)) }
	keyPath := func(n int) string { return filepath.Join(dir, fmt.Sprintf("node-%d.key", n)) }
	writeProfile := func(n int, specific map[string]any) string {
		t.Helper()
		for k, v := range map[string]any{"managed_certificate": true, "certificate": leafPath(n), "key": keyPath(n), "ca": serverCA} {
			specific[k] = v
		}
		raw, e := json.Marshal(map[int]any{n: specific})
		if e != nil {
			t.Fatal(e)
		}
		path := filepath.Join(dir, fmt.Sprintf("node-%d.json", n))
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
		return path
	}
	open := func(profile string, node int) *identityrelay.Runtime {
		t.Helper()
		r, err := identityrelay.Load(profile, node)
		if err != nil || r == nil {
			t.Fatalf("load node %d: %v", node, err)
		}
		t.Cleanup(r.Close)
		return r
	}
	ctx := context.Background()
	targetAddr := fmt.Sprintf("127.0.0.1:%d", lab.Port(t))
	sourceProfile := writeProfile(23, map[string]any{"targets": map[int]any{24: map[string]any{
		"address": targetAddr, "server_name": "node-24.relay.invalid",
	}}})
	src := open(sourceProfile, 23)
	sourceAgent := agent(1, 23)
	if err = src.EnrollIfDue(ctx, sourceAgent.IssueRelayCertificate); err != nil {
		t.Fatal(err)
	}
	read := func(p string) []byte {
		t.Helper()
		b, e := os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	sourceKey := read(keyPath(23))
	sourceLeafPEM := read(leafPath(23))
	sourcePair, err := tls.X509KeyPair(sourceLeafPEM, sourceKey)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(sourcePair.Leaf.RawSubjectPublicKeyInfo)
	dst := open(writeProfile(24, map[string]any{"listen": targetAddr, "peers": map[string]int{hex.EncodeToString(pin[:]): 23}}), 24)
	if ready, _ := dst.Readiness(); ready || !dst.HasListener() {
		t.Fatal("the managed exit must retain its listener but not advertise readiness without a leaf")
	}
	if err = dst.EnrollIfDue(ctx, agent(2, 24).IssueRelayCertificate); err != nil {
		t.Fatal(err)
	}
	go func() { _ = dst.Serve() }()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(read(serverCA)) {
		t.Fatal("bad fixture CA")
	}
	verified := func(cert tls.Certificate) {
		t.Helper()
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "node-24.relay.invalid", Certificates: []tls.Certificate{cert}}}
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Get("https://" + targetAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected verified peer to reach relay method validation, got %d", resp.StatusCode)
		}
	}
	verified(sourcePair)
	caKeyFile := filepath.Join(dir, "issuer.key")
	fixtureLeaf := func(until time.Time) []byte {
		t.Helper()
		cb, _ := pem.Decode(read(serverCA))
		kb, _ := pem.Decode(read(caKeyFile))
		cert, e := x509.ParseCertificate(cb.Bytes)
		if e != nil {
			t.Fatal(e)
		}
		k, e := x509.ParsePKCS8PrivateKey(kb.Bytes)
		if e != nil {
			t.Fatal(e)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(until.Unix()), Subject: sourcePair.Leaf.Subject, DNSNames: sourcePair.Leaf.DNSNames,
			NotBefore: time.Now().Add(-3 * time.Hour), NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
		der, e := x509.CreateCertificate(rand.Reader, leaf, cert, sourcePair.PrivateKey.(*ecdsa.PrivateKey).Public(), k)
		if e != nil {
			t.Fatal(e)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	shortPEM := fixtureLeaf(time.Now().Add(time.Hour))
	expiredPEM := fixtureLeaf(time.Now().Add(-time.Hour))
	if err = os.WriteFile(leafPath(23), shortPEM, 0600); err != nil {
		t.Fatal(err)
	}
	short := open(sourceProfile, 23)
	out, err := exec.Command("python3", "-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('UPDATE identity_relay_certificates SET expires_at=1 WHERE node_id=23'); c.commit()", filepath.Join(dir, "panel.sqlite")).CombinedOutput()
	if err != nil {
		t.Fatalf("age test-only certificate: %s: %v", out, err)
	}
	if err = os.Rename(caKeyFile, caKeyFile+".offline"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Rename(caKeyFile+".offline", caKeyFile) }()
	if err = short.EnrollIfDue(ctx, sourceAgent.IssueRelayCertificate); err == nil {
		t.Fatal("expected actual signer outage")
	}
	if string(read(leafPath(23))) != string(shortPEM) {
		t.Fatal("outage wrote over valid cached leaf")
	}
	current, err := tls.X509KeyPair(read(leafPath(23)), sourceKey)
	if err != nil {
		t.Fatal(err)
	}
	verified(current)
	if err = os.WriteFile(leafPath(23), expiredPEM, 0600); err != nil {
		t.Fatal(err)
	}
	recovered := open(sourceProfile, 23)
	if _, ready := recovered.Readiness(); len(ready) != 0 {
		t.Fatal("expired certificate marked relay ready")
	}
	if err = os.Rename(caKeyFile+".offline", caKeyFile); err != nil {
		t.Fatal(err)
	}
	if err = recovered.EnrollIfDue(ctx, sourceAgent.IssueRelayCertificate); err != nil {
		t.Fatal(err)
	}
	if string(read(keyPath(23))) != string(sourceKey) {
		t.Fatal("renewal re-generated the pinned node key")
	}
	renewed, err := tls.X509KeyPair(read(leafPath(23)), sourceKey)
	if err != nil {
		t.Fatal(err)
	}
	verified(renewed)
	t.Log("real Laravel machine authentication signed first leaf; outage preserved the old working leaf; expired leaf reenrolled and reconnected through real mTLS")
}
