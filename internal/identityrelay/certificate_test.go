package identityrelay

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestRenewedRelayCertificateChangesNewHandshakesOnly(t *testing.T) {
	now := time.Now()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey, leafKey := key(), key()
	issue := func(tpl, parent *x509.Certificate, subject *ecdsa.PrivateKey, signer *ecdsa.PrivateKey) []byte {
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &subject.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test relay CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
	}
	caDer := issue(ca, ca, caKey, caKey)
	caParsed, err := x509.ParseCertificate(caDer)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caParsed)
	der, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	leaf := func(serial int64, name string, expiry time.Time, signer *ecdsa.PrivateKey) []byte {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
			NotBefore: now.Add(-time.Minute), NotAfter: expiry,
		}
		parent := *caParsed
		parent.PublicKey = signer.Public()
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issue(template, &parent, leafKey, signer)})
	}
	old, err := tls.X509KeyPair(leaf(2, "relay.test", now.Add(time.Hour), caKey), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runtime{}
	r.certificate.roots, r.certificate.server, r.certificate.client = roots, true, true
	r.certificate.current.Store(&old)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: r.certificate.forServer, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
	dial := func(want int64) net.Conn {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", l.Addr().String(), &tls.Config{
			RootCAs: roots, ServerName: "relay.test", GetClientCertificate: r.certificate.forClient,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if got := c.ConnectionState().PeerCertificates[0].SerialNumber.Int64(); got != want {
			t.Fatalf("serial=%d, want %d", got, want)
		}
		return c
	}
	first := dial(2)
	echo := func(c net.Conn) {
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte("a")); err != nil {
			t.Fatal(err)
		}
		var out [1]byte
		if _, err := io.ReadFull(c, out[:]); err != nil || out[0] != 'a' {
			t.Fatalf("established relay broke: %v", err)
		}
	}
	echo(first)
	for _, rejected := range [][]byte{
		[]byte("invalid response"),
		leaf(3, "other.test", now.Add(24*time.Hour), caKey),
		leaf(3, "relay.test", now.Add(24*time.Hour), key()),
		leaf(3, "relay.test", now.Add(30*time.Minute), caKey),
	} {
		if err := r.ReloadCertificate(rejected, keyPEM); err == nil {
			t.Fatal("accepted invalid replacement")
		}
		echo(dial(2))
	}
	if err := r.ReloadCertificate(leaf(4, "relay.test", now.Add(24*time.Hour), caKey), keyPEM); err != nil {
		t.Fatal(err)
	}
	echo(dial(4))
	echo(first)
}

func TestRelayLinkChecksDoNotShareMutableState(t *testing.T) {
	r := &Runtime{}
	r.recordHandshake(24, "ok")
	r.recordHandshake(24, "certificate")
	r.recordHandshake(25, "unreachable")
	got := r.LinkChecks()
	if got[24].State != "certificate" || got[24].LastSuccessAt == 0 || got[25].LastSuccessAt != 0 {
		t.Fatalf("wrong checks: %v", got)
	}
	delete(got, 24)
	if r.LinkChecks()[24].State != "certificate" {
		t.Fatal("snapshot shares mutable state")
	}
}
