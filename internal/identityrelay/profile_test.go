package identityrelay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestManagedProfileEnrollAndRevokePeerOverTLS(t *testing.T) {
	cakey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "profile fixture"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(400 * 24 * time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &cakey.PublicKey, cakey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	issue := func(id int) func(context.Context, string) (string, error) {
		return func(_ context.Context, raw string) (string, error) {
			block, _ := pem.Decode([]byte(raw))
			csr, e := x509.ParseCertificateRequest(block.Bytes)
			if e != nil {
				return "", e
			}
			name := fmt.Sprintf("node-%d.relay.invalid", id)
			if e = csr.CheckSignature(); e != nil || csr.Subject.CommonName != name {
				return "", fmt.Errorf("unexpected CSR: %v", e)
			}
			leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(id)), Subject: csr.Subject, DNSNames: []string{name},
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
			der, e := x509.CreateCertificate(rand.Reader, leaf, ca, csr.PublicKey, cakey)
			return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), e
		}
	}
	s, err := NewManaged(2, t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	dir := t.TempDir()
	previous := filepath.Join(dir, "previous.json")
	if err = os.WriteFile(previous, []byte(`{"3":{"listen":"127.0.0.1:18443"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	x, err := NewManaged(3, dir, previous)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	reserve, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(reserve.Addr().(*net.TCPAddr).Port)
	reserve.Close()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := &Profile{CA: caPEM, Targets: map[int]endpoint{3: {Address: address, ServerName: "node-3.relay.invalid"}}}
	if err = s.ApplyProfile(p); err != nil {
		t.Fatal(err)
	}
	if err = s.EnrollIfDue(ctx, issue(2)); err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(s.certificate.current.Load().Leaf.RawSubjectPublicKeyInfo)
	xp := &Profile{CA: caPEM, ListenPort: port, Peers: map[string]int{hex.EncodeToString(pin[:]): 2}}
	if err = x.ApplyProfile(xp); err != nil {
		t.Fatal(err)
	}
	if addr := x.listener.Addr().(*net.TCPAddr); !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) || addr.Port != int(port) {
		t.Fatalf("managed profile must keep the local bind address and use the panel port, got %s", addr)
	}
	if err = x.EnrollIfDue(ctx, issue(3)); err != nil {
		t.Fatal(err)
	}
	x.SetIncomingUsers(map[int][]uint64{2: {42}})
	lease, allowed := x.authorize(Peer(pin), 42)
	if !allowed {
		t.Fatal("configured subscriber denied")
	}
	dial := func() error {
		d := tls.Dialer{Config: s.clients[3].TLS}
		c, e := d.DialContext(ctx, "tcp", address)
		if e != nil {
			return e
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, e = c.Write([]byte("GET / HTTP/1.1\r\nHost: relay\r\nConnection: close\r\n\r\n"))
		if e != nil {
			return e
		}
		_, e = c.Read(make([]byte, 1))
		return e
	}
	if err = dial(); err != nil {
		t.Fatal("initial mTLS:", err)
	}
	session, _ := x.Usage()
	if err = x.ApplyProfile(&Profile{CA: caPEM, ListenPort: port}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-lease:
	default:
		t.Fatal("old lease remains valid")
	}
	if err = dial(); err == nil {
		t.Fatal("revoked peer still completes mTLS request")
	}
	if next, _ := x.Usage(); next != session {
		t.Fatal("authorization update reset billing session")
	}
}
