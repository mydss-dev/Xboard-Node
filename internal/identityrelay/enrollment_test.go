package identityrelay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestManagedLeafEnrollmentAndOutageRecovery(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Relay fixture CA"},
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(1000 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, bytes []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, bytes, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caPath := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	certPath, keyPath := filepath.Join(dir, "leaf.pem"), filepath.Join(dir, "leaf.key")
	cfg, err := json.Marshal(map[string]any{"23": map[string]any{
		"managed_certificate": true, "ca": caPath, "certificate": certPath, "key": keyPath,
		"targets": map[string]any{"24": map[string]string{"address": "127.0.0.1:18443", "server_name": "node-24.relay.invalid"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	profile := write("relay.json", cfg)
	r, err := Load(profile, 23)
	if err != nil || r == nil {
		t.Fatalf("initial runtime: %v", err)
	}
	defer r.Close()
	if _, ready := r.Readiness(); len(ready) != 0 {
		t.Fatal("a node without certificate advertised a ready relay")
	}
	issue := func(serial int64, expiry time.Time) func(context.Context, string) (string, error) {
		return func(_ context.Context, raw string) (string, error) {
			b, _ := pem.Decode([]byte(raw))
			if b == nil {
				return "", errors.New("invalid CSR")
			}
			req, err := x509.ParseCertificateRequest(b.Bytes)
			if err != nil {
				return "", err
			}
			if err = req.CheckSignature(); err != nil {
				return "", err
			}
			if req.Subject.CommonName != "node-23.relay.invalid" {
				return "", errors.New("unexpected named node")
			}
			leaf := &x509.Certificate{
				SerialNumber: big.NewInt(serial), Subject: req.Subject, DNSNames: []string{req.Subject.CommonName},
				NotBefore: now.Add(-24 * time.Hour), NotAfter: expiry,
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
			}
			der, err := x509.CreateCertificate(rand.Reader, leaf, ca, req.PublicKey, caKey)
			if err != nil {
				return "", err
			}
			return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
		}
	}
	fail := func(context.Context, string) (string, error) { return "", errors.New("signer unavailable") }
	bad := func(context.Context, string) (string, error) { return "not a certificate", nil }
	ctx := context.Background()
	if err = r.EnrollIfDue(ctx, fail); err == nil {
		t.Fatal("outage not reported")
	}
	if _, err = os.Stat(certPath); !os.IsNotExist(err) {
		t.Fatal("wrote a certificate during outage")
	}
	if err = r.EnrollIfDue(ctx, issue(2, now.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, ready := r.Readiness(); len(ready) != 1 || ready[0] != 24 {
		t.Fatalf("certificate not activated: %v", ready)
	}
	first, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, attempt := range []func(context.Context, string) (string, error){fail, bad} {
		if err = r.EnrollIfDue(ctx, attempt); err == nil {
			t.Fatal("bad renewal was accepted")
		}
		if current, _ := os.ReadFile(certPath); !bytes.Equal(first, current) {
			t.Fatal("failed renewal overwrote on-disk credential")
		}
		if !r.managedCertificateUsable() {
			t.Fatal("failed renewal cleared usable certificate")
		}
	}
	// A restart with an expired leaf still keeps the stable private key and
	// starts the normal worker; the old mTLS session is not used for issuance.
	_, keyPEM, err := readOrCreateRelayKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	var csr string
	_ = r.EnrollIfDue(ctx, func(_ context.Context, req string) (string, error) {
		csr = req
		return "", errors.New("capture fixture request")
	})
	expired, err := issue(3, now.Add(-time.Hour))(ctx, csr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key, keyPEM) {
		t.Fatal("identity unexpectedly changed")
	}
	write("leaf.pem", []byte(expired))
	next, err := Load(profile, 23)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if _, ready := next.Readiness(); len(ready) != 0 {
		t.Fatal("expired certificate considered ready")
	}
	if err = next.EnrollIfDue(ctx, issue(4, now.Add(365*24*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, ready := next.Readiness(); len(ready) != 1 {
		t.Fatal("no readiness after renewing expired local cert")
	}
	if newKey, _ := os.ReadFile(keyPath); !bytes.Equal(newKey, key) {
		t.Fatal("recovery changed enrolled private key")
	}
	if err = next.EnrollIfDue(ctx, func(context.Context, string) (string, error) {
		t.Fatal("fresh cert should not enroll on startup")
		return "", nil
	}); err != nil {
		t.Fatal(err)
	}
}
