package identityrelay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const renewalWindow = 182 * 24 * time.Hour

type managedCertificatePaths struct {
	node      int
	cert, key string
}

func (p *managedCertificatePaths) identity() string {
	return fmt.Sprintf("node-%d.relay.invalid", p.node)
}

func (r *Runtime) loadManagedCertificate() {
	p := r.renewal
	cert, certErr := os.ReadFile(p.cert)
	key, keyErr := os.ReadFile(p.key)
	if certErr == nil && keyErr == nil {
		_ = r.certificate.replace(cert, key, p.identity(), nil)
	}
}

func (r *Runtime) managedCertificateUsable() bool {
	cert := r.certificate.current.Load()
	return cert != nil && cert.Leaf != nil && time.Now().Before(cert.Leaf.NotAfter)
}

func (r *Runtime) ManagedCertificate() bool { return r != nil && r.renewal != nil }

// EnrollIfDue is called sequentially by the relay worker, not by traffic.
// The independently authenticated machine API can recover an expired leaf.
func (r *Runtime) EnrollIfDue(ctx context.Context, issue func(context.Context, string) (string, error)) error {
	p := r.renewal
	if p == nil {
		return nil
	}
	if old := r.certificate.current.Load(); old != nil && old.Leaf != nil && time.Until(old.Leaf.NotAfter) > renewalWindow {
		return nil
	}
	key, raw, err := readOrCreateRelayKey(p.key)
	if err != nil {
		return fmt.Errorf("load local relay identity: %w", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: p.identity()}}, key)
	if err != nil {
		return err
	}
	cert, err := issue(ctx, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})))
	if err != nil {
		return err
	}
	return r.certificate.replace([]byte(cert), raw, p.identity(), func() error {
		return saveRelayLeaf(p.cert, []byte(cert))
	})
}

func readOrCreateRelayKey(path string) (*ecdsa.PrivateKey, []byte, error) {
	for attempt := 0; attempt < 2; attempt++ {
		data, err := os.ReadFile(path)
		if err == nil {
			info, err := os.Lstat(path)
			if err != nil {
				return nil, nil, err
			}
			if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
				return nil, nil, errors.New("relay key must be a private regular file")
			}
			block, rest := pem.Decode(data)
			if block == nil || len(rest) != 0 {
				return nil, nil, errors.New("invalid relay private key file")
			}
			parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, nil, err
			}
			key, ok := parsed.(*ecdsa.PrivateKey)
			if !ok || key.Curve != elliptic.P256() {
				return nil, nil, errors.New("relay key is not P-256")
			}
			return key, data, nil
		}
		if !os.IsNotExist(err) {
			return nil, nil, err
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		data0, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, nil, err
		}
		data = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: data0})
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if os.IsExist(err) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if _, err = f.Write(data); err == nil {
			err = f.Sync()
		}
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			_ = os.Remove(path)
			return nil, nil, err
		}
		return key, data, nil
	}
	return nil, nil, errors.New("relay key installation is busy")
}

func saveRelayLeaf(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".relay-leaf-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
