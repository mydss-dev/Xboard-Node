package identityrelay

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
)

type liveCertificate struct {
	mu             sync.Mutex
	current        atomic.Pointer[tls.Certificate]
	roots          *x509.CertPool
	client, server bool
}

func (c *liveCertificate) forClient(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	cert := c.current.Load()
	if cert == nil {
		return nil, errors.New("relay client certificate is unavailable")
	}
	if err := info.SupportsCertificate(cert); err != nil {
		return nil, err
	}
	return cert, nil
}

func (c *liveCertificate) forServer(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert := c.current.Load()
	if cert == nil {
		return nil, errors.New("relay server certificate is unavailable")
	}
	return cert, nil
}

// ReloadCertificate updates new relay handshakes only. A renewal may not
// change this node's key, signed identity, or trust roots. Validation occurs
// before publishing the replacement, so errors keep the previous snapshot.
func (r *Runtime) ReloadCertificate(certPEM, keyPEM []byte) error {
	return r.certificate.replace(certPEM, keyPEM, "", nil)
}

func (c *liveCertificate) replace(certPEM, keyPEM []byte, firstName string, persist func() error) error {
	candidate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	current := c.current.Load()
	if c.roots == nil || (current == nil && firstName == "") {
		return errors.New("relay certificate is not configured")
	}
	next := candidate.Leaf
	if next == nil || next.IsCA {
		return errors.New("replacement is not a relay leaf")
	}
	if current != nil {
		previous, err := x509.ParseCertificate(current.Certificate[0])
		if err != nil {
			return err
		}
		if !bytes.Equal(next.RawSubjectPublicKeyInfo, previous.RawSubjectPublicKeyInfo) ||
			!bytes.Equal(next.RawSubject, previous.RawSubject) || !reflect.DeepEqual(next.DNSNames, previous.DNSNames) {
			return errors.New("replacement certificate changes relay identity")
		}
		if !next.NotAfter.After(previous.NotAfter) {
			return errors.New("replacement does not extend active expiry")
		}
	} else if next.Subject.CommonName != firstName || len(next.DNSNames) != 1 || next.DNSNames[0] != firstName {
		return errors.New("initial relay certificate identity is invalid")
	}
	intermediates := x509.NewCertPool()
	for _, der := range candidate.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		intermediates.AddCert(cert)
	}
	for _, usage := range []struct {
		enabled bool
		key     x509.ExtKeyUsage
	}{
		{c.client, x509.ExtKeyUsageClientAuth},
		{c.server, x509.ExtKeyUsageServerAuth},
	} {
		if usage.enabled {
			if _, err := next.Verify(x509.VerifyOptions{
				Roots: c.roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{usage.key},
			}); err != nil {
				return err
			}
		}
	}
	if persist != nil {
		if err := persist(); err != nil {
			return err
		}
	}
	c.current.Store(&candidate)
	return nil
}
