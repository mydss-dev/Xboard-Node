// Package lab supplies ephemeral credentials and a loopback-only origin for
// the relay proof. Never use these fixtures as deployment configuration.
package lab

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/identityrelay"
)

type Fixture struct {
	ServerPEM, ServerKeyPEM, CAPEM string
	Revoke                         func(uint64)
	Client                         identityrelay.Client
	Other                          identityrelay.Client
	NoCert                         identityrelay.Client
	Origin, PacketOrigin           string
	Usage                          <-chan identityrelay.Usage
}

func New(t *testing.T) Fixture {
	t.Helper()
	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay test CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	mint := func(serial int64, name string, use x509.ExtKeyUsage) tls.Certificate {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{use}}
		der, e := x509.CreateCertificate(rand.Reader, c, root, &key.PublicKey, rootKey)
		if e != nil {
			t.Fatal(e)
		}
		leaf, e := x509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	}
	serverCertificate := mint(2, "relay.test", x509.ExtKeyUsageServerAuth)
	good := mint(3, "good-peer.test", x509.ExtKeyUsageClientAuth)
	other := mint(4, "other-peer.test", x509.ExtKeyUsageClientAuth)
	goodPeer := identityrelay.Peer(sha256.Sum256(good.Leaf.RawSubjectPublicKeyInfo))
	listen := func() net.Listener {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	origin := Echo(t)
	packetOrigin := EchoUDP(t)
	relay := listen()
	usage := make(chan identityrelay.Usage, 16)
	revoked := map[uint64]chan struct{}{101: make(chan struct{}), 202: make(chan struct{})}
	var revoke sync.Mutex
	h := identityrelay.Server{
		Authorize: func(_ context.Context, p identityrelay.Peer, id uint64, target string) (<-chan struct{}, bool) {
			return revoked[id], p == goodPeer && revoked[id] != nil && (target == origin || target == packetOrigin)
		},
		DialTarget: func(ctx context.Context, target string) (net.Conn, error) {
			if target != origin {
				return nil, errors.New("lab origin only")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", target)
		},
		DialPacketTarget: func(ctx context.Context, target string) (net.Conn, error) {
			if target != packetOrigin {
				return nil, errors.New("lab packet origin only")
			}
			return (&net.Dialer{}).DialContext(ctx, "udp", target)
		},
		Record: func(u identityrelay.Usage) { usage <- u },
	}
	s := &http.Server{Handler: h, ReadHeaderTimeout: 2 * time.Second, MaxHeaderBytes: 2048, TLSConfig: &tls.Config{Certificates: []tls.Certificate{serverCertificate}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}}
	go s.Serve(tls.NewListener(relay, s.TLSConfig))
	t.Cleanup(func() { s.Close() })
	client := func(certs ...tls.Certificate) identityrelay.Client {
		return identityrelay.Client{Address: relay.Addr().String(), TLS: &tls.Config{ServerName: "relay.test", RootCAs: pool, Certificates: certs}}
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverCertificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return Fixture{
		Revoke: func(id uint64) {
			revoke.Lock()
			defer revoke.Unlock()
			if ch := revoked[id]; ch != nil {
				select {
				case <-ch:
				default:
					close(ch)
				}
			}
		},
		ServerPEM:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCertificate.Certificate[0]})),
		ServerKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		CAPEM:        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})),
		Client:       client(good), Other: client(other), NoCert: client(), Origin: origin, PacketOrigin: packetOrigin, Usage: usage}
}

// Echo starts a loopback-only origin for payload verification.
func Echo(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				b := make([]byte, 4)
				for {
					if _, e := io.ReadFull(c, b); e != nil {
						return
					}
					if _, e = c.Write(b); e != nil {
						return
					}
				}
			}()
		}
	}()
	return l.Addr().String()
}

// Port obtains a loopback port for a core whose configuration requires a number.
func Port(t *testing.T) int {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
func PortOf(t *testing.T, target string) int {
	t.Helper()
	_, port, e := net.SplitHostPort(target)
	if e != nil {
		t.Fatal(e)
	}
	n, e := strconv.Atoi(port)
	if e != nil {
		t.Fatal(e)
	}
	return n
}
func DialSOCKS(t *testing.T, port int, target string) net.Conn {
	t.Helper()
	c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, e = c.Write([]byte{5, 1, 0}); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 2)
	if _, e = io.ReadFull(c, b); e != nil || b[1] != 0 {
		t.Fatalf("SOCKS auth %v %v", b, e)
	}
	host, _, e := net.SplitHostPort(target)
	if e != nil {
		t.Fatal(e)
	}
	req := append([]byte{5, 1, 0, 1}, net.ParseIP(host).To4()...)
	req = binary.BigEndian.AppendUint16(req, uint16(PortOf(t, target)))
	if _, e = c.Write(req); e != nil {
		t.Fatal(e)
	}
	b = make([]byte, 4)
	if _, e = io.ReadFull(c, b); e != nil || b[1] != 0 {
		t.Fatalf("SOCKS connect %v %v", b, e)
	}
	switch b[3] {
	case 1:
		b = make([]byte, 6)
	case 4:
		b = make([]byte, 18)
	default:
		t.Fatalf("SOCKS response %v", b)
	}
	if _, e = io.ReadFull(c, b); e != nil {
		t.Fatal(e)
	}
	return c
}
func Probe(t *testing.T, port int, target string) {
	t.Helper()
	c := DialSOCKS(t, port, target)
	defer c.Close()
	if _, e := c.Write([]byte("TEST")); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 4)
	if _, e := io.ReadFull(c, b); e != nil || string(b) != "TEST" {
		t.Fatalf("echo %q: %v", b, e)
	}
}

// SourceRuntime uses the production configuration loader and adapter. The
// lab exit still uses the loopback-only destination dialer above.
func (f Fixture) SourceRuntime(t *testing.T, exit int, users map[uint64]string, endpointOverride ...string) *identityrelay.Runtime {
	t.Helper()
	path := t.TempDir()
	c := f.Client.TLS.Certificates[0]
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]})
	k, e := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})
	for name, data := range map[string][]byte{"ca.pem": []byte(f.CAPEM), "client.pem": cert, "key.pem": key} {
		if e := os.WriteFile(filepath.Join(path, name), data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	endpoint := f.Client.Address
	if len(endpointOverride) != 0 {
		endpoint = endpointOverride[0]
	}
	profile := map[int]any{1: map[string]any{
		"certificate": filepath.Join(path, "client.pem"), "key": filepath.Join(path, "key.pem"), "ca": filepath.Join(path, "ca.pem"),
		"targets": map[int]any{exit: map[string]string{"address": endpoint, "server_name": "relay.test"}},
	}}
	data, e := json.Marshal(profile)
	if e != nil {
		t.Fatal(e)
	}
	cfg := filepath.Join(path, "relay.json")
	if e = os.WriteFile(cfg, data, 0600); e != nil {
		t.Fatal(e)
	}
	r, e := identityrelay.Load(cfg, 1)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(r.Close)
	r.SetUsers(users)
	return r
}

func EchoUDP(t *testing.T) string {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 65507)
		for {
			n, a, err := c.ReadFromUDP(b)
			if err != nil {
				return
			}
			if _, err = c.WriteToUDP(b[:n], a); err != nil {
				return
			}
		}
	}()
	return c.LocalAddr().String()
}

// ProbeUDP exercises the actual SOCKS5 UDP-associate wire path and checks that
// adjacent datagrams retain the two independent payloads.
func ProbeUDP(t *testing.T, port int, target string) {
	t.Helper()
	client, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = client.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var auth [2]byte
	if _, err = io.ReadFull(client, auth[:]); err != nil || auth != [2]byte{5, 0} {
		t.Fatalf("UDP SOCKS auth %v %v", auth, err)
	}
	if _, err = client.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	var base [4]byte
	if _, err = io.ReadFull(client, base[:]); err != nil || base[1] != 0 {
		t.Fatalf("UDP SOCKS associate %v %v", base, err)
	}
	size := 4
	if base[3] == 4 {
		size = 16
	} else if base[3] != 1 {
		t.Fatalf("UDP SOCKS response type %v", base)
	}
	raw := make([]byte, size+2)
	if _, err = io.ReadFull(client, raw); err != nil {
		t.Fatal(err)
	}
	ip := net.IP(raw[:size])
	if ip.IsUnspecified() {
		ip = net.IPv4(127, 0, 0, 1)
	}
	relay := &net.UDPAddr{IP: ip, Port: int(raw[size])*256 + int(raw[size+1])}
	c, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	dest, err := net.ResolveUDPAddr("udp4", target)
	if err != nil {
		t.Fatal(err)
	}
	header := append([]byte{0, 0, 0, 1}, dest.IP.To4()...)
	header = append(header, byte(dest.Port>>8), byte(dest.Port))
	for _, body := range []string{"one", "two!"} {
		if _, err = c.Write(append(append([]byte(nil), header...), body...)); err != nil {
			t.Fatal(err)
		}
	}
	remaining := map[string]bool{"one": true, "two!": true}
	for range 2 {
		var reply [1024]byte
		n, err := c.Read(reply[:])
		if err != nil || n < len(header) || !bytes.Equal(reply[:len(header)], header) {
			t.Fatalf("SOCKS UDP reply %x; want target %s: %v", reply[:n], target, err)
		}
		payload := string(reply[len(header):n])
		if !remaining[payload] {
			t.Fatalf("unexpected or duplicate SOCKS UDP payload %q", payload)
		}
		delete(remaining, payload)
	}
}
