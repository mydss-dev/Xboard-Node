// Package identityrelay implements the authenticated node-to-node connection.
package identityrelay

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const (
	userHeader       = "X-Xboard-Relay-User"
	handshakeTimeout = 8 * time.Second
)

// Client accepts the ID recovered by the caller from authenticated ingress.
// It must never be wired to a client-controlled request header.
type Client struct {
	Address     string
	TLS         *tls.Config
	onHandshake func(string)
	publicPeer  bool
}

type bufferedConn struct {
	net.Conn
	in *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.in.Read(p) }
func (c *bufferedConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}

func (c Client) Dial(ctx context.Context, userID uint64, target string) (net.Conn, error) {
	return c.dial(ctx, userID, target, false)
}

func (c Client) dial(ctx context.Context, userID uint64, target string, packet bool) (net.Conn, error) {
	if userID == 0 || !validTarget(target) {
		return nil, errors.New("invalid relay identity or target")
	}
	if c.TLS == nil || c.TLS.InsecureSkipVerify || c.TLS.ServerName == "" || (len(c.TLS.Certificates) == 0 && c.TLS.GetClientCertificate == nil) {
		return nil, errors.New("relay requires explicitly verified mutual TLS")
	}
	tc := c.TLS.Clone()
	tc.MinVersion = tls.VersionTLS13
	tc.NextProtos = []string{"http/1.1"}
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	var raw net.Conn
	var err error
	if c.publicPeer {
		raw, err = dialPublicTarget(hctx, c.Address)
	} else {
		raw, err = (&net.Dialer{}).DialContext(hctx, "tcp", c.Address)
	}
	if err != nil {
		if c.onHandshake != nil && ctx.Err() == nil {
			c.onHandshake("unreachable")
		}
		return nil, err
	}
	conn := tls.Client(raw, tc)
	if err = conn.HandshakeContext(hctx); err != nil {
		raw.Close()
		if c.onHandshake != nil && ctx.Err() == nil {
			c.onHandshake(handshakeError(err))
		}
		return nil, err
	}
	fail := func(e error) (net.Conn, error) { conn.Close(); return nil, e }
	deadline, _ := hctx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return fail(err)
	}
	stop := context.AfterFunc(hctx, func() { conn.Close() })
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: target}, Host: target, Header: make(http.Header)}
	if packet {
		// A TCP-only peer must reject this rather than open a TCP destination.
		req.Method, req.URL.Path = packetMethod, "/"
	}
	req.Header.Set(userHeader, strconv.FormatUint(userID, 10))
	if err = req.Write(conn); err != nil {
		stop()
		return fail(err)
	}
	in := bufio.NewReader(conn)
	resp, err := http.ReadResponse(in, req)
	if !stop() {
		return fail(hctx.Err())
	}
	if err != nil {
		if c.onHandshake != nil && ctx.Err() == nil {
			c.onHandshake(handshakeError(err))
		}
		return fail(err)
	}
	// A peer can reject the client certificate after the local TLS 1.3
	// handshake returns. An HTTP response confirms the peer accepted it.
	if c.onHandshake != nil {
		c.onHandshake("ok")
	}
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("relay rejected connection: HTTP %d", resp.StatusCode))
	}
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	return &bufferedConn{Conn: conn, in: in}, nil
}

// Peer identifies an authorized node, not a substitute subscriber.
type Peer [sha256.Size]byte
type Usage struct {
	UserID   uint64
	Peer     Peer
	Up, Down int64
}

// Server requires explicit peer and subscriber authorization. DialTarget is
// injected so the lab cannot become a public proxy; a production caller must
// enforce its destination policy at DNS resolution and on the resolved address.
type Server struct {
	Authorize        func(context.Context, Peer, uint64, string) (revoked <-chan struct{}, allowed bool)
	DialTarget       func(context.Context, string) (net.Conn, error)
	DialPacketTarget func(context.Context, string) (net.Conn, error)
	Record           func(Usage)
	Count            func(up, down int64)
	UserCounter      func(uid uint64) func(up, down int64)
}

func (s Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 ||
		s.Authorize == nil || s.DialTarget == nil || s.Record == nil {
		http.Error(w, "relay unavailable", http.StatusForbidden)
		return
	}
	packet := r.Method == packetMethod && r.URL.Path == "/" && r.URL.RawQuery == ""
	if (!packet && r.Method != http.MethodConnect) || r.ProtoMajor != 1 || r.ContentLength != 0 || !validTarget(r.Host) {
		http.Error(w, "invalid relay request", http.StatusBadRequest)
		return
	}
	values := r.Header.Values(userHeader)
	if len(values) != 1 {
		http.Error(w, "invalid relay identity", http.StatusForbidden)
		return
	}
	uid, err := strconv.ParseUint(values[0], 10, 64)
	peer := Peer(sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo))
	if err != nil || uid == 0 {
		http.Error(w, "relay not authorized", http.StatusForbidden)
		return
	}
	revoked, allowed := s.Authorize(r.Context(), peer, uid, r.Host)
	if !allowed || revoked == nil || isRevoked(revoked) {
		http.Error(w, "relay not authorized", http.StatusForbidden)
		return
	}
	dialCtx, cancel := context.WithTimeout(r.Context(), handshakeTimeout)
	defer cancel()
	dial := s.DialTarget
	if packet {
		dial = s.DialPacketTarget
		if dial == nil {
			http.Error(w, "packet relay unavailable", http.StatusNotImplemented)
			return
		}
	}
	dst, err := dial(dialCtx, r.Host)
	if err != nil {
		http.Error(w, "target unavailable", http.StatusBadGateway)
		return
	}
	defer dst.Close()
	if isRevoked(revoked) {
		http.Error(w, "relay not authorized", http.StatusForbidden)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "relay upgrade unavailable", http.StatusBadGateway)
		return
	}
	src, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer src.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-revoked:
			src.Close()
			dst.Close()
		case <-done:
		}
	}()
	if _, err = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err = rw.Flush(); err != nil {
		return
	}
	_ = src.SetDeadline(time.Time{})
	if s.UserCounter != nil {
		s.Count = s.UserCounter(uid)
	}
	if packet {
		up, down := s.copyPackets(src, rw.Reader, dst)
		s.Record(Usage{UserID: uid, Peer: peer, Up: up, Down: down})
		return
	}
	upCh := make(chan int64, 1)
	go func() {
		n, e := io.Copy(meteredWriter{dst, func(n int64) {
			if s.Count != nil {
				s.Count(n, 0)
			}
		}}, rw.Reader)
		if e != nil {
			src.Close()
			dst.Close()
		} else {
			halfClose(dst)
		}
		upCh <- n
	}()
	down, e := io.Copy(meteredWriter{src, func(n int64) {
		if s.Count != nil {
			s.Count(0, n)
		}
	}}, dst)
	if e != nil {
		src.Close()
		dst.Close()
	} else {
		halfClose(src)
	}
	s.Record(Usage{UserID: uid, Peer: peer, Up: <-upCh, Down: down})
}
func isRevoked(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
func halfClose(c net.Conn) {
	if w, ok := c.(interface{ CloseWrite() error }); ok {
		_ = w.CloseWrite()
	} else {
		_ = c.Close()
	}
}
func validTarget(target string) bool {
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

type meteredWriter struct {
	io.Writer
	count func(int64)
}

func (w meteredWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if n > 0 {
		w.count(int64(n))
	}
	return n, err
}
