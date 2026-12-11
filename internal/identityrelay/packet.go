package identityrelay

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	packetMethod = "CONNECT-UDP"
	// Lowest UDP payload maximum across IPv4 and IPv6.
	MaxPacketSize = 65507
	packetIdle    = 2 * time.Minute
)

type packetAddr string

func (a packetAddr) Network() string { return "udp" }
func (a packetAddr) String() string  { return string(a) }

// PacketTunnel is a connected datagram stream with a fixed remote address.
type PacketTunnel interface {
	net.Conn
	net.PacketConn
}

type packetConn struct {
	net.Conn
	peer    packetAddr
	writeMu sync.Mutex
}

// wrapPackets preserves the boundaries and peer address of datagrams inside
// one authenticated relay stream. Like a connected UDP socket it is bound to
// one target; callers needing a different destination must open a new flow.
func wrapPackets(conn net.Conn, peer string) PacketTunnel {
	return &packetConn{Conn: conn, peer: packetAddr(peer)}
}
func (p *packetConn) RemoteAddr() net.Addr       { return p.peer }
func (p *packetConn) Read(b []byte) (int, error) { return readPacket(p.Conn, b) }
func (p *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	return n, p.peer, err
}
func (p *packetConn) Write(b []byte) (int, error) {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if err := writePacket(p.Conn, b); err != nil {
		_ = p.Close()
		return 0, err
	}
	return len(b), nil
}
func (p *packetConn) WriteTo(b []byte, target net.Addr) (int, error) {
	if target == nil || !SamePacketTarget(target.String(), string(p.peer)) {
		return 0, errors.New("relay UDP flow target changed")
	}
	return p.Write(b)
}

func SamePacketTarget(a, b string) bool {
	ha, pa, ea := net.SplitHostPort(a)
	hb, pb, eb := net.SplitHostPort(b)
	return ea == nil && eb == nil && pa == pb && normalizePacketHost(ha) == normalizePacketHost(hb)
}
func normalizePacketHost(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	// DNS name matching is independent of case or trailing root dot.
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func readPacket(r io.Reader, b []byte) (int, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n > MaxPacketSize {
		return 0, errors.New("oversized UDP frame")
	}
	if n <= len(b) {
		return io.ReadFull(r, b[:n])
	}
	// UDP reads truncate datagrams if the caller's buffer is small.
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, err
	}
	_, err := io.CopyN(io.Discard, r, int64(n-len(b)))
	return len(b), err
}

// Reuse one complete frame and write it as a single TLS application write.
var packetWriteBuffers = sync.Pool{New: func() any { return new([MaxPacketSize + 2]byte) }}

func writePacket(w io.Writer, b []byte) error {
	if len(b) > MaxPacketSize {
		return errors.New("UDP payload exceeds maximum size")
	}
	buf := packetWriteBuffers.Get().(*[MaxPacketSize + 2]byte)
	defer packetWriteBuffers.Put(buf)
	f := buf[:len(b)+2]
	binary.BigEndian.PutUint16(f[:2], uint16(len(b)))
	copy(f[2:], b)
	n, err := w.Write(f)
	if err != nil {
		return err
	}
	if n != len(f) {
		return io.ErrShortWrite
	}
	return nil
}

func (s Server) copyPackets(client net.Conn, fromClient io.Reader, target net.Conn) (int64, int64) {
	refresh := func() {
		_ = client.SetDeadline(time.Now().Add(packetIdle))
		_ = target.SetDeadline(time.Now().Add(packetIdle))
	}
	refresh()
	upDone := make(chan int64, 1)
	go func() {
		var up int64
		defer func() { _ = client.Close(); _ = target.Close(); upDone <- up }()
		buffer := make([]byte, MaxPacketSize)
		for {
			n, err := readPacket(fromClient, buffer)
			if err != nil {
				return
			}
			if n, err = target.Write(buffer[:n]); err != nil {
				return
			}
			up += int64(n)
			if s.Count != nil {
				s.Count(int64(n), 0)
			}
			refresh()
		}
	}()
	var down int64
	buffer := make([]byte, MaxPacketSize)
	for {
		n, err := target.Read(buffer)
		if err != nil {
			break
		}
		if err = writePacket(client, buffer[:n]); err != nil {
			break
		}
		down += int64(n)
		if s.Count != nil {
			s.Count(0, int64(n))
		}
		refresh()
	}
	_ = client.Close()
	_ = target.Close()
	return <-upDone, down
}
