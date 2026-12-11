package singbox

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/identityrelay"
	"github.com/cedar2025/xboard-node/internal/identityrelay/lab"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	singJSON "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	singM "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
)

// The sandbox forbids the OS netlink monitor; the lab uses loopback, not TUN.
type relayLabPlatform struct{ adapter.PlatformInterface }

func (relayLabPlatform) Initialize(adapter.NetworkManager) error     { return nil }
func (relayLabPlatform) UnderNetworkExtension() bool                 { return false }
func (relayLabPlatform) UsePlatformAutoDetectInterfaceControl() bool { return false }
func (relayLabPlatform) UsePlatformNetworkInterfaces() bool          { return false }
func (relayLabPlatform) UsePlatformConnectionOwnerFinder() bool      { return false }
func (relayLabPlatform) UsePlatformWIFIMonitor() bool                { return false }
func (relayLabPlatform) UsePlatformNeighborResolver() bool           { return false }
func (relayLabPlatform) SystemCertificates() []string                { return nil }
func (relayLabPlatform) CreateDefaultInterfaceMonitor(logger.Logger) tun.DefaultInterfaceMonitor {
	return relayLabMonitor{}
}

type relayLabMonitor struct{ tun.DefaultInterfaceMonitor }

func (relayLabMonitor) Start() error { return nil }
func (relayLabMonitor) Close() error { return nil }
func (relayLabMonitor) RegisterCallback(tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	return nil
}

func TestIdentityRelayLabRealInboundProtocols(t *testing.T) {
	f := lab.New(t)
	directTarget := lab.Echo(t)
	users := []model.UserSpec{
		{ID: 101, UUID: "5593ccbf-d7c5-438d-93b4-89a8318a3a03"},
		{ID: 202, UUID: "af301bab-a40b-4f90-83d7-d5ff31ef5ee0"},
	}
	keys := map[uint64]string{101: users[0].UUID, 202: users[1].UUID}
	relayRuntime := f.SourceRuntime(t, 24, keys, "127.0.0.1:1")
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{users[0].UUID: 101, users[1].UUID: 202})
	protocols := append([]string{"vless", "trojan", "vmess", "shadowsocks", "socks", "http", "anytls", "mieru"}, relayLabQUICProtocols...)
	protocols = append(protocols, "naive")
	ports := make(map[string]int)
	inbounds := []M{}
	for _, proto := range protocols {
		ports[proto] = lab.Port(t)
		spec := model.NodeSpec{Protocol: proto, ServerPort: ports[proto], Cipher: "aes-128-gcm", Transport: "TCP"}
		if proto == "hysteria2" {
			spec.Protocol, spec.Version = "hysteria", 2
		}
		item := buildInbound(&spec, users, kernel.TLSCert{})
		item["tag"] = proto + "-in"
		if proto == "hysteria" {
			item["up_mbps"], item["down_mbps"] = 10, 10
		}
		item["listen"] = "127.0.0.1"
		if proto == "trojan" || proto == "anytls" || proto == "hysteria" || proto == "hysteria2" || proto == "tuic" || proto == "naive" {
			item["tls"] = M{"enabled": true, "certificate": []string{f.ServerPEM}, "key": []string{f.ServerKeyPEM}}
		}
		if proto == "naive" {
			item["network"] = "tcp"
		}
		inbounds = append(inbounds, item)
	}
	reg := include.OutboundRegistry()
	outbound.Register[identityrelay.Options](reg, identityrelay.Protocol, newIdentityOutbound)
	serverCtx := box.Context(identityrelay.WithRuntime(context.Background(), relayRuntime), include.InboundRegistry(), reg, include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry())
	server := startIdentityLabBox(t, serverCtx, M{
		"log": M{"disabled": true}, "inbounds": inbounds,
		"outbounds": []M{{"type": "direct", "tag": "direct"}, {"type": identityrelay.Protocol, "tag": "relay", "exit_node_id": 24, "connect_port": lab.PortOf(t, f.Client.Address)}},
		"route":     M{"rules": []M{{"port": []int{lab.PortOf(t, f.Origin), lab.PortOf(t, f.PacketOrigin)}, "action": "route", "outbound": "relay"}}, "final": "direct"},
	})
	server.Router().AppendTracker(tracker)
	base := map[int]int64{}
	for i, proto := range protocols {
		t.Run(proto, func(t *testing.T) {
			if proto == "naive" {
				u := users[i%len(users)]
				probeNaiveRelay(t, ports[proto], f.Origin, f.CAPEM, u.ID, "wrong-password", http.StatusProxyAuthRequired)
				probeNaiveRelay(t, ports[proto], f.Origin, f.CAPEM, u.ID, u.UUID, http.StatusOK)
				requireRelayLabUsage(t, f, uint64(u.ID))
				requireRelayLabCounter(t, tracker, u.ID, base[u.ID]+4)
				c := openNaiveRelay(t, ports[proto], uot.RequestDestination(uot.Version).String(), f.CAPEM, u.ID, u.UUID, http.StatusOK)
				packet := uot.Request{IsConnect: true, Destination: singM.ParseSocksaddr(f.PacketOrigin)}
				if err := uot.WriteRequest(c, packet); err != nil {
					t.Fatal(err)
				}
				uc := uot.NewConn(c, packet)
				for _, data := range []string{"one", "two!"} {
					if _, err := uc.Write([]byte(data)); err != nil {
						t.Fatal(err)
					}
					var returned [8]byte
					n, err := uc.Read(returned[:])
					if err != nil || string(returned[:n]) != data {
						t.Fatalf("Naive UoT echo %q: %v", returned[:n], err)
					}
				}
				requirePacketUsage(t, f, relayRuntime, keys, uint64(u.ID))
				requireRelayLabCounter(t, tracker, u.ID, base[u.ID]+11)
				return
			}
			socksPort := lab.Port(t)
			out := M{"type": proto, "tag": "entry", "server": "127.0.0.1", "server_port": ports[proto]}
			switch proto {
			case "vless", "vmess":
				out["uuid"] = users[i%len(users)].UUID
				if proto == "vmess" {
					out["security"] = "auto"
				}
			case "shadowsocks":
				out["method"] = "aes-128-gcm"
				out["password"] = users[i%len(users)].UUID
			case "socks", "http", "mieru":
				out["username"] = users[i%len(users)].UUID
				out["password"] = users[i%len(users)].UUID
				if proto == "mieru" {
					out["transport"] = "TCP"
				}
			case "tuic", "hysteria", "hysteria2", "trojan", "anytls":
				key := users[i%len(users)].UUID
				switch proto {
				case "tuic":
					out["uuid"], out["password"] = key, key
				case "hysteria":
					out["auth_str"], out["up_mbps"], out["down_mbps"] = key, 10, 10
				default:
					out["password"] = key
				}
				out["tls"] = M{"enabled": true, "server_name": "relay.test", "certificate": []string{f.CAPEM}}
			}
			startIdentityLabBox(t, include.Context(context.Background()), M{
				"log":       M{"disabled": true},
				"inbounds":  []M{{"type": "socks", "tag": "client", "listen": "127.0.0.1", "listen_port": socksPort}},
				"outbounds": []M{out}, "route": M{"final": "entry"},
			})
			lab.Probe(t, socksPort, f.Origin)
			requireRelayLabUsage(t, f, uint64(users[i%len(users)].ID))
			requireRelayLabCounter(t, tracker, users[i%len(users)].ID, base[users[i%len(users)].ID]+4)
			lab.Probe(t, socksPort, directTarget)
			requireRelayLabCounter(t, tracker, users[i%len(users)].ID, base[users[i%len(users)].ID]+8)
			select {
			case u := <-f.Usage:
				t.Fatalf("unmatched traffic reached relay: %+v", u)
			default:
			}
			u := users[i%len(users)]
			base[u.ID] += 8
			switch proto {
			case "vless", "vmess", "shadowsocks", "trojan", "socks", "anytls", "mieru", "hysteria", "hysteria2", "tuic":
				lab.ProbeUDP(t, socksPort, f.PacketOrigin)
				requirePacketUsage(t, f, relayRuntime, keys, uint64(u.ID))
				base[u.ID] += 7
				requireRelayLabCounter(t, tracker, u.ID, base[u.ID])
			}

		})
	}
}
func requireRelayLabUsage(t *testing.T, f lab.Fixture, id uint64) {
	t.Helper()
	select {
	case got := <-f.Usage:
		if got.UserID != id || got.Up != 4 || got.Down != 4 {
			t.Fatalf("wrong exit statistics: %+v", got)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("no exit usage")
	}
}

func requirePacketUsage(t *testing.T, f lab.Fixture, r *identityrelay.Runtime, keys map[uint64]string, id uint64) {
	t.Helper()
	r.SetUsers(nil)
	defer r.SetUsers(keys)
	select {
	case got := <-f.Usage:
		if got.UserID != id || got.Up != 7 || got.Down != 7 {
			t.Fatalf("wrong exit packet statistics: %+v", got)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("no exit packet usage")
	}
}

func probeNaiveRelay(t *testing.T, port int, target, ca string, id int, password string, status int) {
	t.Helper()
	c := openNaiveRelay(t, port, target, ca, id, password, status)
	if c == nil {
		return
	}
	defer c.Close()
	if _, err := c.Write([]byte("TEST")); err != nil {
		t.Fatal(err)
	}
	var data [4]byte
	if _, err := io.ReadFull(c, data[:]); err != nil || string(data[:]) != "TEST" {
		t.Fatalf("Naive echo %q: %v", data, err)
	}
}

func openNaiveRelay(t *testing.T, port int, target, ca string, id int, password string, status int) net.Conn {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(ca)) {
		t.Fatal("invalid fixture CA")
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		&tls.Config{ServerName: "relay.test", RootCAs: roots, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err = c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: target}, Host: target, Header: make(http.Header)}
	req.SetBasicAuth(strconv.Itoa(id), password)
	req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
	req.Header.Del("Authorization")
	req.Header.Set("Padding", "test")
	if err = req.Write(c); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(c)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		// The versioned Naive ingress hard-closes failed authentication.
		if status == http.StatusProxyAuthRequired && (errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)) {
			return nil
		}
		t.Fatalf("read CONNECT response: %v", err)
	}
	if resp.StatusCode != status {
		t.Fatalf("Naive CONNECT returned %s, want %d", resp.Status, status)
	}
	if status != http.StatusOK {
		return nil
	}
	return &naiveProbeStream{Conn: c, reader: reader}
}

type naiveProbeStream struct {
	net.Conn
	reader                                      *bufio.Reader
	readFrames, writeFrames, remaining, padding int
}

func (c *naiveProbeStream) Read(p []byte) (int, error) {
	if c.remaining == 0 {
		if _, err := c.reader.Discard(c.padding); err != nil {
			return 0, err
		}
		c.padding = 0
		if c.readFrames >= 8 {
			return c.reader.Read(p)
		}
		var h [3]byte
		if _, err := io.ReadFull(c.reader, h[:]); err != nil {
			return 0, err
		}
		c.readFrames++
		c.remaining, c.padding = int(binary.BigEndian.Uint16(h[:2])), int(h[2])
	}
	if len(p) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.reader.Read(p)
	c.remaining -= n
	return n, err
}
func (c *naiveProbeStream) Write(p []byte) (int, error) {
	if c.writeFrames >= 8 {
		return c.Conn.Write(p)
	}
	c.writeFrames++
	frame := make([]byte, 3+len(p))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(p)))
	copy(frame[3:], p)
	if n, err := c.Conn.Write(frame); err != nil {
		return 0, err
	} else if n != len(frame) {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func requireRelayLabCounter(t *testing.T, tracker *ConnTracker, id int, want int64) {
	t.Helper()
	// Receipt of the echoed bytes can precede the copy path publishing its counters.
	deadline := time.Now().Add(time.Second)
	for {
		traffic, _, _ := tracker.GetUserTraffic()
		got := traffic[id]
		if got == [2]int64{want, want} {
			return
		}
		if got[0] > want || got[1] > want || !time.Now().Before(deadline) {
			t.Fatalf("user %d entry counter: got %v; want exactly %d bytes each way", id, got, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
func startIdentityLabBox(t *testing.T, ctx context.Context, v M) *box.Box {
	t.Helper()
	service.MustRegister[adapter.PlatformInterface](ctx, relayLabPlatform{})
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	opts, e := singJSON.UnmarshalExtendedContext[option.Options](ctx, raw)
	if e != nil {
		t.Fatal(e)
	}
	b, e := box.New(box.Options{Context: ctx, Options: opts})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { b.Close() })
	if e = b.Start(); e != nil {
		t.Fatal(e)
	}
	return b
}
