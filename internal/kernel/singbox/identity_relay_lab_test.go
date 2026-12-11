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
	relayRuntime := f.SourceRuntime(t, 24, map[uint64]string{101: users[0].UUID, 202: users[1].UUID})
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
		"outbounds": []M{{"type": "direct", "tag": "direct"}, {"type": identityrelay.Protocol, "tag": "relay", "exit_node_id": 24}},
		"route":     M{"rules": []M{{"port": []int{lab.PortOf(t, f.Origin)}, "action": "route", "outbound": "relay"}}, "final": "direct"},
	})
	server.Router().AppendTracker(tracker)
	for i, proto := range protocols {
		t.Run(proto, func(t *testing.T) {
			if proto == "naive" {
				u := users[i%len(users)]
				probeNaiveRelay(t, ports[proto], f.Origin, f.CAPEM, u.ID, "wrong-password", http.StatusProxyAuthRequired)
				probeNaiveRelay(t, ports[proto], f.Origin, f.CAPEM, u.ID, u.UUID, http.StatusOK)
				requireRelayLabUsage(t, f, uint64(u.ID))
				requireRelayLabCounter(t, tracker, u.ID, int64(4+8*(i/len(users))))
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
			requireRelayLabCounter(t, tracker, users[i%len(users)].ID, int64(4+8*(i/len(users))))
			lab.Probe(t, socksPort, directTarget)
			requireRelayLabCounter(t, tracker, users[i%len(users)].ID, int64(8+8*(i/len(users))))
			select {
			case u := <-f.Usage:
				t.Fatalf("unmatched traffic reached relay: %+v", u)
			default:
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

func probeNaiveRelay(t *testing.T, port int, target, ca string, id int, password string, status int) {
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
	defer c.Close()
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
			return
		}
		t.Fatalf("read CONNECT response: %v", err)
	}
	if resp.StatusCode != status {
		t.Fatalf("Naive CONNECT returned %s, want %d", resp.Status, status)
	}
	if status != http.StatusOK {
		return
	}
	if _, err = c.Write([]byte{0, 4, 0, 'T', 'E', 'S', 'T'}); err != nil {
		t.Fatal(err)
	}
	var hdr [3]byte
	if _, err = io.ReadFull(reader, hdr[:]); err != nil {
		t.Fatalf("read Naive frame header: %v", err)
	}
	n := int(binary.BigEndian.Uint16(hdr[:2]))
	data := make([]byte, n+int(hdr[2]))
	if _, err = io.ReadFull(reader, data); err != nil {
		t.Fatal(err)
	}
	if got := string(data[:n]); got != "TEST" {
		t.Fatalf("Naive echo = %q", got)
	}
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
