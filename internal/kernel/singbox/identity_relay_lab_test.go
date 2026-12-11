package singbox

import (
	"context"
	"encoding/json"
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
	ports := map[string]int{"vless": lab.Port(t), "trojan": lab.Port(t)}
	inbounds := []M{}
	for _, proto := range []string{"vless", "trojan"} {
		item := buildInbound(&model.NodeSpec{Protocol: proto, ServerPort: ports[proto]}, users, kernel.TLSCert{})
		item["listen"] = "127.0.0.1"
		if proto == "trojan" {
			item["tls"] = M{"enabled": true, "certificate": []string{f.ServerPEM}, "key": []string{f.ServerKeyPEM}}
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
	for i, proto := range []string{"vless", "trojan"} {
		t.Run(proto, func(t *testing.T) {
			socksPort := lab.Port(t)
			out := M{"type": proto, "tag": "entry", "server": "127.0.0.1", "server_port": ports[proto]}
			if proto == "vless" {
				out["uuid"] = users[i].UUID
			} else {
				out["password"] = users[i].UUID
				out["tls"] = M{"enabled": true, "server_name": "relay.test", "certificate": []string{f.CAPEM}}
			}
			startIdentityLabBox(t, include.Context(context.Background()), M{
				"log":       M{"disabled": true},
				"inbounds":  []M{{"type": "socks", "tag": "client", "listen": "127.0.0.1", "listen_port": socksPort}},
				"outbounds": []M{out}, "route": M{"final": "entry"},
			})
			lab.Probe(t, socksPort, f.Origin)
			select {
			case got := <-f.Usage:
				if got.UserID != uint64(users[i].ID) || got.Up != 4 || got.Down != 4 {
					t.Fatalf("wrong exit statistics: %+v", got)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("no exit usage")
			}
			traffic, _, _ := tracker.GetUserTraffic()
			if traffic[users[i].ID] != [2]int64{4, 4} {
				t.Fatalf("wrong entry statistics: %v", traffic)
			}
			lab.Probe(t, socksPort, directTarget)
			traffic, _, _ = tracker.GetUserTraffic()
			if traffic[users[i].ID] != [2]int64{8, 8} {
				t.Fatalf("unmatched connection not counted at entry: %v", traffic)
			}
			select {
			case u := <-f.Usage:
				t.Fatalf("unmatched traffic reached relay: %+v", u)
			default:
			}

		})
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
