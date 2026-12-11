package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/identityrelay"
	"github.com/cedar2025/xboard-node/internal/identityrelay/lab"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	XNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	core "github.com/xtls/xray-core/core"
	conf "github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type xrayRelayLab struct{ client identityrelay.Client }

var xrayRelayLabRegistry sync.Map

func init() {
	common.Must(common.RegisterConfig((*wrapperspb.BytesValue)(nil), func(_ context.Context, c interface{}) (interface{}, error) {
		if r, ok := xrayRelayLabRegistry.Load(string(c.(*wrapperspb.BytesValue).Value)); ok {
			return r, nil
		}
		return nil, errors.New("unknown isolated relay fixture")
	}))
}
func (h *xrayRelayLab) Process(ctx context.Context, link *transport.Link, _ internet.Dialer) error {
	ins := session.InboundFromContext(ctx)
	outs := session.OutboundsFromContext(ctx)
	if ins == nil || ins.User == nil || len(outs) == 0 || outs[len(outs)-1].Target.Network != XNet.Network_TCP {
		return errors.New("relay lab: missing identity or non-TCP destination")
	}
	var id uint64
	switch ins.User.Email {
	case userEmail(101):
		id = 101
	case userEmail(202):
		id = 202
	default:
		return errors.New("relay lab: unregistered inbound user")
	}
	target := outs[len(outs)-1].Target
	c, e := h.client.Dial(ctx, id, net.JoinHostPort(target.Address.String(), strconv.Itoa(int(target.Port))))
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() {
		e := buf.Copy(link.Reader, buf.NewWriter(c))
		if w, ok := c.(interface{ CloseWrite() error }); ok {
			_ = w.CloseWrite()
		}
		done <- e
	}()
	e = buf.Copy(buf.NewReader(c), link.Writer)
	c.Close()
	common.Interrupt(link.Reader)
	<-done
	return e
}

func TestIdentityRelayLabXrayRealInboundProtocols(t *testing.T) {
	f := lab.New(t)
	directTarget := lab.Echo(t)
	users := []model.UserSpec{{ID: 101, UUID: "5593ccbf-d7c5-438d-93b4-89a8318a3a03"}, {ID: 202, UUID: "af301bab-a40b-4f90-83d7-d5ff31ef5ee0"}}
	relayConfigKey := f.Client.Address
	xrayRelayLabRegistry.Store(relayConfigKey, &xrayRelayLab{client: f.Client})
	t.Cleanup(func() { xrayRelayLabRegistry.Delete(relayConfigKey) })
	ports := []int{lab.Port(t), lab.Port(t)}
	inbounds := []M{}
	for i, proto := range []string{"vless", "trojan"} {
		in := buildInbound(&model.NodeSpec{Protocol: proto, ListenIP: "127.0.0.1", ServerPort: ports[i], Decryption: "none"}, users, kernel.TLSCert{})
		if proto == "trojan" {
			in["streamSettings"] = M{"network": "tcp", "security": "tls", "tlsSettings": M{"certificates": []M{{"certificate": []string{f.ServerPEM}, "key": []string{f.ServerKeyPEM}}}}}
		}
		inbounds = append(inbounds, in)
	}
	serverConfig := M{
		"log":       M{"loglevel": "none", "access": "none", "error": "none"},
		"stats":     M{},
		"policy":    M{"levels": M{"0": M{"statsUserUplink": true, "statsUserDownlink": true}}},
		"inbounds":  inbounds,
		"outbounds": []M{{"protocol": "freedom", "tag": "direct"}, {"protocol": "freedom", "tag": "relay"}},
		"routing":   M{"rules": []M{{"type": "field", "port": strconv.Itoa(lab.PortOf(t, f.Origin)), "outboundTag": "relay"}}},
	}
	node := startIdentityLabXray(t, serverConfig, relayConfigKey)
	k := &Xray{instance: node, users: users, cumTraffic: map[int][2]int64{}}
	for i, proto := range []string{"vless", "trojan"} {
		t.Run(proto, func(t *testing.T) {
			port := lab.Port(t)
			settings := M{"servers": []M{{"address": "127.0.0.1", "port": ports[i], "password": users[i].UUID}}}
			if proto == "vless" {
				settings = M{"vnext": []M{{"address": "127.0.0.1", "port": ports[i], "users": []M{{"id": users[i].UUID, "encryption": "none"}}}}}
			}
			ob := M{"protocol": proto, "tag": "entry", "settings": settings}
			if proto == "trojan" {
				ob["streamSettings"] = M{"network": "tcp", "security": "tls", "tlsSettings": M{"serverName": "relay.test", "certificates": []M{{"usage": "verify", "certificate": []string{f.CAPEM}}}}}
			}
			startIdentityLabXray(t, M{
				"log":       M{"loglevel": "none", "access": "none", "error": "none"},
				"inbounds":  []M{{"protocol": "socks", "tag": "client", "listen": "127.0.0.1", "port": port, "settings": M{"auth": "noauth"}}},
				"outbounds": []M{ob},
			}, "")
			lab.Probe(t, port, f.Origin)
			select {
			case u := <-f.Usage:
				if u.UserID != uint64(users[i].ID) || u.Up != 4 || u.Down != 4 {
					t.Fatalf("wrong exit stats: %+v", u)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("no exit usage")
			}
			traffic, e := k.aggregateStats()
			if e != nil || traffic[users[i].ID] != [2]int64{4, 4} {
				t.Fatalf("wrong entry statistics: %v %v", traffic, e)
			}
			lab.Probe(t, port, directTarget)
			traffic, e = k.aggregateStats()
			if e != nil || traffic[users[i].ID] != [2]int64{8, 8} {
				t.Fatalf("unmatched traffic not counted at entry: %v %v", traffic, e)
			}
			select {
			case u := <-f.Usage:
				t.Fatalf("unmatched traffic reached relay: %+v", u)
			default:
			}

		})
	}
}
func startIdentityLabXray(t *testing.T, v M, relay string) *core.Instance {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	pb, e := conf.LoadJSONConfig(bytes.NewReader(raw))
	if e != nil {
		t.Fatal(e)
	}
	if relay != "" {
		for _, ob := range pb.Outbound {
			if ob.Tag == "relay" {
				ob.ProxySettings = serial.ToTypedMessage(wrapperspb.Bytes([]byte(relay)))
			}
		}
	}
	b, e := core.New(pb)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { b.Close() })
	if e = b.Start(); e != nil {
		t.Fatal(e)
	}
	return b
}
