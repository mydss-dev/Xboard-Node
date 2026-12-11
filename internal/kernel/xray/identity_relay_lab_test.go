package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/identityrelay"
	"github.com/cedar2025/xboard-node/internal/identityrelay/lab"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	core "github.com/xtls/xray-core/core"
	conf "github.com/xtls/xray-core/infra/conf/serial"
)

func TestIdentityRelayLabXrayRealInboundProtocols(t *testing.T) {
	f := lab.New(t)
	directTarget := lab.Echo(t)
	users := []model.UserSpec{{ID: 101, UUID: "5593ccbf-d7c5-438d-93b4-89a8318a3a03"}, {ID: 202, UUID: "af301bab-a40b-4f90-83d7-d5ff31ef5ee0"}}
	relayRuntime := f.SourceRuntime(t, 24, map[uint64]string{101: users[0].UUID, 202: users[1].UUID})
	ports := []int{lab.Port(t), lab.Port(t), lab.Port(t), lab.Port(t), lab.Port(t)}
	inbounds := []M{}
	for i, proto := range []string{"vless", "trojan", "vmess", "shadowsocks", "hysteria"} {
		in := buildInbound(&model.NodeSpec{Protocol: proto, ListenIP: "127.0.0.1", ServerPort: ports[i], Decryption: "none", Version: 2, Cipher: "aes-128-gcm"}, users, kernel.TLSCert{})
		if proto == "trojan" {
			in["streamSettings"] = M{"network": "tcp", "security": "tls", "tlsSettings": M{"certificates": []M{{"certificate": []string{f.ServerPEM}, "key": []string{f.ServerKeyPEM}}}}}
		}
		if proto == "hysteria" {
			stream := in["streamSettings"].(M)
			stream["security"] = "tls"
			stream["tlsSettings"] = M{"alpn": []string{"h3"}, "certificates": []M{{"certificate": []string{f.ServerPEM}, "key": []string{f.ServerKeyPEM}}}}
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
	node := startIdentityLabXray(t, serverConfig, relayRuntime)
	k := &Xray{instance: node, users: users, cumTraffic: map[int][2]int64{}}
	for i, proto := range []string{"vless", "trojan", "vmess", "shadowsocks", "hysteria"} {
		t.Run(proto, func(t *testing.T) {
			port := lab.Port(t)
			settings := M{"servers": []M{{"address": "127.0.0.1", "port": ports[i], "password": users[i%len(users)].UUID}}}
			switch proto {
			case "vless":
				settings = M{"vnext": []M{{"address": "127.0.0.1", "port": ports[i], "users": []M{{"id": users[i%len(users)].UUID, "encryption": "none"}}}}}
			case "vmess":
				settings = M{"vnext": []M{{"address": "127.0.0.1", "port": ports[i], "users": []M{{"id": users[i%len(users)].UUID, "security": "auto"}}}}}
			case "shadowsocks":
				settings = M{"servers": []M{{"address": "127.0.0.1", "port": ports[i], "method": "aes-128-gcm", "password": users[i%len(users)].UUID}}}
			case "hysteria":
				settings = M{"version": 2, "address": "127.0.0.1", "port": ports[i]}
			}
			ob := M{"protocol": proto, "tag": "entry", "settings": settings}
			if proto == "trojan" {
				ob["streamSettings"] = M{"network": "tcp", "security": "tls", "tlsSettings": M{"serverName": "relay.test", "certificates": []M{{"usage": "verify", "certificate": []string{f.CAPEM}}}}}
			}
			if proto == "hysteria" {
				ob["streamSettings"] = M{"network": "hysteria", "security": "tls", "hysteriaSettings": M{"version": 2, "auth": users[i%len(users)].UUID}, "tlsSettings": M{"alpn": []string{"h3"}, "serverName": "relay.test", "certificates": []M{{"usage": "verify", "certificate": []string{f.CAPEM}}}}}
			}
			startIdentityLabXray(t, M{
				"log":       M{"loglevel": "none", "access": "none", "error": "none"},
				"inbounds":  []M{{"protocol": "socks", "tag": "client", "listen": "127.0.0.1", "port": port, "settings": M{"auth": "noauth"}}},
				"outbounds": []M{ob},
			}, nil)
			lab.Probe(t, port, f.Origin)
			select {
			case u := <-f.Usage:
				if u.UserID != uint64(users[i%len(users)].ID) || u.Up != 4 || u.Down != 4 {
					t.Fatalf("wrong exit stats: %+v", u)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("no exit usage")
			}
			traffic, e := k.aggregateStats()
			if want := int64(4 + 8*(i/len(users))); e != nil || traffic[users[i%len(users)].ID] != [2]int64{want, want} {
				t.Fatalf("wrong entry statistics: %v %v", traffic, e)
			}
			lab.Probe(t, port, directTarget)
			traffic, e = k.aggregateStats()
			if want := int64(8 + 8*(i/len(users))); e != nil || traffic[users[i%len(users)].ID] != [2]int64{want, want} {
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
func startIdentityLabXray(t *testing.T, v M, relay *identityrelay.Runtime) *core.Instance {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	pb, e := conf.LoadJSONConfig(bytes.NewReader(raw))
	if e != nil {
		t.Fatal(e)
	}
	if relay != nil {
		spec := &model.NodeSpec{CustomOutbounds: []model.OutboundConfig{{Tag: "relay", Protocol: identityrelay.Protocol, Settings: M{"exit_node_id": 24}}}}
		if e = selectIdentityOutbounds(pb, spec); e != nil {
			t.Fatal(e)
		}
	}
	b, e := core.NewWithContext(identityrelay.WithRuntime(context.Background(), relay), pb)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { b.Close() })
	if e = b.Start(); e != nil {
		t.Fatal(e)
	}
	return b
}
