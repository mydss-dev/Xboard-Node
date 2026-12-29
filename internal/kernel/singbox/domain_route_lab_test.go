package singbox

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/identityrelay/lab"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
)

// Exercise raw SOCKS5 destination names through the panel route compiler and
// real sing-box router. The route's target override is only for the loopback
// echo fixture: no external DNS resolution or network traffic is involved.
func TestPanelRoutesMatchAbsoluteDomainNames(t *testing.T) {
	target := lab.Echo(t)
	port := lab.Port(t)
	routes := buildRoutes(
		testRouteRules([]panel.RouteRule{{ID: 1, Match: []string{"suffix.example.test"}, Action: "direct"}}),
		[]model.CustomRouteRule{
			{Match: model.RouteMatch{Domains: []string{"exact.example.test"}}, Action: model.RouteAction{Type: "direct"}},
		},
		nil,
	)
	routes["final"] = "block"
	for _, rule := range routes["rules"].([]M) {
		if rule["outbound"] == "direct" {
			rule["override_address"] = "127.0.0.1"
			rule["override_port"] = lab.PortOf(t, target)
		}
	}
	ctx := box.Context(context.Background(), include.InboundRegistry(), include.OutboundRegistry(), include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry())
	startIdentityLabBox(t, ctx, M{
		"log":       M{"disabled": true},
		"inbounds":  []M{{"type": "socks", "tag": "test-in", "listen": "127.0.0.1", "listen_port": port}},
		"outbounds": []M{{"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}},
		"route":     routes,
	})

	cases := []struct {
		name string
		want bool
	}{
		{"exact.example.test", true},
		{"EXACT.example.test.", true},
		{"suffix.example.test.", true},
		{"child.suffix.example.test.", true},
		{"child.exact.example.test.", false},
		{"notsuffix.example.test.", false},
		{"suffix.example.test.invalid.", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err = conn.Write([]byte{5, 1, 0}); err != nil {
				t.Fatal(err)
			}
			var greeting [2]byte
			if _, err = io.ReadFull(conn, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
				t.Fatalf("SOCKS greeting %v: %v", greeting, err)
			}

			request := append([]byte{5, 1, 0, 3, byte(len(tc.name))}, []byte(tc.name)...)
			request = binary.BigEndian.AppendUint16(request, uint16(lab.PortOf(t, target)))
			if _, err = conn.Write(request); err != nil {
				t.Fatal(err)
			}
			var header [4]byte
			if _, err = io.ReadFull(conn, header[:]); err != nil {
				t.Fatalf("expected SOCKS CONNECT response: %v", err)
			}
			if header[0] != 5 {
				t.Fatalf("invalid SOCKS response %v", header)
			}
			if !tc.want {
				if header[1] != 2 {
					t.Fatalf("expected policy rejection for unmatched name, got %v", header)
				}
				return
			}
			if header[1] != 0 {
				t.Fatalf("CONNECT rejected %v", header)
			}
			var n int64
			switch header[3] {
			case 1:
				n = 4
			case 4:
				n = 16
			case 3:
				var l [1]byte
				if _, err = io.ReadFull(conn, l[:]); err != nil {
					t.Fatal(err)
				}
				n = int64(l[0])
			default:
				t.Fatalf("invalid SOCKS address type %d", header[3])
			}
			if _, err = io.CopyN(io.Discard, conn, n+2); err != nil {
				t.Fatal(err)
			}
			if _, err = conn.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			var reply [4]byte
			if _, err = io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != "ping" {
				t.Fatalf("echo %q: %v", reply, err)
			}
		})
	}
}
