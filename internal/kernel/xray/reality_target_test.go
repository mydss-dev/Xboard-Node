package xray

import (
	"testing"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

func TestRealityTargetPort(t *testing.T) {
	for _, tc := range []struct {
		name, host, explicit, want string
		port                       any
	}{
		{name: "default", host: "target.example", want: "target.example:443"},
		{name: "panel string", host: "target.example", port: "8443", want: "target.example:8443"},
		{name: "JSON number", host: "target.example", port: float64(9443), want: "target.example:9443"},
		{name: "explicit destination wins", host: "target.example", explicit: "other.example:8080", port: "8443", want: "other.example:8080"},
		{name: "IPv6", host: "2001:db8::1", port: "8443", want: "[2001:db8::1]:8443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := M{"server_name": tc.host, "server_port": tc.port}
			if tc.explicit != "" {
				settings["dest"] = tc.explicit
			}
			got := buildRealitySettings(&model.NodeSpec{TLSSettings: settings})["dest"]
			if got != tc.want {
				t.Fatalf("destination = %v, want %s", got, tc.want)
			}
		})
	}
}

func TestInboundUsesConfiguredRealityTargetPort(t *testing.T) {
	for _, protocol := range []string{"vless", "trojan"} {
		t.Run(protocol, func(t *testing.T) {
			inbound := buildInbound(&model.NodeSpec{
				Protocol: protocol, TLS: 2, ServerPort: 10443,
				TLSSettings: M{"server_name": "target.example", "server_port": "8443"},
			}, nil, kernel.TLSCert{})
			stream := inbound["streamSettings"].(M)
			settings := stream["realitySettings"].(M)
			if stream["security"] != "reality" || settings["dest"] != "target.example:8443" || inbound["port"] != 10443 {
				t.Fatalf("expected independent listening and Reality target ports, got %#v", inbound)
			}
		})
	}
}
