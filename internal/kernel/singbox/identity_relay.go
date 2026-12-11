package singbox

import (
	"context"
	"errors"
	"net"

	"github.com/cedar2025/xboard-node/internal/identityrelay"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	addr "github.com/sagernet/sing/common/metadata"
)

func (s *SingBox) SetIdentityRelay(r *identityrelay.Runtime) { s.relay = r }

type identityOutbound struct {
	outbound.Adapter
	relay *identityrelay.Runtime
	exit  int
}

func newIdentityOutbound(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options identityrelay.Options) (adapter.Outbound, error) {
	r := identityrelay.FromContext(ctx)
	if options.ExitNodeID < 1 {
		return nil, errors.New("relay outbound missing exit node")
	}
	// Keep the route present and fail each matched connection if the local
	// trust config is unavailable. Do not fall back to the default outbound.
	return &identityOutbound{Adapter: outbound.NewAdapter(identityrelay.Protocol, tag, []string{"tcp"}, nil),
		relay: r, exit: options.ExitNodeID}, nil
}
func (o *identityOutbound) DialContext(ctx context.Context, network string, target addr.Socksaddr) (net.Conn, error) {
	md := adapter.ContextFrom(ctx)
	if md == nil || md.User == "" || network != "tcp" {
		return nil, errors.New("relay requires an authenticated TCP connection")
	}
	uid := o.relay.UserID(md.User)
	if uid == 0 {
		return nil, errors.New("relay user not eligible")
	}
	return o.relay.Dial(ctx, o.exit, uid, target.String())
}
func (*identityOutbound) ListenPacket(context.Context, addr.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("identity relay does not support UDP")
}
