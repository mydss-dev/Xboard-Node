package singbox

import (
	"context"
	"errors"
	"net"
	"strconv"

	"github.com/cedar2025/xboard-node/internal/identityrelay"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	addr "github.com/sagernet/sing/common/metadata"
)

func (s *SingBox) SetIdentityRelay(r *identityrelay.Runtime) { s.relay = r }

type identityOutbound struct {
	outbound.Adapter
	relay       *identityrelay.Runtime
	exit        int
	connectPort uint16
}

func newIdentityOutbound(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options identityrelay.Options) (adapter.Outbound, error) {
	r := identityrelay.FromContext(ctx)
	if options.ExitNodeID < 1 {
		return nil, errors.New("relay outbound missing exit node")
	}
	// Keep the route present and fail each matched connection if the local
	// trust config is unavailable. Do not fall back to the default outbound.
	return &identityOutbound{Adapter: outbound.NewAdapter(identityrelay.Protocol, tag, []string{"tcp", "udp"}, nil),
		relay: r, exit: options.ExitNodeID, connectPort: options.ConnectPort}, nil
}
func (o *identityOutbound) DialContext(ctx context.Context, network string, target addr.Socksaddr) (net.Conn, error) {
	if network == "udp" {
		return o.dialPacket(ctx, target)
	}
	if network != "tcp" {
		return nil, errors.New("unsupported relay network")
	}
	ctx, uid := o.relayAuthorization(ctx)
	if uid == 0 {
		return nil, errors.New("relay user not eligible")
	}
	return o.relay.Dial(ctx, o.exit, uid, target.String(), o.connectPort)
}

func (o *identityOutbound) ListenPacket(ctx context.Context, target addr.Socksaddr) (net.PacketConn, error) {
	return o.dialPacket(ctx, target)
}

func (o *identityOutbound) dialPacket(ctx context.Context, target addr.Socksaddr) (identityrelay.PacketTunnel, error) {
	ctx, uid := o.relayAuthorization(ctx)
	if uid == 0 {
		return nil, errors.New("relay user not eligible")
	}
	return o.relay.DialPacket(ctx, o.exit, uid, target.String(), o.connectPort)
}

func (o *identityOutbound) relayAuthorization(ctx context.Context) (context.Context, uint64) {
	md := adapter.ContextFrom(ctx)
	if md == nil || md.User == "" {
		return ctx, 0
	}
	uid := o.relay.UserID(o.authenticatedUserKey(*md))
	if md.InboundType == "naive" {
		// HTTP/1 CONNECT hijacks the socket and returns from ServeHTTP.
		// The request context then ends even though the managed tunnel lives on.
		// Close and user-lease revocation still terminate the relay connection.
		ctx = context.WithoutCancel(ctx)
	}
	return ctx, uid
}

// Only the verified Naive inbound legitimately supplies decimal user IDs.
// Resolve against the currently eligible snapshot, not a client header.
func (o *identityOutbound) authenticatedUserKey(md adapter.InboundContext) string {
	if md.InboundType != "naive" {
		return md.User
	}
	id, err := strconv.ParseUint(md.User, 10, 64)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != md.User {
		return ""
	}
	return o.relay.UserKey(id)
}
