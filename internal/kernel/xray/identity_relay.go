package xray

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/cedar2025/xboard-node/internal/identityrelay"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func (x *Xray) SetIdentityRelay(r *identityrelay.Runtime) { x.relay = r }

type identityOutbound struct {
	relay *identityrelay.Runtime
	exit  int
}

func init() {
	// Xray needs a typed proxy config. This private adapter uses an integer
	// wrapper, not a second wire protocol. The TLS runtime is in core context.
	common.Must(common.RegisterConfig((*wrapperspb.UInt32Value)(nil), func(ctx context.Context, raw interface{}) (interface{}, error) {
		exit := raw.(*wrapperspb.UInt32Value).Value
		if exit == 0 {
			return nil, errors.New("relay outbound missing exit node")
		}
		return &identityOutbound{relay: identityrelay.FromContext(ctx), exit: int(exit)}, nil
	}))
}

func selectIdentityOutbounds(pb *core.Config, nc *model.NodeSpec) error {
	tags := make(map[string]uint32)
	for _, ob := range nc.CustomOutbounds {
		if ob.Protocol == identityrelay.Protocol {
			id, err := strconv.ParseUint(fmtSetting(ob.Settings["exit_node_id"]), 10, 32)
			if err != nil || id == 0 {
				return errors.New("invalid identity relay exit node")
			}
			tags[ob.Tag] = uint32(id)
		}
	}
	for _, ob := range pb.Outbound {
		if id, ok := tags[ob.Tag]; ok {
			ob.ProxySettings = serial.ToTypedMessage(wrapperspb.UInt32(id))
			delete(tags, ob.Tag)
		}
	}
	if len(tags) != 0 {
		return errors.New("identity relay outbound was not compiled")
	}
	return nil
}

func fmtSetting(value any) string {
	switch x := value.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	default:
		return ""
	}
}

func (h *identityOutbound) Process(ctx context.Context, link *transport.Link, _ internet.Dialer) error {
	in := session.InboundFromContext(ctx)
	out := session.OutboundsFromContext(ctx)
	if in == nil || in.User == nil || len(out) == 0 || out[len(out)-1].Target.Network != xnet.Network_TCP {
		return errors.New("relay requires an authenticated TCP connection")
	}
	user, ok := strings.CutPrefix(in.User.Email, "user@")
	id, err := strconv.ParseUint(user, 10, 64)
	if !ok || err != nil || id == 0 {
		return errors.New("relay user not eligible")
	}
	target := out[len(out)-1].Target
	c, err := h.relay.Dial(ctx, h.exit, id, net.JoinHostPort(target.Address.String(), strconv.Itoa(int(target.Port))))
	if err != nil {
		return err
	}
	defer c.Close()
	done := make(chan error, 1)
	go func() {
		err := buf.Copy(link.Reader, buf.NewWriter(c))
		if w, ok := c.(interface{ CloseWrite() error }); ok {
			_ = w.CloseWrite()
		}
		done <- err
	}()
	err = buf.Copy(buf.NewReader(c), link.Writer)
	c.Close()
	common.Interrupt(link.Reader)
	<-done
	return err
}
