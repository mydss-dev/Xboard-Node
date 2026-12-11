package xray

import (
	"context"
	"errors"
	"io"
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
	relay       *identityrelay.Runtime
	exit        int
	connectPort uint16
}

func init() {
	// Xray needs a typed proxy config. This private adapter uses an integer
	// wrapper, not a second wire protocol. The TLS runtime is in core context.
	common.Must(common.RegisterConfig((*wrapperspb.UInt64Value)(nil), func(ctx context.Context, raw interface{}) (interface{}, error) {
		encoded := raw.(*wrapperspb.UInt64Value).Value
		exit := encoded >> 16
		if exit == 0 || exit > uint64(^uint32(0)) {
			return nil, errors.New("relay outbound missing exit node")
		}
		return &identityOutbound{relay: identityrelay.FromContext(ctx), exit: int(exit), connectPort: uint16(encoded)}, nil
	}))
}

func selectIdentityOutbounds(pb *core.Config, nc *model.NodeSpec) error {
	tags := make(map[string]uint64)
	for _, ob := range nc.CustomOutbounds {
		if ob.Protocol == identityrelay.Protocol {
			id, err := strconv.ParseUint(fmtSetting(ob.Settings["exit_node_id"]), 10, 32)
			if err != nil || id == 0 {
				return errors.New("invalid identity relay exit node")
			}
			var port uint64
			if raw, present := ob.Settings["connect_port"]; present {
				port, err = strconv.ParseUint(fmtSetting(raw), 10, 16)
				if err != nil || port == 0 {
					return errors.New("invalid identity relay connect port")
				}
			}
			tags[ob.Tag] = (id << 16) | port
		}
	}
	for _, ob := range pb.Outbound {
		if id, ok := tags[ob.Tag]; ok {
			ob.ProxySettings = serial.ToTypedMessage(wrapperspb.UInt64(id))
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
	if in == nil || in.User == nil || len(out) == 0 {
		return errors.New("relay requires an authenticated connection")
	}
	user, ok := strings.CutPrefix(in.User.Email, "user@")
	id, err := strconv.ParseUint(user, 10, 64)
	if !ok || err != nil || id == 0 {
		return errors.New("relay user not eligible")
	}
	target := out[len(out)-1].Target
	addr := net.JoinHostPort(target.Address.String(), strconv.Itoa(int(target.Port)))
	if target.Network == xnet.Network_UDP {
		return h.processPacket(ctx, link, id, addr, target)
	}
	if target.Network != xnet.Network_TCP {
		return errors.New("unsupported relay network")
	}
	c, err := h.relay.Dial(ctx, h.exit, id, addr, h.connectPort)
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

func (h *identityOutbound) processPacket(ctx context.Context, link *transport.Link, id uint64, addr string, target xnet.Destination) error {
	c, err := h.relay.DialPacket(ctx, h.exit, id, addr, h.connectPort)
	if err != nil {
		return err
	}
	defer c.Close()
	upDone := make(chan error, 1)
	go func() {
		err := relayPacketsToExit(c, link.Reader, addr)
		_ = c.Close()
		upDone <- err
	}()
	var downErr error
	payload := make([]byte, identityrelay.MaxPacketSize)
	for {
		n, err := c.Read(payload)
		if err != nil {
			downErr = err
			break
		}
		// The packet writer may transfer ownership asynchronously.
		packet := buf.FromBytes(append([]byte(nil), payload[:n]...))
		packet.UDP = &target
		if err = link.Writer.WriteMultiBuffer(buf.MultiBuffer{packet}); err != nil {
			downErr = err
			break
		}
	}
	_ = c.Close()
	common.Interrupt(link.Reader)
	if e := <-upDone; e != nil && !errors.Is(e, io.EOF) {
		return e
	}
	return downErr
}
func relayPacketsToExit(c net.Conn, r buf.Reader, addr string) error {
	for {
		mb, err := r.ReadMultiBuffer()
		for _, b := range mb {
			if b.UDP != nil && b.UDP.Address != nil && b.UDP.Port != 0 {
				dest := net.JoinHostPort(b.UDP.Address.String(), strconv.Itoa(int(b.UDP.Port)))
				if !identityrelay.SamePacketTarget(addr, dest) {
					buf.ReleaseMulti(mb)
					return errors.New("relay UDP flow target changed")
				}
			}
			if _, e := c.Write(b.Bytes()); e != nil {
				buf.ReleaseMulti(mb)
				return e
			}
		}
		buf.ReleaseMulti(mb)
		if err != nil {
			return err
		}
	}
}
