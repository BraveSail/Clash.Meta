package adapter

import (
	"context"
	"net"
	"strconv"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/meshclaims"
	C "github.com/metacubex/mihomo/constant"
)

type hubControl struct {
	*outbound.Base
	view *meshclaims.View
}

func (h *hubControl) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	if h.view != meshclaims.Current() || !h.view.IsControl(m.Host, m.DstPort) {
		return nil, meshclaims.ErrRecursive
	}
	c, err := dialer.ControlDial(ctx, "tcp", net.JoinHostPort(h.view.ControlHost, strconv.Itoa(int(m.DstPort))))
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(c, h), nil
}

func (h *hubControl) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, meshclaims.ErrRecursive
}

func (h *hubControl) Unwrap(*C.Metadata, bool) C.Proxy { return nil }
