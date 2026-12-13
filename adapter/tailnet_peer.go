package adapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/mesh"
	"github.com/metacubex/mihomo/component/meshclaims"
	C "github.com/metacubex/mihomo/constant"
)

type TailnetPeer struct {
	*outbound.Base
	view      *meshclaims.View
	directory *outbound.PeerDirectory
	registry  *mesh.StatusRegistry
	dialPeer  func(context.Context, netip.AddrPort) (net.Conn, error)
}

type pinnedDialer struct {
	endpoint netip.AddrPort
	dial     func(context.Context, netip.AddrPort) (net.Conn, error)
}

func (p pinnedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" || address != p.endpoint.String() {
		return nil, meshclaims.ErrRecursive
	}
	return p.dial(ctx, p.endpoint)
}

func (p pinnedDialer) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	return nil, meshclaims.ErrRecursive
}

func (t *TailnetPeer) buildInner(peer meshclaims.Member) (*outbound.Vless, error) {
	if !peer.Addr.IsValid() || peer.Port < 1 || peer.Port > 65535 || peer.Credential == "" || peer.Encryption == "" {
		return nil, meshclaims.ErrUnreachable
	}
	dial := t.dialPeer
	if dial == nil {
		dial = t.directory.DialPeer
	}
	pin := pinnedDialer{netip.AddrPortFrom(peer.Addr, uint16(peer.Port)), dial}
	return outbound.NewVless(outbound.VlessOption{
		Name: "mesh/" + peer.ID, Server: peer.Addr.String(), Port: peer.Port, UUID: peer.Credential, Encryption: peer.Encryption,
		UDP: true, FixedUDP: true, BasicOption: outbound.BasicOption{DialerForAPI: pin},
	})
}

func (t *TailnetPeer) resolve(ctx context.Context, m *C.Metadata) (meshclaims.Member, error) {
	if m == nil || t.view == nil || t.view != meshclaims.Current() {
		return meshclaims.Member{}, meshclaims.ErrWithdrawn
	}
	state, id, err := t.view.Lookup(m.Host)
	if err != nil {
		return meshclaims.Member{}, err
	}
	if state != meshclaims.Claimed || m.SpecialProxy != "" || m.Type == C.INNER {
		return meshclaims.Member{}, meshclaims.ErrRecursive
	}
	peer := t.view.Members[id]
	if id != t.view.Self && !peer.AddressUntil.IsZero() && !time.Now().Before(peer.AddressUntil) {
		return peer, fmt.Errorf("%w: address expired", meshclaims.ErrUnreachable)
	}
	if id != t.view.Self && !peer.Addr.IsValid() {
		ep, e := t.directory.ResolveEndpoint(ctx, id, peer.UUID)
		if e != nil {
			return peer, fmt.Errorf("%w: %w", meshclaims.ErrUnreachable, e)
		}
		if ep.Self || ep.Encryption != peer.Encryption || ep.Port != peer.Port || ep.UUID != peer.UUID {
			return peer, meshclaims.ErrWithdrawn
		}
		peer.Addr, err = netip.ParseAddr(ep.Addr)
		if err != nil {
			return peer, meshclaims.ErrUnreachable
		}
	}
	if t.registry != nil {
		t.registry.NotePeerAnswer(id, mesh.PeerAnswer{Addr: peer.Addr.String(), Port: peer.Port, Self: id == t.view.Self, Source: "snapshot", At: time.Now()})
	}
	return peer, nil
}

func (t *TailnetPeer) track(id string, port uint16, c io.Closer, inner io.Closer) (func(), error) {
	var release func()
	var err error
	if id == t.view.Self {
		release, err = meshclaims.Track(t.view, id, port, c)
	} else {
		release, err = meshclaims.TrackRemote(t.view, id, c)
	}
	if err != nil {
		c.Close()
		if inner != nil {
			inner.Close()
		}
		return nil, err
	}
	count := func() {}
	if t.registry != nil {
		count = t.registry.NoteDial(id)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			release()
			count()
			if inner != nil {
				inner.Close()
			}
		})
	}, nil
}

func (t *TailnetPeer) failure(id string, err error) error {
	if t.registry != nil {
		t.registry.NoteDialFailure(id)
		t.registry.NotePeerError(id, err)
	}
	return fmt.Errorf("%w (%s): %w", meshclaims.ErrUnreachable, id, err)
}

func (t *TailnetPeer) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	peer, err := t.resolve(ctx, m)
	if err != nil {
		return nil, err
	}
	if m.DstPort == 0 {
		return nil, errors.New("mesh: missing service port")
	}
	var conn C.Conn
	var inner io.Closer
	if peer.ID == t.view.Self {
		if t.view.Blocks(m.DstPort) {
			return nil, meshclaims.ErrRecursive
		}
		var raw net.Conn
		for _, host := range []string{"127.0.0.1", "::1"} {
			raw, err = (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(m.DstPort))))
			if err == nil {
				conn = outbound.NewConn(raw, t)
				break
			}
		}
	} else {
		proxy, e := t.buildInner(peer)
		if e != nil {
			return nil, e
		}
		inner = proxy
		conn, err = proxy.DialContext(ctx, peerServiceMetadata(m))
	}
	if err != nil {
		if inner != nil {
			inner.Close()
		}
		return nil, t.failure(peer.ID, err)
	}
	release, err := t.track(peer.ID, m.DstPort, conn, inner)
	if err != nil {
		return nil, err
	}
	return &countedConn{Conn: conn, release: release}, nil
}

type countedConn struct {
	C.Conn
	release func()
}

func (c *countedConn) AddRef(ref any) {
	if hold, ok := c.Conn.(outbound.AddRef); ok {
		hold.AddRef(ref)
	}
}

func (c *countedConn) NeedHandshake() bool { return N.NeedHandshake(c.Conn) }
func (c *countedConn) Close() error        { defer c.release(); return c.Conn.Close() }

func (t *TailnetPeer) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	peer, err := t.resolve(ctx, m)
	if err != nil {
		return nil, err
	}
	if m.DstPort == 0 {
		return nil, errors.New("mesh: missing service port")
	}
	target := peerServiceMetadata(m)
	var conn C.PacketConn
	var inner io.Closer
	if peer.ID == t.view.Self {
		if t.view.Blocks(m.DstPort) {
			return nil, meshclaims.ErrRecursive
		}
		raw, e := net.DialUDP("udp4", nil, target.UDPAddr())
		if e != nil {
			return nil, t.failure(peer.ID, e)
		}
		conn = outbound.NewPacketConn(&localPacket{raw}, t)
	} else {
		proxy, e := t.buildInner(peer)
		if e != nil {
			return nil, e
		}
		inner = proxy
		conn, err = proxy.ListenPacketContext(ctx, target)
		if err != nil {
			inner.Close()
			return nil, t.failure(peer.ID, err)
		}
	}
	release, err := t.track(peer.ID, m.DstPort, conn, inner)
	if err != nil {
		return nil, err
	}
	return &fixedPacket{PacketConn: conn, release: release, target: target.UDPAddr()}, nil
}

type localPacket struct{ *net.UDPConn }

func (p *localPacket) WriteTo(b []byte, _ net.Addr) (int, error) { return p.Write(b) }

type fixedPacket struct {
	C.PacketConn
	release func()
	target  *net.UDPAddr
}

func (p *fixedPacket) WriteTo(b []byte, a net.Addr) (int, error) {
	if a == nil || a.String() != p.target.String() {
		return 0, meshclaims.ErrRecursive
	}
	return p.PacketConn.WriteTo(b, p.target)
}

func (p *fixedPacket) ResolveUDP(context.Context, *C.Metadata) error { return meshclaims.ErrRecursive }
func (p *fixedPacket) Close() error                                  { defer p.release(); return p.PacketConn.Close() }

func (t *TailnetPeer) resolveForEcho(ctx context.Context, m *C.Metadata) (string, bool, error) {
	p, err := t.resolve(ctx, m)
	return p.Addr.String(), p.ID == t.view.Self, err
}

func (t *TailnetPeer) Unwrap(*C.Metadata, bool) C.Proxy { return nil }
func peerServiceMetadata(m *C.Metadata) *C.Metadata {
	return &C.Metadata{NetWork: m.NetWork, DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: m.DstPort}
}
