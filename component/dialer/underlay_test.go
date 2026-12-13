package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/meshclaims"
)

func TestControlRefusesOwnNetworkBeforeDial(t *testing.T) {
	v := &meshclaims.View{Names: map[string]string{"panel.test": "hub", "old.test": ""}}
	meshclaims.Publish(v)
	defer meshclaims.Publish(nil)
	for _, s := range []string{"http://panel.test:80", "http://localhost:7890", "http://[::1]:7890", "http://127.0.0.1:7890", "http://[::ffff:127.0.0.1]:7890", "http://old.test", "select://outer", "relay://chain"} {
		u, e := url.Parse(s)
		if e != nil {
			t.Fatal(e)
		}
		if !errors.Is(ValidateControlProxy(u), meshclaims.ErrRecursive) {
			t.Fatal(s)
		}
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	for _, addr := range []string{l.Addr().String(), "panel.test:443", "old.test:443"} {
		c, err := ControlProxyDial(context.Background(), "tcp", addr)
		if c != nil || !errors.Is(err, meshclaims.ErrRecursive) {
			t.Fatal("recursive proxy", addr, err)
		}
	}
	_ = l.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Millisecond))
	if c, e := l.Accept(); e == nil {
		c.Close()
		t.Fatal("mixed-port saw traffic")
	}
}

func TestPhysicalDialRefusesUnprotectedSocket(t *testing.T) {
	prev := MeshSocketHook
	defer func() { MeshSocketHook = prev }()
	refused := errors.New("protected socket unavailable")
	called := 0
	MeshSocketHook = func(network, address string, c syscall.RawConn) error { called++; return refused }
	for _, target := range []string{"192.0.2.1:1234", "[2001:db8::2]:1234"} {
		if _, err := PhysicalDial(context.Background(), "tcp", netip.MustParseAddrPort(target), ""); !errors.Is(err, refused) {
			t.Fatal(target, err)
		}
	}
	if called != 2 {
		t.Fatal("skipped VPN protection")
	}
}
