package adapter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/mesh"
	"github.com/metacubex/mihomo/component/meshclaims"
	C "github.com/metacubex/mihomo/constant"
)

func testKeys(t *testing.T) mesh.DeviceKeys {
	t.Helper()
	k, e := mesh.LoadOrCreateKeys(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	return k
}

func echoServices(t *testing.T) (uint16, uint16) {
	t.Helper()
	tcp, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { tcp.Close() })
	go func() {
		for {
			c, e := tcp.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(8 * time.Second))
				_, _ = c.Write([]byte("SSH-2.0\r\n"))
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	udp, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { udp.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, e := udp.ReadFrom(b)
			if e != nil {
				return
			}
			_, _ = udp.WriteTo(b[:n], a)
		}
	}()
	return uint16(tcp.Addr().(*net.TCPAddr).Port), uint16(udp.LocalAddr().(*net.UDPAddr).Port)
}

func testPair(t *testing.T) (*TailnetPeer, *meshclaims.View, *atomic.Int32) {
	t.Helper()
	a, b := testKeys(t), testKeys(t)
	credential, e := mesh.PairUUID(a.Decryption, b.Encryption, "a", "b")
	if e != nil {
		t.Fatal(e)
	}
	check, e := mesh.PairUUID(b.Decryption, a.Encryption, "a", "b")
	if e != nil || check != credential {
		t.Fatal("broken key agreement", e)
	}
	listener, e := listenMesh("127.0.0.1:0", b.Decryption)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { meshclaims.Publish(nil); listener.close() })
	ep := listener.listener.Addr().(*net.TCPAddr).AddrPort()
	v := &meshclaims.View{Self: "a", Scope: "pair", Names: map[string]string{"b.test": "b", "a.test": "a"},
		Users: map[[16]byte]string{check: "a"}, Blocked: map[uint16]bool{ep.Port(): true}, Until: time.Now().Add(time.Hour),
		Members: map[string]meshclaims.Member{
			"a": {ID: "a", UUID: a.UUID, Encryption: a.Encryption},
			"b": {ID: "b", UUID: b.UUID, Credential: credential.String(), Encryption: b.Encryption, Addr: ep.Addr(), Port: int(ep.Port())},
		}}
	calls := &atomic.Int32{}
	p := &TailnetPeer{Base: outbound.NewBase(outbound.BaseOption{Type: C.TailnetPeer, Name: "mesh", UDP: true}), view: v,
		dialPeer: func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			if a != ep {
				return nil, fmt.Errorf("unexpected endpoint: %s", a)
			}
			calls.Add(1)
			return (&net.Dialer{}).DialContext(ctx, "tcp4", a.String())
		}}
	v.Route = NewProxy(p)
	meshclaims.Publish(v)
	listener.view.Store(v)
	return p, v, calls
}

func openGreeting(ctx context.Context, p *TailnetPeer, m *C.Metadata) (C.Conn, error) {
	c, e := p.DialContext(ctx, m)
	if e != nil {
		return nil, e
	}
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	if m.Host != "a.test" {
		if _, e = c.Write(nil); e != nil {
			c.Close()
			return nil, e
		}
	}
	b := make([]byte, 9)
	if _, e = io.ReadFull(c, b); e != nil || string(b) != "SSH-2.0\r\n" {
		c.Close()
		return nil, fmt.Errorf("greeting %q: %w", b, e)
	}
	return c, nil
}

func TestMeshEncryptedP2PAndLocalTCPUDP(t *testing.T) {
	tcp, udp := echoServices(t)
	p, _, calls := testPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, host := range []string{"b.test", "a.test"} {
		c, e := openGreeting(ctx, p, &C.Metadata{Host: host, DstPort: tcp, NetWork: C.TCP})
		if e != nil {
			t.Fatal(host, e)
		}
		c.Close()
		pc, e := p.ListenPacketContext(ctx, &C.Metadata{Host: host, DstPort: udp, NetWork: C.UDP})
		if e != nil {
			t.Fatal(e)
		}
		_ = pc.SetDeadline(time.Now().Add(3 * time.Second))
		target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(udp)}
		if _, e = pc.WriteTo([]byte(host), target); e != nil {
			t.Fatal(host, e)
		}
		b := make([]byte, 100)
		n, _, e := pc.ReadFrom(b)
		if e != nil || string(b[:n]) != host {
			t.Fatalf("%s UDP echo %q: %v", host, b[:n], e)
		}
		target.Port++
		if _, e = pc.WriteTo(b, target); !errors.Is(e, meshclaims.ErrRecursive) {
			t.Fatal("accepted second UDP target", e)
		}
		pc.Close()
	}
	if calls.Load() != 2 {
		t.Fatal("wrong number of physical connections", calls.Load())
	}
}

func TestMeshLiveConnectionSurvivesReloadButNotRevocation(t *testing.T) {
	port, _ := echoServices(t)
	p, v, _ := testPair(t)
	m := &C.Metadata{Host: "b.test", NetWork: C.TCP, DstPort: port}
	c, err := openGreeting(context.Background(), p, m)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	next := *v
	next.Names = map[string]string{"old.test": "", "new.test": "b"}
	next.Members = map[string]meshclaims.Member{"a": v.Members["a"], "b": v.Members["b"]}
	b := next.Members["b"]
	b.Port++
	next.Members["b"] = b
	meshclaims.Publish(&next)
	if _, err = p.DialContext(context.Background(), m); !errors.Is(err, meshclaims.ErrWithdrawn) {
		t.Fatal("retired view opened new connection", err)
	}
	if _, err = c.Write([]byte("RDP")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 3)
	if _, err = io.ReadFull(c, reply); err != nil || string(reply) != "RDP" {
		t.Fatal("interrupted on rename", err)
	}
	revoked := next
	revoked.Members = map[string]meshclaims.Member{"a": v.Members["a"]}
	meshclaims.Publish(&revoked)
	if _, err = c.Read(reply); err == nil {
		t.Fatal("revocation did not terminate flow")
	}
}

func TestMeshConcurrentNoFallbackWhenPeerFails(t *testing.T) {
	tcp, _ := echoServices(t)
	p, _, calls := testPair(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, e := openGreeting(context.Background(), p, &C.Metadata{Host: "b.test", NetWork: C.TCP, DstPort: tcp})
			if e != nil {
				t.Error(e)
				return
			}
			c.Close()
		}()
	}
	wg.Wait()
	if calls.Load() != 8 {
		t.Fatal(calls.Load())
	}
	denied := 0
	p.dialPeer = func(context.Context, netip.AddrPort) (net.Conn, error) {
		denied++
		return nil, errors.New("underlay down")
	}
	for _, network := range []C.NetWork{C.TCP, C.UDP} {
		m := &C.Metadata{Host: "b.test", NetWork: network, DstPort: tcp}
		var e error
		if network == C.TCP {
			_, e = p.DialContext(context.Background(), m)
		} else {
			_, e = p.ListenPacketContext(context.Background(), m)
		}
		if !errors.Is(e, meshclaims.ErrUnreachable) {
			t.Fatal("missing direct error", e)
		}
	}
	if denied != 2 {
		t.Fatal("fallback attempted")
	}
}

func TestMeshInboundRejectsWrongSourceAndNonLocalDestination(t *testing.T) {
	tcp, _ := echoServices(t)
	p, v, _ := testPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, kind := range []string{"credential", "hostname", "nonlocal", "proxyport"} {
		m := v.Members["b"]
		dst := peerServiceMetadata(&C.Metadata{NetWork: C.TCP, DstPort: tcp})
		switch kind {
		case "credential":
			m.Credential = m.UUID
		case "hostname":
			dst.Host = "a.test"
			dst.DstIP = netip.Addr{}
		case "nonlocal":
			dst.DstIP = netip.MustParseAddr("192.0.2.21")
		case "proxyport":
			dst.DstPort = uint16(m.Port)
		}
		inner, e := p.buildInner(m)
		if e != nil {
			t.Fatal(e)
		}
		c, e := inner.DialContext(ctx, dst)
		if e != nil {
			t.Fatal(e)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write(nil)
		var b [1]byte
		if _, e = c.Read(b[:]); e == nil {
			t.Fatal("inbound admitted " + kind)
		}
		if ne, ok := e.(net.Error); ok && ne.Timeout() {
			t.Fatal("inbound hung " + kind)
		}
		c.Close()
		inner.Close()
	}
}

func TestMeshICMPAndSelfFailure(t *testing.T) {
	p, v, calls := testPair(t)
	ctx := context.Background()
	for _, host := range []string{"a.test", "b.test"} {
		dst, e := p.ICMPDestination(ctx, &C.Metadata{Host: host, DstIP: netip.MustParseAddr("198.18.1.1")})
		if e != nil || (host == "a.test" && dst.IsValid()) || (host == "b.test" && dst != v.Members["b"].Addr) {
			t.Fatal(host, dst, e)
		}
	}
	for _, tc := range []struct {
		ip             string
		request, reply byte
	}{
		{"198.18.0.1", 8, 0}, {"2001:db8::1", 128, 129},
	} {
		frame := []byte{tc.request, 0, 0, 0, 0x43, 0x44, 0, 9, 0x71, 0x72}
		m := &C.Metadata{Host: "a.test", DstIP: netip.MustParseAddr(tc.ip)}
		response, err := p.ExchangeICMP(ctx, m, frame)
		if err != nil || len(response) != len(frame) || response[0] != tc.reply || !bytes.Equal(response[4:], frame[4:]) {
			t.Fatal("invalid local echo", err)
		}
		m.Host = "b.test"
		if _, err = p.ExchangeICMP(ctx, m, frame); err == nil {
			t.Fatal("answered for another device")
		}
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	n, _ := strconv.Atoi(port)
	l.Close()
	if _, e = p.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "a.test", DstPort: uint16(n)}); !errors.Is(e, meshclaims.ErrUnreachable) || calls.Load() != 0 {
		t.Fatal("self fallback", e)
	}
}

func TestMeshTwoPeersWithDistinctKeysAndPorts(t *testing.T) {
	tcp, _ := echoServices(t)
	client := testKeys(t)
	v := &meshclaims.View{Scope: "multipeer", Self: "a", Until: time.Now().Add(time.Minute), Names: map[string]string{}, Members: map[string]meshclaims.Member{"a": {ID: "a", UUID: client.UUID, Encryption: client.Encryption}}, Users: map[[16]byte]string{}}
	endpoints := map[netip.AddrPort]*atomic.Int32{}
	for _, id := range []string{"b", "c"} {
		server := testKeys(t)
		in, e := listenMesh("127.0.0.1:0", server.Decryption)
		if e != nil {
			t.Fatal(e)
		}
		defer in.close()
		ep := in.listener.Addr().(*net.TCPAddr).AddrPort()
		endpoints[ep] = &atomic.Int32{}
		key, e := mesh.PairUUID(client.Decryption, server.Encryption, "a", id)
		if e != nil {
			t.Fatal(e)
		}
		v.Users[key] = "a"
		v.Members[id] = meshclaims.Member{ID: id, UUID: server.UUID, Encryption: server.Encryption, Credential: key.String(), Addr: ep.Addr(), Port: int(ep.Port())}
		v.Names[id+".test"] = id
		in.view.Store(v)
	}
	p := &TailnetPeer{Base: outbound.NewBase(outbound.BaseOption{Type: C.TailnetPeer, Name: "mesh"}), view: v, dialPeer: func(ctx context.Context, ep netip.AddrPort) (net.Conn, error) {
		count := endpoints[ep]
		if count == nil {
			return nil, meshclaims.ErrRecursive
		}
		count.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "tcp", ep.String())
	}}
	v.Route = NewProxy(p)
	meshclaims.Publish(v)
	defer meshclaims.Publish(nil)
	var group sync.WaitGroup
	for _, host := range []string{"b.test", "c.test", "b.test", "c.test"} {
		group.Add(1)
		go func(host string) {
			defer group.Done()
			c, e := openGreeting(context.Background(), p, &C.Metadata{Host: host, DstPort: tcp, NetWork: C.TCP})
			if e != nil {
				t.Error(e)
				return
			}
			c.Close()
		}(host)
	}
	group.Wait()
	for _, n := range endpoints {
		if n.Load() != 2 {
			t.Fatal("peer selection changed", n.Load())
		}
	}
}
