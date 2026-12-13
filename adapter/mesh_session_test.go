package adapter

import (
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/mesh"
	C "github.com/metacubex/mihomo/constant"
	"sync"
	"testing"
)

func TestMeshSessionOwnsExactlyOneReporterPerIdentity(t *testing.T) {
	s := &MeshSession{}
	defer s.Close()
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.directory(outbound.PeerDirectoryOption{URL: "https://hub.invalid", Token: "test-token", ID: "node", Port: 33223})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if len(s.clients) != 1 {
		t.Fatal("duplicate reporter")
	}
}
func TestMeshDialUsesNewPortAndICMPThroughWrapper(t *testing.T) {
	p := &TailnetPeer{option: TailnetPeerOption{Peer: "a", Name: "test", Proxy: map[string]any{"type": "socks5"}}}
	first, err := p.buildInner(outbound.Endpoint{PeerAnswer: mesh.PeerAnswer{Addr: "127.0.0.1", Port: 23100}})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := p.buildInner(outbound.Endpoint{PeerAnswer: mesh.PeerAnswer{Addr: "127.0.0.1", Port: 23101}})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if first.Addr() != "127.0.0.1:23100" || second.Addr() != "127.0.0.1:23101" {
		t.Fatal("wrong endpoint")
	}
	wrapped := outbound.NewAutoCloseProxyAdapter(p)
	if _, ok := C.ICMPRedirectOf(wrapped); !ok {
		t.Fatal("ICMP route lost")
	}
	if _, ok := C.ICMPCarrierOf(wrapped); !ok {
		t.Fatal("ICMP reply lost")
	}
	if m := peerServiceMetadata(&C.Metadata{Host: "phone.test", DstPort: 53}); m.DstPort != 53 || !m.DstIP.IsLoopback() {
		t.Fatal("wrong service target")
	}
}
