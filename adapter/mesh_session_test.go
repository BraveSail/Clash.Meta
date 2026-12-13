package adapter

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/mesh"
	"github.com/metacubex/mihomo/component/meshclaims"
	C "github.com/metacubex/mihomo/constant"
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
	keys, e := mesh.LoadOrCreateKeys(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	p := &TailnetPeer{Base: outbound.NewBase(outbound.BaseOption{Name: "mesh", Type: C.TailnetPeer}), directory: &outbound.PeerDirectory{}}
	member := meshclaims.Member{ID: "a", Addr: netip.MustParseAddr("127.0.0.1"), Port: 23100, Credential: keys.UUID, Encryption: keys.Encryption}
	first, err := p.buildInner(member)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	member.Port = 23101
	second, err := p.buildInner(member)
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

func TestStagedClaimsNeverSupplantTheLastGoodOnError(t *testing.T) {
	previous := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	defer C.SetHomeDir(previous)
	defer meshclaims.Publish(nil)
	stage := func(name string) *MeshSession {
		return &MeshSession{view: &meshclaims.View{Names: map[string]string{name: "peer"}, Members: map[string]meshclaims.Member{"peer": {ID: "peer"}}, Until: time.Now().Add(time.Hour)}}
	}
	live, next := stage("old.test"), stage("new.test")
	if err := live.Commit(nil, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := next.Commit(live, false, func() error {
		if meshclaims.Current() != live.view || meshclaims.Owns("new.test") {
			t.Fatal("candidate exposed before commit")
		}
		return errors.New("fault injected")
	}); err == nil {
		t.Fatal("lost storage failure")
	}
	next.Close()
	if meshclaims.Current() != live.view {
		t.Fatal("lost last-good")
	}
	empty := GuardOnly(nil)
	if err := empty.Commit(live, false, nil); err != nil {
		t.Fatal(err)
	}
	if meshclaims.Owns("new.test") {
		t.Fatal("failed candidate was persisted")
	}
	if state, _, _ := meshclaims.Current().Lookup("old.test"); state != meshclaims.Guarded {
		t.Fatal("empty roster leaked name")
	}
	meshclaims.Publish(nil)
	boot := GuardOnly(nil)
	if err := boot.Commit(nil, false, nil); err != nil {
		t.Fatal(err)
	}
	if !meshclaims.Owns("old.test") {
		t.Fatal("offline boot forgot old name")
	}
}
