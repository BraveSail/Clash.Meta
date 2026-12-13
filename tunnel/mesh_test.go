package tunnel

import (
	"errors"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/meshclaims"
	C "github.com/metacubex/mihomo/constant"
)

type testMeshRoute struct{ C.Proxy }

func TestMeshPrecedesModesAndSpecialProxy(t *testing.T) {
	old := Mode()
	defer SetMode(old)
	expected := &testMeshRoute{}
	v := &meshclaims.View{Names: map[string]string{"node.test": "n", "gone.test": ""}, Members: map[string]meshclaims.Member{"n": {ID: "n"}}, Until: time.Now().Add(time.Hour), Route: expected}
	meshclaims.Publish(v)
	defer meshclaims.Publish(nil)
	for _, mode := range []TunnelMode{Global, Rule, Direct} {
		SetMode(mode)
		for _, n := range []C.NetWork{C.TCP, C.UDP} {
			m := &C.Metadata{NetWork: n, Host: "NODE.test.", SniffHost: "external.test"}
			p, rule, e := resolveMetadata(m)
			if e != nil || p != expected || rule != nil || m.Host != "node.test" || m.SniffHost != "" {
				t.Fatal(mode, n, p, e)
			}
			if p, e := MatchProxy(m); e != nil || p != expected {
				t.Fatal("echo bypass", e)
			}
			m.Host = "external.test"
			m.SniffHost = "node.test"
			if p, _, e = resolveMetadata(m); e != nil || p != expected {
				t.Fatal("missed sniffed mesh name", e)
			}
			m.Host = "gone.test"
			if p, _, e = resolveMetadata(m); p != nil || !errors.Is(e, meshclaims.ErrWithdrawn) {
				t.Fatal("guard bypass", e)
			}
			m.Host = "node.test"
			m.SpecialProxy = "outer"
			if p, _, e = resolveMetadata(m); p != nil || !errors.Is(e, meshclaims.ErrRecursive) {
				t.Fatal("group bypass", e)
			}
			m.SpecialProxy = ""
			m.Type = C.INNER
			if p, _, e = resolveMetadata(m); p != nil || !errors.Is(e, meshclaims.ErrRecursive) {
				t.Fatal("inner bypass", e)
			}
		}
	}
}
