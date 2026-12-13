package config

import (
	"errors"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/mesh"
	"github.com/metacubex/mihomo/component/meshclaims"
	"github.com/metacubex/mihomo/constant"
)

func TestMeshLocalPortIsIndependentOfOrder(t *testing.T) {
	local := RawMeshDevice{ID: "me", Port: 25003}
	a := RawMeshDevice{ID: "one", Port: 25001}
	b := RawMeshDevice{ID: "two", Port: 25002}
	for _, sequence := range [][]RawMeshDevice{{a, b, local}, {a, local, b}, {b, local, a}, {b, a, local}, {local, a, b}, {local, b, a}} {
		p, err := meshPort(&RawMesh{DirectoryID: "me", Devices: sequence})
		if err != nil || p != 25003 {
			t.Fatalf("wrong port %d: %v", p, err)
		}
	}
	if _, err := meshPort(&RawMesh{Devices: []RawMeshDevice{a, b}}); err == nil {
		t.Fatal("ambiguous fallback accepted")
	}
	if _, err := meshPort(&RawMesh{DirectoryID: "me", Devices: []RawMeshDevice{local, {Port: 70000}}}); err == nil {
		t.Fatal("bad peer port accepted")
	}
}

func TestMeshEmptyRosterCanReportAndResolveItsOwnPort(t *testing.T) {
	old := constant.Path.HomeDir()
	constant.SetHomeDir(t.TempDir())
	defer constant.SetHomeDir(old)
	raw := DefaultRawConfig()
	raw.Mesh = &RawMesh{DirectoryURL: "https://hub.test", DirectoryResolved: true}
	session, err := PrepareMesh(raw.Mesh, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	id := mesh.Derive().ID
	if id == "" || len(raw.Proxy) != 0 || len(raw.Listeners) != 0 {
		t.Fatal("bootstrap added ordinary routes")
	}
	raw.Mesh.Devices = []RawMeshDevice{{Name: "one", ID: "one", Port: 23001}, {Name: "two", ID: "two", Port: 23002}, {Name: "My Phone", ID: id, Port: 23003, Domain: "mobile.test"}}
	candidate, err := PrepareMesh(raw.Mesh, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Close()
	if !candidate.HasName("MOBILE.TEST.") || raw.Mesh.DirectoryID != "" || len(raw.Rule) > 0 {
		t.Fatal("candidate mutated normal config")
	}
}

func TestMeshRejectsRecursiveControlAndCustomTransport(t *testing.T) {
	old := constant.Path.HomeDir()
	constant.SetHomeDir(t.TempDir())
	defer constant.SetHomeDir(old)
	for _, m := range []*RawMesh{
		{DirectoryURL: "https://hub.test", Relay: true},
		{DirectoryURL: "https://hub.test", DERP: "auto"},
		{DirectoryURL: "https://hub.test", DialerProxy: "outer"},
		{DirectoryURL: "https://hub.test", DirectoryProxy: "http://127.0.0.1:7890"},
		{DirectoryURL: "https://hub.test", DirectoryProxy: "http://[::1]:7890"},
		{DirectoryURL: "https://hub.test", DirectoryProxy: "outer"},
		{DirectoryURL: "https://hub.test", Devices: []RawMeshDevice{{ID: "a", Domain: "hub.test"}}},
		{DirectoryURL: "https://api.test", DirectoryProxy: "http://hub.test", Devices: []RawMeshDevice{{ID: "a", Domain: "hub.test"}}},
		{DirectoryURL: "https://hub.test", Proxy: map[string]any{"type": "vless", "dialer-proxy": "outer"}},
		{DirectoryURL: "https://hub.test", Listener: map[string]any{"type": "vless", "proxy": "GLOBAL"}},
		{DirectoryURL: "https://hub.test", PeerAuth: "pair-v1", ValidUntil: time.Now().Add(48 * time.Hour).Unix()},
	} {
		if v, e := PrepareMesh(m, nil); e == nil {
			v.Close()
			t.Errorf("unsafe candidate accepted: %v", m)
		}
	}
	raw := DefaultRawConfig()
	raw.MixedPort = 7890
	m := &RawMesh{DirectoryURL: "http://127.0.0.1:7890", DirectoryViaProxy: true}
	if _, err := PrepareMesh(m, MeshBlocked(raw)); !errors.Is(err, meshclaims.ErrRecursive) {
		t.Fatal(err)
	}
}

func TestMeshCannotBeSelectedByNestedProxyGroups(t *testing.T) {
	old := constant.Path.HomeDir()
	constant.SetHomeDir(t.TempDir())
	defer constant.SetHomeDir(old)
	for _, kind := range []string{"select", "fallback", "url-test", "load-balance", "relay"} {
		raw := DefaultRawConfig()
		raw.Mesh = &RawMesh{DirectoryURL: "https://api.test", DirectoryViaProxy: true, Devices: []RawMeshDevice{{ID: "device", Domain: "node.test", Name: "alias"}}}
		raw.ProxyGroup = []map[string]any{
			{"name": "outer", "type": "select", "proxies": []string{"inner"}},
			{"name": "inner", "type": kind, "proxies": []string{"DIRECT", "mesh"}, "url": "http://127.0.0.1:1", "interval": 60},
		}
		session, err := PrepareMesh(raw.Mesh, MeshBlocked(raw))
		if err != nil {
			t.Fatal(err)
		}
		session.Close()
		if _, _, e := parseProxies(raw); e == nil {
			t.Fatal("mesh appeared in nested group", kind)
		}
	}
}
