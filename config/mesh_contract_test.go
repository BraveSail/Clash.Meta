package config

import (
	"github.com/metacubex/mihomo/constant"
	"testing"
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
	if err := expandMesh(raw); err != nil {
		t.Fatal(err)
	}
	id := raw.Mesh.DirectoryID
	if id == "" || len(raw.Proxy) != 1 || raw.Proxy[0]["directory-id"] != id {
		t.Fatal("no bootstrap reporter")
	}
	raw = DefaultRawConfig()
	raw.Mesh = &RawMesh{DirectoryURL: "https://hub.test", DirectoryResolved: true, Devices: []RawMeshDevice{
		{Name: "one", ID: "one", Port: 23001}, {Name: "two", ID: "two", Port: 23002}, {Name: "My Phone", ID: id, Port: 23003, Domain: "mobile.test"}}}
	if err := expandMesh(raw); err != nil {
		t.Fatal(err)
	}
	if raw.Listeners[0]["port"] != 23003 || raw.Mesh.DirectoryID != id || raw.Proxy[2]["name"] != id {
		t.Fatal("lost local identity or unsafe name fallback")
	}
}
