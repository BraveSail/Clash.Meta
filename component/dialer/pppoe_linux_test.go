//go:build linux && !android

package dialer

import (
	"testing"
	"testing/fstest"
)

func TestMeshPPPoERequiresUnambiguousLiveWAN(t *testing.T) {
	const session = "0001 00:00:00:00:00:01 eth0.41"
	const route = "ppp0 00000000 00000000 0003 0 0 0 00000000"
	const header = "Id Address Device\n"
	const dev = "sys/class/net/"
	for _, tc := range []struct {
		name, path, value string
		want              bool
	}{
		{"active", "", "", true},
		{"no session", "proc/net/pppoe", header, false},
		{"multiple sessions", "proc/net/pppoe", header + session + "\n" + session, false},
		{"other PPP", dev + "ppp1/type", "512", false},
		{"renamed tunnel", dev + "vpn0/type", "512", false},
		{"no default", "proc/net/route", "eth0 00000000 00000000 0003 0 0 0 00000000", false},
		{"route down", "proc/net/route", "ppp0 00000000 00000000 0000 0 0 0 00000000", false},
		{"carrier lost", dev + "eth0.41/carrier", "0", false},
		{"fake PPP", dev + "ppp0/type", "65534", false},
		{"not Ethernet", dev + "eth0.41/type", "65534", false},
		{"loopback carrier", "proc/net/pppoe", header + "0001 00:00:00:00:00:01 lo", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := fstest.MapFS{}
			add := func(path, val string) { m[path] = &fstest.MapFile{Data: []byte(val + "\n")} }
			add("proc/net/pppoe", header+session)
			add("proc/net/route", route)
			add(dev+"ppp0/type", "512")
			add(dev+"eth0.41/type", "1")
			add(dev+"eth0.41/carrier", "1")
			if tc.path != "" {
				add(tc.path, tc.value)
			}
			if got := singlePPPoEWAN(m, "ppp0"); got != tc.want {
				t.Fatalf("PPP selection = %v", got)
			}
			if singlePPPoEWAN(m, "tun0") || singlePPPoEWAN(m, "ppp99") {
				t.Fatal("unrelated interface admitted")
			}
		})
	}
}
