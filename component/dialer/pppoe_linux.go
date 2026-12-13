//go:build linux && !android

package dialer

import (
	"io/fs"
	"os"
	"strconv"
	"strings"
)

func PhysicalPPPoE(name string) bool {
	return singlePPPoEWAN(os.DirFS("/"), name)
}

func singlePPPoEWAN(root fs.FS, name string) bool {
	if !strings.HasPrefix(name, "ppp") {
		return false
	}
	if _, err := strconv.ParseUint(name[3:], 10, 32); err != nil {
		return false
	}
	read := func(path string) string {
		b, err := fs.ReadFile(root, path)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	const netdev = "sys/class/net/"
	devices, err := fs.ReadDir(root, "sys/class/net")
	if err != nil || read(netdev+name+"/type") != "512" {
		return false
	}
	// Linux exposes the carrier but no PPP unit in /proc/net/pppoe. Reject ambiguous bindings.
	for _, dev := range devices {
		if dev.Name() == name {
			continue
		}
		switch read(netdev + dev.Name() + "/type") {
		case "", "512":
			return false
		}
	}
	session := strings.Split(read("proc/net/pppoe"), "\n")
	if len(session) != 2 {
		return false
	}
	row := strings.Fields(session[1])
	if len(row) != 3 {
		return false
	}
	carrier := row[2]
	if !fs.ValidPath(carrier) || strings.Contains(carrier, "/") || virtual(carrier) ||
		read(netdev+carrier+"/type") != "1" || read(netdev+carrier+"/carrier") != "1" {
		return false
	}
	for _, entry := range strings.Split(read("proc/net/route"), "\n") {
		fields := strings.Fields(entry)
		if len(fields) < 8 || fields[0] != name || fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err == nil && flags&1 != 0 && flags&0x200 == 0 {
			return true
		}
	}
	return false
}
