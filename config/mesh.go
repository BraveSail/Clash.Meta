package config

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/common/yaml"
	"github.com/metacubex/mihomo/component/dialer"
	meshident "github.com/metacubex/mihomo/component/mesh"
	"github.com/metacubex/mihomo/component/meshclaims"
)

const meshDefaultPort = 23333

var discoverMeshNodes = outbound.FetchDirectoryNodes
var meshDeviceNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,63}$`)
var meshDomainPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

type RawMeshDevice struct {
	AddrUntil  int64  `yaml:"addr-until,omitempty" json:"addr-until,omitempty"`
	Addr       string `yaml:"addr,omitempty" json:"addr,omitempty"`
	Encryption string `yaml:"encryption,omitempty" json:"encryption,omitempty"`
	Name       string `yaml:"name" json:"name"`
	ID         string `yaml:"id,omitempty" json:"id,omitempty"`
	Domain     string `yaml:"domain,omitempty" json:"domain,omitempty"`
	UUID       string `yaml:"uuid,omitempty" json:"uuid,omitempty"`
	Port       int    `yaml:"port,omitempty" json:"port,omitempty"`
}

type RawMesh struct {
	Relay             any             `yaml:"relay,omitempty" json:"relay,omitempty"`
	DERP              any             `yaml:"derp,omitempty" json:"derp,omitempty"`
	DialerProxy       any             `yaml:"dialer-proxy,omitempty" json:"dialer-proxy,omitempty"`
	PeerAuth          string          `yaml:"peer-auth,omitempty" json:"peer-auth,omitempty"`
	ValidUntil        int64           `yaml:"valid-until,omitempty" json:"valid-until,omitempty"`
	DirectoryURL      string          `yaml:"directory-url,omitempty" json:"directory-url,omitempty"`
	DirectoryToken    string          `yaml:"directory-token,omitempty" json:"directory-token,omitempty"`
	DirectoryID       string          `yaml:"directory-id,omitempty" json:"directory-id,omitempty"`
	DeviceName        string          `yaml:"device-name,omitempty" json:"device-name,omitempty"`
	DeviceOS          string          `yaml:"device-os,omitempty" json:"device-os,omitempty"`
	Heartbeat         int             `yaml:"heartbeat,omitempty" json:"heartbeat,omitempty"`
	Proxy             map[string]any  `yaml:"proxy,omitempty" json:"proxy,omitempty"`
	Listener          map[string]any  `yaml:"listener,omitempty" json:"listener,omitempty"`
	Devices           []RawMeshDevice `yaml:"devices" json:"devices"`
	DirectoryResolved bool            `yaml:"directory-resolved,omitempty" json:"directory-resolved,omitempty"`
	DirectoryProxy    string          `yaml:"directory-proxy,omitempty" json:"directory-proxy,omitempty"`
	DirectoryViaProxy bool            `yaml:"directory-via-proxy,omitempty" json:"directory-via-proxy,omitempty"`
}

func meshDiscoveryConfigured(mesh *RawMesh) bool {
	return len(mesh.Devices) == 0 && mesh.DirectoryURL != "" && mesh.DirectoryToken != ""
}

func PrepareMesh(block *RawMesh, blocked map[uint16]bool) (*adapter.MeshSession, error) {
	if block == nil {
		return adapter.GuardOnly(blocked), nil
	}
	m := *block
	if m.Relay != nil || m.DERP != nil || m.DialerProxy != nil {
		return nil, errors.New("mesh: relay and proxy paths are forbidden")
	}
	if m.DirectoryURL == "" && len(m.Devices) == 0 && m.PeerAuth == "" && len(m.Proxy) == 0 && len(m.Listener) == 0 {
		return adapter.GuardOnly(blocked), nil
	}
	if m.DirectoryURL == "" {
		return nil, errors.New("mesh: directory-url required")
	}
	if m.PeerAuth != "" && m.PeerAuth != "pair-v1" {
		return nil, errors.New("mesh: unsupported peer authentication")
	}
	for field, value := range m.Proxy {
		if field == "type" && value == "vless" || field == "udp" && value == true {
			continue
		}
		return nil, fmt.Errorf("mesh: proxy.%s is not part of the direct VLESS transport", field)
	}
	bind := ""
	for field, value := range m.Listener {
		switch field {
		case "type":
			if value == "vless" {
				continue
			}
		case "name":
			if value == "mesh-in" {
				continue
			}
		case "listen":
			ip, e := netip.ParseAddr(fmt.Sprint(value))
			if e == nil && ip.Zone() == "" && !ip.IsMulticast() {
				bind = ip.String()
				continue
			}
		}
		return nil, fmt.Errorf("mesh: unsupported listener setting %s", field)
	}
	ident := meshident.Derive()
	if m.DirectoryID == "" {
		m.DirectoryID = ident.ID
	}
	if m.DeviceName == "" {
		m.DeviceName = ident.Name
	}
	if m.DeviceOS == "" {
		m.DeviceOS = ident.OS
	}
	if !meshDeviceNamePattern.MatchString(m.DirectoryID) {
		return nil, errors.New("mesh: invalid directory id")
	}
	port, err := meshPort(&m)
	if err != nil {
		return nil, err
	}
	keys, err := meshident.LoadOrCreateKeys("")
	if err != nil {
		return nil, err
	}
	if blocked == nil {
		blocked = map[uint16]bool{}
	}
	if blocked[uint16(port)] {
		return nil, errors.New("mesh: listener conflicts with local proxy port")
	}
	blocked[uint16(port)] = true
	v := &meshclaims.View{Bind: bind, Self: m.DirectoryID, Scope: m.DirectoryURL + "\x00" + m.DirectoryID + "\x00" + keys.Encryption, Blocked: blocked,
		Names: map[string]string{}, Members: map[string]meshclaims.Member{}, Users: map[[16]byte]string{}}
	if m.PeerAuth == "pair-v1" {
		if m.DirectoryToken != "" || m.ValidUntil <= 0 || time.Unix(m.ValidUntil, 0).After(time.Now().Add(25*time.Hour)) {
			return nil, errors.New("mesh: invalid authorization lease")
		}
		v.Until = time.Unix(m.ValidUntil, 0)
		v.Revoked = m.ValidUntil == 1
	}
	publicKeys := map[string]bool{}
	for _, d := range m.Devices {
		if !meshDeviceNamePattern.MatchString(d.ID) {
			return nil, errors.New("mesh: invalid peer id")
		}
		if _, exists := v.Members[d.ID]; exists {
			return nil, fmt.Errorf("mesh: duplicate peer %q", d.ID)
		}
		if d.Domain != "" {
			name := meshclaims.Name(d.Domain)
			if !meshDomainPattern.MatchString(name) || net.ParseIP(name) != nil || len(name) > 253 || v.Names[name] != "" {
				return nil, fmt.Errorf("mesh: invalid or duplicate name %q", name)
			}
			v.Names[name] = d.ID
		}
		peer := meshclaims.Member{ID: d.ID, Port: d.Port, UUID: d.UUID, Encryption: d.Encryption}
		if d.Addr != "" {
			ip, e := netip.ParseAddr(d.Addr)
			if e != nil || !ip.Unmap().IsGlobalUnicast() || ip.Zone() != "" {
				return nil, fmt.Errorf("mesh: invalid endpoint for %s", d.ID)
			}
			peer.Addr = ip.Unmap()
			peer.AddressUntil = time.Unix(d.AddrUntil, 0)
			if d.AddrUntil == 0 || peer.AddressUntil.After(v.Until) {
				peer.AddressUntil = v.Until
			}
		}
		if m.PeerAuth != "" {
			if d.UUID == "" || d.Port == 0 || d.Encryption == "" || publicKeys[d.Encryption] {
				return nil, errors.New("mesh: incomplete or duplicated transport identity")
			}
			publicKeys[d.Encryption] = true
			if d.ID == m.DirectoryID {
				if d.UUID != keys.UUID || d.Encryption != keys.Encryption {
					return nil, errors.New("mesh: local transport key mismatch")
				}
			} else {
				inbound, e := meshident.PairUUID(keys.Decryption, d.Encryption, d.ID, m.DirectoryID)
				if e != nil {
					return nil, fmt.Errorf("mesh: peer %s: %w", d.ID, e)
				}
				outboundID, e := meshident.PairUUID(keys.Decryption, d.Encryption, m.DirectoryID, d.ID)
				if e != nil {
					return nil, e
				}
				v.Users[inbound] = d.ID
				peer.Credential = outboundID.String()
			}
		}
		v.Members[d.ID] = peer
	}
	if _, ok := v.Members[v.Self]; !ok {
		v.Until = time.Time{}
	}
	for _, raw := range []string{m.DirectoryURL, m.DirectoryProxy} {
		if raw == "" {
			continue
		}
		u, e := url.Parse(raw)
		if e != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, errors.New("mesh: invalid control origin")
		}
		if _, ok := v.Names[meshclaims.Name(u.Hostname())]; ok {
			return nil, meshclaims.ErrRecursive
		}
		if raw == m.DirectoryProxy {
			if err := dialer.ValidateControlProxy(u); err != nil {
				return nil, err
			}
		} else {
			v.ControlHost = meshclaims.Name(u.Hostname())
			v.ControlPort = 443
			if u.Scheme == "http" {
				v.ControlPort = 80
			}
			if u.Port() != "" {
				p, e := strconv.ParseUint(u.Port(), 10, 16)
				if e != nil || p == 0 {
					return nil, errors.New("mesh: invalid control port")
				}
				v.ControlPort = uint16(p)
			}
			if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				return nil, errors.New("mesh: invalid directory origin")
			}
			if ip, e := netip.ParseAddr(u.Hostname()); e == nil && ip.IsLoopback() {
				if blocked[v.ControlPort] {
					return nil, meshclaims.ErrRecursive
				}
			}
		}
	}
	return adapter.PrepareMesh(v, keys.Decryption, outbound.PeerDirectoryOption{Name: "mesh directory", ID: m.DirectoryID, URL: m.DirectoryURL,
		UUID: keys.UUID, Encryption: keys.Encryption, Port: port, Heartbeat: m.Heartbeat, ViaProxy: m.DirectoryProxy, Hostname: m.DeviceName, OS: m.DeviceOS})
}

func MeshBlocked(raw *RawConfig) map[uint16]bool {
	ports := map[uint16]bool{}
	for _, p := range []int{raw.Port, raw.SocksPort, raw.MixedPort, raw.RedirPort, raw.TProxyPort} {
		if p > 0 && p <= 65535 {
			ports[uint16(p)] = true
		}
	}
	for _, l := range raw.Listeners {
		values, err := utils.NewUnsignedRanges[uint16](fmt.Sprint(l["port"]))
		if err == nil {
			values.Range(func(port uint16) bool { ports[port] = true; return true })
		}
	}
	reserved := []string{raw.ExternalController, raw.ExternalControllerTLS, raw.DNS.Listen, raw.TuicServer.Listen}
	for _, forward := range raw.Tunnels {
		reserved = append(reserved, forward.Address)
	}
	for _, s := range []string{raw.ShadowSocksConfig, raw.VmessConfig} {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			reserved = append(reserved, u.Host)
		}
	}
	for _, addr := range reserved {
		_, port, err := net.SplitHostPort(addr)
		if err == nil {
			if p, e := strconv.ParseUint(port, 10, 16); e == nil {
				ports[uint16(p)] = true
			}
		}
	}
	return ports
}

func meshPort(mesh *RawMesh) (int, error) {
	if _, ok := mesh.Listener["port"]; ok {
		return 0, errors.New("mesh: put the port on the device entries, not on the listener")
	}
	own, fallback, conflict := 0, 0, false
	for index, device := range mesh.Devices {
		if device.Port == 0 {
			continue
		}
		if device.Port < 1 || device.Port > 65535 {
			return 0, fmt.Errorf("mesh device %d: invalid port %d", index, device.Port)
		}
		if mesh.DirectoryID != "" && device.ID == mesh.DirectoryID {
			own = device.Port
		}
		if fallback != 0 && fallback != device.Port {
			conflict = true
		}
		fallback = device.Port
	}
	if own != 0 {
		return own, nil
	}
	if mesh.PeerAuth != "" {
		return meshDefaultPort, nil
	}
	if conflict {
		return 0, errors.New("mesh: differing ports require a matching directory-id")
	}
	if fallback == 0 {
		fallback = meshDefaultPort
	}
	return fallback, nil
}

func ProfileWithoutMesh(data []byte) ([32]byte, error) {
	var fields map[string]any
	if err := yaml.Unmarshal(data, &fields); err != nil {
		return [32]byte{}, err
	}
	delete(fields, "mesh")
	raw, err := yaml.Marshal(fields)
	return sha256.Sum256(raw), err
}
