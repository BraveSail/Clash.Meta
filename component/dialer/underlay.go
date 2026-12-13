package dialer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/metacubex/mihomo/component/meshclaims"
	"github.com/metacubex/mihomo/component/resolver"
)

var MeshSocketHook func(string, string, syscall.RawConn) error

func virtual(name string) bool {
	name = strings.ToLower(name)
	for _, p := range []string{"tun", "utun", "tap", "wg", "ppp", "ipsec", "tailscale", "wintun", "flclash", "mihomo", "clash", "singbox", "zerotier", "easytier"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func physicalInterface(dst netip.Addr, hint string) (string, error) {
	if finder := DefaultInterfaceFinder.Load(); finder != nil {
		if name := finder.FindInterfaceName(dst); name != "" {
			hint = name
		}
	}
	if hint == "" {
		probe, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, 53)))
		if err != nil {
			return "", err
		}
		local := probe.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
		_ = probe.Close()
		list, err := net.Interfaces()
		if err != nil {
			return "", err
		}
		for _, i := range list {
			addrs, _ := i.Addrs()
			for _, a := range addrs {
				if p, e := netip.ParsePrefix(a.String()); e == nil && p.Addr().Unmap() == local {
					hint = i.Name
					break
				}
			}
			if hint != "" {
				break
			}
		}
	}
	hint = platformRoute(hint)
	if hint == "" || (virtual(hint) && !PhysicalPPPoE(hint)) {
		return "", fmt.Errorf("mesh: no physical route via %q", hint)
	}
	return hint, nil
}

var benchmarkNet = netip.MustParsePrefix("198.18.0.0/15")

func PhysicalDial(ctx context.Context, network string, ep netip.AddrPort, hint string) (net.Conn, error) {
	ip := ep.Addr().Unmap()
	if !ip.IsGlobalUnicast() || benchmarkNet.Contains(ip) || resolver.IsFakeIP(ip) || ep.Port() == 0 || ip.Zone() != "" {
		return nil, errors.New("mesh: invalid physical endpoint")
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	if MeshSocketHook != nil {
		d.Control = MeshSocketHook
	} else if runtime.GOOS == "android" {
		return nil, errors.New("mesh: VPN Protect unavailable")
	} else {
		name, err := physicalInterface(ip, hint)
		if err != nil {
			return nil, err
		}
		if err = bindIfaceToDialer(name, &d, network, ip); err != nil {
			return nil, err
		}
		if mark := int(DefaultRoutingMark.Load()); mark != 0 {
			bindMarkToDialer(mark, &d, network, ip)
		}
	}
	return d.DialContext(ctx, network, netip.AddrPortFrom(ip, ep.Port()).String())
}

func IsLocalAddress(ip netip.Addr) bool {
	if !ip.Unmap().IsGlobalUnicast() || benchmarkNet.Contains(ip.Unmap()) || resolver.IsFakeIP(ip.Unmap()) {
		return true
	}
	list, _ := net.InterfaceAddrs()
	for _, a := range list {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap() == ip.Unmap() {
			return true
		}
	}
	return false
}

func ValidateControlProxy(u *url.URL) error {
	if u == nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return meshclaims.ErrRecursive
	}
	host := meshclaims.Name(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return meshclaims.ErrRecursive
	}
	if ip, e := netip.ParseAddr(host); e == nil && IsLocalAddress(ip) {
		return meshclaims.ErrRecursive
	}
	return meshclaims.CheckControl(host)
}

var meshDNS atomic.Pointer[[]netip.AddrPort]
var bootstrapDNS atomic.Pointer[[]netip.AddrPort]

func SetMeshDNS(raw []string)      { meshDNS.Store(meshServers(raw)) }
func SetBootstrapDNS(raw []string) { bootstrapDNS.Store(meshServers(raw)) }
func meshServers(raw []string) *[]netip.AddrPort {
	servers := []netip.AddrPort{}
	for _, s := range raw {
		ep, e := netip.ParseAddrPort(s)
		if e != nil {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				continue
			}
			ep = netip.AddrPortFrom(ip, 53)
		}
		if ep.Addr().IsGlobalUnicast() && !resolver.IsFakeIP(ep.Addr()) {
			servers = append(servers, ep)
		}
	}
	return &servers
}

func controlDNS(ctx context.Context, network, addr string) (net.Conn, error) {
	servers := meshDNS.Load()
	server, parseErr := netip.ParseAddrPort(addr)
	if (servers == nil || len(*servers) == 0) && (parseErr != nil || IsLocalAddress(server.Addr())) {
		servers = bootstrapDNS.Load()
	}
	if servers != nil && len(*servers) > 0 {
		var err error
		for _, ep := range *servers {
			var c net.Conn
			c, err = PhysicalDial(ctx, network, ep, "")
			if err == nil {
				return c, nil
			}
		}
		return nil, err
	}
	if parseErr != nil {
		return nil, parseErr
	}
	return PhysicalDial(ctx, network, server, "")
}

func ControlDial(ctx context.Context, network, address string) (net.Conn, error) {
	return controlDial(ctx, network, address, false)
}

func ControlProxyDial(ctx context.Context, network, address string) (net.Conn, error) {
	return controlDial(ctx, network, address, true)
}

func controlDial(ctx context.Context, network, address string, proxy bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if err = meshclaims.CheckControl(host); err != nil {
		return nil, err
	}
	if ip, e := netip.ParseAddr(host); e == nil && ip.Unmap().IsLoopback() && !proxy {
		n, e := strconv.ParseUint(port, 10, 16)
		if v := meshclaims.Current(); e != nil || v.Blocks(uint16(n)) {
			return nil, meshclaims.ErrRecursive
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	r := net.Resolver{PreferGo: true, Dial: controlDNS}
	ips, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var last error = meshclaims.ErrUnreachable
	for _, ip := range ips {
		if IsLocalAddress(ip) || meshclaims.Owns(host) {
			last = meshclaims.ErrRecursive
			continue
		}
		ep, e := netip.ParseAddrPort(net.JoinHostPort(ip.String(), port))
		if e != nil {
			return nil, e
		}
		c, e := PhysicalDial(ctx, network, ep, "")
		if e == nil {
			return c, nil
		}
		last = e
	}
	return nil, last
}

func MeshICMPControl(ip netip.Addr) func(string, string, syscall.RawConn) error {
	return func(network, address string, raw syscall.RawConn) error {
		if IsLocalAddress(ip) {
			return meshclaims.ErrRecursive
		}
		if MeshSocketHook != nil {
			return MeshSocketHook(network, address, raw)
		}
		if runtime.GOOS == "android" {
			return errors.New("mesh: VPN Protect unavailable")
		}
		name, err := physicalInterface(ip, "")
		if err != nil {
			return err
		}
		d := &net.Dialer{}
		if err = bindIfaceToDialer(name, d, network, ip); err != nil {
			return err
		}
		if mark := int(DefaultRoutingMark.Load()); mark != 0 {
			bindMarkToDialer(mark, d, network, ip)
		}
		if d.ControlContext != nil {
			return d.ControlContext(context.Background(), network, address, raw)
		}
		if d.Control != nil {
			return d.Control(network, address, raw)
		}
		return errors.New("mesh: ICMP binding unavailable")
	}
}
