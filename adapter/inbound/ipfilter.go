package inbound

import (
	"net"
	"net/netip"
	"sync"

	C "github.com/metacubex/mihomo/constant"
)

var filterMu sync.RWMutex
var lanAllowedIPs []netip.Prefix
var lanDisAllowedIPs []netip.Prefix

func SetAccessLists(allow, deny []netip.Prefix) {
	filterMu.Lock()
	defer filterMu.Unlock()
	lanAllowedIPs, lanDisAllowedIPs = allow, deny
}

func SetAllowedIPs(prefixes []netip.Prefix) {
	filterMu.Lock()
	defer filterMu.Unlock()
	lanAllowedIPs = prefixes
}

func SetDisAllowedIPs(prefixes []netip.Prefix) {
	filterMu.Lock()
	defer filterMu.Unlock()
	lanDisAllowedIPs = prefixes
}

func AllowedIPs() []netip.Prefix {
	filterMu.RLock()
	defer filterMu.RUnlock()
	return lanAllowedIPs
}

func DisAllowedIPs() []netip.Prefix {
	filterMu.RLock()
	defer filterMu.RUnlock()
	return lanDisAllowedIPs
}

func IsRemoteAddrDisAllowed(addr net.Addr) bool {
	filterMu.RLock()
	defer filterMu.RUnlock()
	m := C.Metadata{}
	if err := m.SetRemoteAddr(addr); err != nil {
		return false
	}
	ipAddr := m.AddrPort().Addr()
	if ipAddr.IsValid() {
		return isAllowed(ipAddr) && !isDisAllowed(ipAddr)
	}
	return false
}

func isAllowed(addr netip.Addr) bool {
	return prefixesContains(lanAllowedIPs, addr)
}

func isDisAllowed(addr netip.Addr) bool {
	return prefixesContains(lanDisAllowedIPs, addr)
}
