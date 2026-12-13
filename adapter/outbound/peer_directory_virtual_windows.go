package outbound

import "github.com/metacubex/mihomo/component/dialer"

func isVirtualInterfaceName(name string) bool             { return dialer.IsVirtualInterfaceName(name) }
func underlyingDefaultInterface() (string, string, error) { return dialer.PhysicalGateway() }
