//go:build !linux || android

package dialer

func PhysicalPPPoE(string) bool { return false }
