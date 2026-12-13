//go:build !windows

package dialer

func platformRoute(hint string) string { return hint }
