//go:build !linux

package machine

func hostSupportsUpgrade() bool { return false }
