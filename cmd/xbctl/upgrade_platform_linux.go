//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Serialize the panel's systemd-run upgrade and the same manual xbctl entry.
// The kernel releases the lock even when the upgrader is killed.
func lockUpgrade(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open upgrade lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("cannot acquire upgrade lock (another upgrade may be running): %w", err)
	}
	return func() { f.Close() }, nil
}

func checkUpgradeSpace(path string, size int64) error {
	if size < 0 {
		return nil // No Content-Length; streaming writes still report ENOSPC.
	}
	var info syscall.Statfs_t
	if err := syscall.Statfs(filepath.Dir(path), &info); err != nil {
		return fmt.Errorf("check free space for %s: %w", path, err)
	}
	available := uint64(info.Bavail) * uint64(info.Bsize)
	if uint64(size) > available {
		return fmt.Errorf("insufficient disk space for %s: need %d bytes, have %d bytes", path, size, available)
	}
	return nil
}
