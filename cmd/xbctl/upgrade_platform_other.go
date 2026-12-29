//go:build !linux

package main

import "errors"

func lockUpgrade(string) (func(), error) {
	return nil, errors.New("systemd upgrades require Linux")
}

// Downloads are also unit tested on non-Linux development machines; the
// supported production upgrade command above requires Linux.
func checkUpgradeSpace(string, int64) error { return nil }
