package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func upgradedServicePID(ctx context.Context) (int, error) {
	out, err := exec.CommandContext(ctx, "systemctl", "show", serviceName, "--property=MainPID", "--property=ActiveState").Output()
	if err != nil {
		return 0, err
	}
	active := false
	pid := 0
	for _, line := range strings.Split(string(out), "\n") {
		switch {
		case line == "ActiveState=active":
			active = true
		case strings.HasPrefix(line, "MainPID="):
			pid, _ = strconv.Atoi(strings.TrimPrefix(line, "MainPID="))
		}
	}
	if !active || pid <= 0 {
		return 0, fmt.Errorf("node service not active")
	}
	want, err := os.Stat(defaultBinaryPath)
	if err != nil {
		return 0, err
	}
	actual, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil || !os.SameFile(want, actual) {
		return 0, fmt.Errorf("node service is not running the installed binary")
	}
	return pid, nil
}

// A Type=simple systemd service can report restart success before the process
// actually initializes. Hold the rollback files until one process remains up.
func waitForStableUpgradeProbe(ctx context.Context, stable, interval time.Duration, probe func(context.Context) (int, error)) error {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	var lastPID int
	var since time.Time
	for ctx.Err() == nil {
		pid, err := probe(ctx)
		now := time.Now()
		switch {
		case err != nil || pid <= 0:
			lastPID = 0
		case pid != lastPID:
			lastPID, since = pid, now
		case now.Sub(since) >= stable && ctx.Err() == nil:
			return nil
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
	return fmt.Errorf("upgraded node process did not stay active: %w", ctx.Err())
}
func verifyUpgradeProcess() error {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	return waitForStableUpgradeProbe(ctx, 12*time.Second, time.Second, upgradedServicePID)
}
