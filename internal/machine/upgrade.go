package machine

import (
	"context"
	"fmt"
	"github.com/cedar2025/xboard-node/internal/panel"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var stableRelease = regexp.MustCompile(`^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
var upgradeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)

const nodeBinary = "/usr/local/bin/xboard-node"
const updaterBinary = "/usr/local/bin/xbctl"
const systemdRun = "/usr/bin/systemd-run"

func isNewerStableRelease(current, target string) bool {
	if !stableRelease.MatchString(current) || !stableRelease.MatchString(target) {
		return false
	}
	cv, tv := strings.Split(current[1:], "."), strings.Split(target[1:], ".")
	for i := range cv {
		a, _ := strconv.Atoi(cv[i])
		b, _ := strconv.Atoi(tv[i])
		if a != b {
			return b > a
		}
	}
	return false
}

type releaseTaskClient interface {
	ClaimMachineUpgrade(context.Context, string) (bool, error)
	ReportMachineUpgradeFailure(context.Context, string) error
}
type releaseRunner func(context.Context, string, ...string) error

func upgradeArgs(version string) []string {
	// A dedicated unit outlives the node process when xbctl restarts it.
	// systemd-run returns after exec, not after completion.
	return []string{
		"--unit=xboard-node-release-upgrade",
		"--property=Type=exec",
		"--property=RuntimeMaxSec=12min",
		"--collect",
		"--",
		updaterBinary, "upgrade", "--version", version,
	}
}
func dispatchUpgrade(ctx context.Context, client releaseTaskClient, runner releaseRunner, current string, task *panel.MachineUpgrade) (bool, error) {
	if task == nil || !upgradeID.MatchString(task.ID) || !isNewerStableRelease(current, task.Version) {
		return false, nil
	}
	call, cancel := context.WithTimeout(ctx, 8*time.Second)
	claimed, err := client.ClaimMachineUpgrade(call, task.ID)
	cancel()
	if err != nil || !claimed {
		return false, err
	}
	call, cancel = context.WithTimeout(ctx, 10*time.Second)
	err = runner(call, systemdRun, upgradeArgs(task.Version)...)
	dispatchContextErr := call.Err()
	cancel()
	if err == nil {
		return true, nil
	}
	if dispatchContextErr != nil {
		// Whether systemd accepted the unit is unknown; let the claim expire
		// unless the next process reports the requested running version.
		return true, fmt.Errorf("release upgrade dispatch outcome unknown: %w", dispatchContextErr)
	}
	// No runner output or user-provided error strings are sent to the panel.
	call, cancel = context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if reportErr := client.ReportMachineUpgradeFailure(call, task.ID); reportErr != nil {
		return true, fmt.Errorf("could not launch release upgrade (%v); failure report: %w", err, reportErr)
	}
	return true, fmt.Errorf("could not launch release upgrade: %w", err)
}
