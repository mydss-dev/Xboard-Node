//go:build linux

package machine

import (
	"os"
	"runtime"
	"strings"
	"syscall"
)

func hostSupportsUpgrade() bool {
	if os.Geteuid() != 0 || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return false
	}
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil || exe != nodeBinary {
		return false
	}
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return false
	}
	inNodeUnit := false
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) == 3 &&
			(fields[2] == "/system.slice/xboard-node.service" || strings.HasPrefix(fields[2], "/system.slice/xboard-node.service/")) {
			inNodeUnit = true
			break
		}
	}
	return inNodeUnit && rootProtected("/usr/local", true) && rootProtected("/usr/local/bin", true) &&
		rootProtected("/usr/bin", true) && rootProtected(updaterBinary, false) && rootProtected(systemdRun, false)
}
func rootProtected(name string, dir bool) bool {
	st, err := os.Lstat(name)
	if err != nil {
		return false
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || st.Mode().Perm()&0022 != 0 {
		return false
	}
	if dir {
		return st.IsDir()
	}
	return st.Mode().IsRegular() && st.Mode().Perm()&0100 != 0
}
