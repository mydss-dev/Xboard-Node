package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// upgradeRelease stages and verifies both executables before replacing either.
// The service is left running until the atomic replacements are ready.
func upgradeRelease(binaryPath, cliPath, binaryURL, cliURL string, restart func() error) (string, error) {
	for _, path := range []string{binaryPath, cliPath} {
		if err := requireInstalledBinary(path); err != nil {
			return "", err
		}
	}
	newBinary := filepath.Join(filepath.Dir(binaryPath), "."+filepath.Base(binaryPath)+".new")
	newCLI := filepath.Join(filepath.Dir(cliPath), "."+filepath.Base(cliPath)+".new")
	// Remove our stale stages from an interrupted upgrade, before the space check.
	for _, path := range []string{newBinary, newCLI} {
		if err := removeUpgradeStage(path); err != nil {
			return "", err
		}
	}
	defer os.Remove(newBinary)
	defer os.Remove(newCLI)

	fmt.Printf("Downloading %s...\n", binaryURL)
	if err := downloadVerifiedFile(binaryURL, newBinary); err != nil {
		return "", fmt.Errorf("download binary: %w", err)
	}
	fmt.Printf("Downloading %s...\n", cliURL)
	if err := downloadVerifiedFile(cliURL, newCLI); err != nil {
		return "", fmt.Errorf("download xbctl: %w", err)
	}
	if err := os.Chmod(newBinary, 0o755); err != nil {
		return "", fmt.Errorf("chmod binary: %w", err)
	}
	if err := os.Chmod(newCLI, 0o755); err != nil {
		return "", fmt.Errorf("chmod xbctl: %w", err)
	}
	out, err := exec.Command(newBinary, "-v").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("binary version check failed: %w: %s", err, out)
	}
	newVer := strings.TrimSpace(string(out))
	if out, err := exec.Command(newCLI, "version").CombinedOutput(); err != nil {
		return "", fmt.Errorf("xbctl version check failed: %w: %s", err, out)
	}

	backupBinary := binaryPath + ".bak"
	backupCLI := cliPath + ".bak"
	if err := backupInstalledBinary(binaryPath, backupBinary); err != nil {
		return "", fmt.Errorf("backup binary: %w", err)
	}
	if err := backupInstalledBinary(cliPath, backupCLI); err != nil {
		return "", fmt.Errorf("backup xbctl: %w", err)
	}

	if err := os.Rename(newBinary, binaryPath); err != nil {
		return "", fmt.Errorf("replace binary: %w", err)
	}
	if err := os.Rename(newCLI, cliPath); err != nil {
		if restoreErr := os.Rename(backupBinary, binaryPath); restoreErr != nil {
			return "", fmt.Errorf("replace xbctl: %w; could not restore node, backup retained: %v", err, restoreErr)
		}
		return "", fmt.Errorf("replace xbctl: %w; original node restored", err)
	}

	fmt.Println("Restarting service...")
	if restartErr := restart(); restartErr != nil {
		fmt.Printf("Restart verification failed (%v), rolling back...\n", restartErr)
		nodeErr := os.Rename(backupBinary, binaryPath)
		cliErr := os.Rename(backupCLI, cliPath)
		if nodeErr != nil {
			return "", fmt.Errorf("upgrade failed (%v), rollback incomplete; retained backups: %w", restartErr, errors.Join(nodeErr, cliErr))
		}
		rollbackErr := restart()
		if err := errors.Join(cliErr, rollbackErr); err != nil {
			return "", fmt.Errorf("upgrade failed (%v), rollback incomplete: %w", restartErr, err)
		}
		return "", fmt.Errorf("upgrade failed, rolled back successfully: %w", restartErr)
	}

	// The verified running process now uses the new inode. Release the old one.
	for _, path := range []string{backupBinary, backupCLI} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			fmt.Printf("Warning: remove backup %s: %v\n", path, err)
		}
	}
	return newVer, nil
}

func requireInstalledBinary(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("installed executable %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("installed executable %s is not a regular file", path)
	}
	return nil
}

func removeUpgradeStage(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("upgrade stage %s is a directory", path)
	}
	return os.Remove(path)
}

// The installed and backup executables share an inode until replacement. This
// neither reads the whole node into Go memory nor allocates another large file.
// Both paths are on the same filesystem; fail before replacement if linking is
// unsupported. A previous interrupted run's .bak is replaced only after the
// new link exists. If both names already point at the same inode, rename may
// be a no-op, and the deferred removal deletes the extra name.
func backupInstalledBinary(src, dst string) error {
	if err := requireInstalledBinary(src); err != nil {
		return err
	}
	stage := dst + ".new"
	if err := removeUpgradeStage(stage); err != nil {
		return err
	}
	if err := os.Link(src, stage); err != nil {
		return err
	}
	defer os.Remove(stage)
	return os.Rename(stage, dst)
}

func restartUpgradeService() error {
	if err := runCommand("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := runCommand("systemctl", "restart", serviceName); err != nil {
		return err
	}
	return verifyUpgradeProcess()
}
