//go:build linux

package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpgradeRelease(t *testing.T) {
	// The normal test uses small files. CI also reruns this same path with
	// actual 64 MiB executables, 64 MiB memory, no swap and a 144 MiB disk.
	installRoot := os.Getenv("XBCTL_TEST_INSTALL_DIR")
	nodeSize := int64(1 << 20)
	if installRoot != "" {
		nodeSize = 64 << 20
	}
	cases := []string{"success", "rollback", "rollback fails", "checksum failure", "version failure", "disk full"}
	if installRoot != "" {
		cases = append(cases, "disk stream full")
	}
	for _, tc := range cases {
		t.Run(tc, func(t *testing.T) {
			dir, err := os.MkdirTemp(installRoot, "xbctl-upgrade-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(dir) })
			binaryPath, cliPath := filepath.Join(dir, "xboard-node"), filepath.Join(dir, "xbctl")
			oldNode := writeUpgradeFixture(t, binaryPath, "old node", nodeSize)
			oldCLI := writeUpgradeFixture(t, cliPath, "old cli", 0)
			// Existing backup naming the exact current inode, as from an
			// interrupted upgrade, must not cause rename cleanup to leak a link.
			if err := os.Link(binaryPath, binaryPath+".bak"); err != nil {
				t.Fatal(err)
			}
			// A previous incomplete .new download must be discarded before
			// checking available space so it cannot block the retry.
			if err := os.WriteFile(filepath.Join(dir, ".xboard-node.new"), []byte("stale"), 0o600); err != nil {
				t.Fatal(err)
			}
			sourceDir := t.TempDir()
			newNode := filepath.Join(sourceDir, "node")
			newCLI := filepath.Join(sourceDir, "cli")
			writeUpgradeFixture(t, newNode, "new node", nodeSize)
			writeUpgradeFixture(t, newCLI, "new cli", 0)
			if tc == "version failure" {
				if err := os.WriteFile(newCLI, []byte("not executable"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			checksums := map[string]string{"node": fixtureChecksum(t, newNode), "cli": fixtureChecksum(t, newCLI)}
			if tc == "checksum failure" {
				checksums["cli"] = strings.Repeat("0", 64)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				name := strings.TrimPrefix(r.URL.Path, "/")
				if artifact, ok := strings.CutSuffix(name, ".sha256"); ok {
					fmt.Fprintln(w, checksums[artifact])
					return
				}
				if tc == "disk stream full" && name == "cli" {
					// Chunked HTTP has no length to preflight. Force ENOSPC on
					// the dedicated test filesystem, never the normal test disk.
					w.(http.Flusher).Flush()
					var chunk [32768]byte
					for remaining := 32 << 20; remaining > 0; remaining -= len(chunk) {
						if _, err := w.Write(chunk[:]); err != nil {
							return
						}
					}
					return
				}
				if tc == "disk full" && name == "cli" {
					w.Header().Set("Content-Length", "1152921504606846976")
					w.WriteHeader(http.StatusOK)
					return
				}
				switch name {
				case "node":
					http.ServeFile(w, r, newNode)
				case "cli":
					http.ServeFile(w, r, newCLI)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			calls := 0
			probeErr := errors.New("new service failed its stability check")
			ver, upgradeErr := upgradeRelease(binaryPath, cliPath, server.URL+"/node", server.URL+"/cli", func() error {
				calls++
				if calls == 1 {
					assertSameInode(t, binaryPath+".bak", oldNode)
					assertSameInode(t, cliPath+".bak", oldCLI)
					assertExecutable(t, binaryPath, "new node")
					assertExecutable(t, cliPath, "new cli")
					if tc == "rollback" || tc == "rollback fails" {
						return probeErr
					}
				} else {
					assertSameInode(t, binaryPath, oldNode)
					assertSameInode(t, cliPath, oldCLI)
					assertExecutable(t, binaryPath, "old node")
					assertExecutable(t, cliPath, "old cli")
					if tc == "rollback fails" {
						return errors.New("old service failed its stability check")
					}
				}
				return nil
			})
			switch tc {
			case "success":
				if upgradeErr != nil || ver != "new node" || calls != 1 {
					t.Fatalf("upgrade: version=%q restarts=%d err=%v", ver, calls, upgradeErr)
				}
				assertExecutable(t, binaryPath, "new node")
				assertExecutable(t, cliPath, "new cli")
				assertMissing(t, binaryPath+".bak")
				assertMissing(t, cliPath+".bak")
			case "rollback", "rollback fails":
				want := "rolled back successfully"
				if tc == "rollback fails" {
					want = "rollback incomplete"
				}
				if upgradeErr == nil || !strings.Contains(upgradeErr.Error(), want) || calls != 2 {
					t.Fatalf("want %q and two restart probes, got %v / %d", want, upgradeErr, calls)
				}
				assertSameInode(t, binaryPath, oldNode)
				assertSameInode(t, cliPath, oldCLI)
			default:
				want := map[string]string{"checksum failure": "SHA-256 mismatch", "version failure": "version check failed", "disk full": "insufficient disk space", "disk stream full": "no space left on device"}[tc]
				if upgradeErr == nil || !strings.Contains(upgradeErr.Error(), want) || calls != 0 {
					t.Fatalf("want %q before restart, got %v / %d", want, upgradeErr, calls)
				}
				assertSameInode(t, binaryPath, oldNode)
				assertSameInode(t, cliPath, oldCLI)
				assertSameInode(t, binaryPath+".bak", oldNode)
			}
			for _, name := range []string{".xboard-node.new", ".xbctl.new", "xboard-node.bak.new", "xbctl.bak.new"} {
				assertMissing(t, filepath.Join(dir, name))
			}
		})
	}
}

func writeUpgradeFixture(t *testing.T, path, label string, size int64) os.FileInfo {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n, err := fmt.Fprintf(f, "#!/bin/sh\nprintf '%%s\\n' '%s'\nexit 0\n", label)
	if err != nil {
		t.Fatal(err)
	}
	// Write real data (not a sparse file) without allocating a binary-sized
	// buffer. The shell exits before reaching this padding during -v checks.
	for remaining := size - int64(n); remaining > 0; {
		var padding [32768]byte
		for i := range padding {
			padding[i] = ' '
		}
		n, err := f.Write(padding[:min(remaining, int64(len(padding)))])
		if err != nil {
			t.Fatal(err)
		}
		remaining -= int64(n)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func fixtureChecksum(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func assertSameInode(t *testing.T, path string, want os.FileInfo) {
	t.Helper()
	got, err := os.Stat(path)
	if err != nil || !os.SameFile(got, want) {
		t.Fatalf("%s did not retain expected inode: %v", path, err)
	}
}

func assertExecutable(t *testing.T, path, want string) {
	t.Helper()
	out, err := exec.Command(path, "-v").CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != want {
		t.Fatalf("executing %s: %q, %v; want %q", path, out, err, want)
	}
}

func assertMissing(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("unexpected file left at %s: %v", path, err)
	}
}

func TestUpgradeLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upgrade.lock")
	unlock, err := lockUpgrade(path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := lockUpgrade(path); err == nil {
		second()
		unlock()
		t.Fatal("concurrent upgrade acquired lock")
	}
	unlock()
	second, err := lockUpgrade(path)
	if err != nil {
		t.Fatal(err)
	}
	second()
}

// Test the actual release build, in addition to the sized fixtures. CI supplies
// the two real ELF paths on its Linux amd64 build job under the same memory cap.
func TestUpgradeReleaseRealAssets(t *testing.T) {
	node, cli := os.Getenv("XBCTL_TEST_REAL_NODE"), os.Getenv("XBCTL_TEST_REAL_CLI")
	if node == "" || cli == "" {
		t.Skip("requires release-built Linux assets")
	}
	dir, err := os.MkdirTemp(os.Getenv("XBCTL_TEST_INSTALL_DIR"), "xbctl-real-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	binaryPath, cliPath := filepath.Join(dir, "xboard-node"), filepath.Join(dir, "xbctl")
	nodeInfo, err := os.Stat(node)
	if err != nil {
		t.Fatal(err)
	}
	cliInfo, err := os.Stat(cli)
	if err != nil {
		t.Fatal(err)
	}
	oldNode := writeUpgradeFixture(t, binaryPath, "old node", nodeInfo.Size())
	oldCLI := writeUpgradeFixture(t, cliPath, "old cli", cliInfo.Size())
	shaNode, shaCLI := fixtureChecksum(t, node), fixtureChecksum(t, cli)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/node.sha256":
			fmt.Fprintln(w, shaNode)
		case "/cli.sha256":
			fmt.Fprintln(w, shaCLI)
		case "/node":
			http.ServeFile(w, r, node)
		case "/cli":
			http.ServeFile(w, r, cli)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	calls := 0
	ver, err := upgradeRelease(binaryPath, cliPath, server.URL+"/node", server.URL+"/cli", func() error {
		calls++
		assertSameInode(t, binaryPath+".bak", oldNode)
		assertSameInode(t, cliPath+".bak", oldCLI)
		if fixtureChecksum(t, binaryPath) != shaNode || fixtureChecksum(t, cliPath) != shaCLI {
			t.Fatal("installed release artifacts differ")
		}
		return nil
	})
	if err != nil || calls != 1 || !strings.HasPrefix(ver, "xboard-node ") {
		t.Fatalf("real assets upgrade: version=%q restarts=%d error=%v", ver, calls, err)
	}
	assertMissing(t, binaryPath+".bak")
	assertMissing(t, cliPath+".bak")
	t.Logf("verified real executable probe %s, node=%d bytes, xbctl=%d bytes", ver, nodeInfo.Size(), cliInfo.Size())
}
