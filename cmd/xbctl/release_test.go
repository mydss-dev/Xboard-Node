package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseDownload(t *testing.T) {
	const artifact = "xbctl-linux-amd64"
	const tag = "v1.13-mydss.1"
	if want := "https://github.com/mydss-dev/Xboard-Node/releases/download/" + tag + "/" + artifact; resolveDownloadURL(artifact, tag) != want {
		t.Fatal("upgrade must use the owned release")
	}
	const payload = "test release"
	for _, tc := range []struct{ name, checksum, failure string }{
		{"valid", fmt.Sprintf("%x", sha256.Sum256([]byte(payload))), ""},
		{"mismatch", strings.Repeat("0", 64), "mismatch"},
		{"malformed", "not-a-hash", "invalid"},
		{"missing", "", "HTTP 404"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/" + artifact + ".sha256":
					if tc.checksum == "" {
						http.NotFound(w, r)
						return
					}
					fmt.Fprintf(w, "%s  %s\n", tc.checksum, artifact)
				case "/" + artifact:
					fmt.Fprint(w, payload)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			dest := filepath.Join(t.TempDir(), artifact)
			err := downloadVerifiedFile(server.URL+"/"+artifact, dest)
			if tc.failure == "" {
				if err != nil {
					t.Fatal(err)
				}
				got, readErr := os.ReadFile(dest)
				if readErr != nil || string(got) != payload {
					t.Fatalf("download failed readback: %q, %v", got, readErr)
				}
			} else {
				if err == nil || !strings.Contains(err.Error(), tc.failure) {
					t.Fatalf("expected %s, got %v", tc.failure, err)
				}
				if _, err := os.Stat(dest); !os.IsNotExist(err) {
					t.Fatal("bad binary must not remain staged")
				}
			}
		})
	}
}
