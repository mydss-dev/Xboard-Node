package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
)

func TestRelayEnrollmentUsesBoundHTTPSAndRejectsRedirect(t *testing.T) {
	var leaked atomic.Bool
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Store(true)
	}))
	defer destination.Close()
	var redirect atomic.Bool
	panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/api/v2/server/relay-certificate" || r.URL.RawQuery != "" {
			t.Error("unexpected relay enrollment route")
		}
		var b map[string]any
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil ||
			b["machine_id"] != float64(7) || b["node_id"] != float64(24) || b["token"] != "test-only-machine-token" || b["csr"] != "test-csr" {
			t.Error("enrollment did not use the expected scoped credentials")
		}
		if redirect.Load() {
			http.Redirect(w, r, destination.URL, http.StatusTemporaryRedirect)
			return
		}
		w.Write([]byte(`{"certificate":"test certificate"}`))
	}))
	defer panel.Close()
	c := NewClient(config.PanelConfig{URL: panel.URL, Token: "test-only-machine-token", MachineID: 7, NodeID: 24})
	c.httpClient = panel.Client()
	if got, err := c.IssueRelayCertificate(context.Background(), "test-csr"); err != nil || got != "test certificate" {
		t.Fatalf("issue: %v", err)
	}
	redirect.Store(true)
	if _, err := c.IssueRelayCertificate(context.Background(), "test-csr"); err == nil || leaked.Load() {
		t.Fatal("redirect accepted")
	}
	c.baseURL = strings.Replace(panel.URL, "https:", "http:", 1)
	if _, err := c.IssueRelayCertificate(context.Background(), "test-csr"); err == nil {
		t.Fatal("cleartext enrollment accepted")
	}
}
