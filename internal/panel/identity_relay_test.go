package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
)

func TestIdentityRelayEndpointsKeepAuthorizationAndUsageSeparate(t *testing.T) {
	seen := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if r.Method != http.MethodPost || r.URL.RawQuery != "" || json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("expected authenticated POST body, not an auth query")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if body["machine_id"] != float64(12) || body["node_id"] != float64(24) || body["token"] != "isolated-machine-token" {
			t.Error("missing machine-bound authorization")
		}
		seen[r.URL.Path] = true
		switch r.URL.Path {
		case "/api/v2/server/relay-users":
			fmt.Fprint(w, `{"sources":{"23":[101]}}`)
		case "/api/v2/server/relay-user-usage":
			users, _ := body["users"].(map[string]any)
			pair, _ := users["101"].([]any)
			if body["session_id"] != "b25abd0b-268c-4c32-973e-1143c607711d" || len(pair) != 2 || pair[0] != float64(100) || pair[1] != float64(20) || body["traffic"] != nil {
				t.Error("relay usage did not use independent cumulative counters")
			}
			fmt.Fprint(w, `{"data":true}`)
		default:
			t.Errorf("unexpected operation: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	c := NewClient(config.PanelConfig{URL: server.URL, Token: "isolated-machine-token", MachineID: 12}).ForNode(24)
	allowed, err := c.GetRelayUsers(context.Background())
	if err != nil || len(allowed[23]) != 1 || allowed[23][0] != 101 {
		t.Fatalf("unexpected authorization response: %v %v", allowed, err)
	}
	if err = c.ReportRelayUsage("b25abd0b-268c-4c32-973e-1143c607711d", map[uint64][2]int64{101: {100, 20}}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 {
		t.Fatal("did not use both dedicated relay routes")
	}
}
