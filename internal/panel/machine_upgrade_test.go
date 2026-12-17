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

func TestMachineUpgradeWithTLSPanel(t *testing.T) {
	calls := make(chan string, 9)
	host := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls <- r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		var body struct {
			Token     string `json:"token"`
			ID        int    `json:"machine_id"`
			NodeID    int    `json:"node_id"`
			UpgradeID string `json:"upgrade_id"`
			Version   string `json:"version"`
			Capable   bool   `json:"upgrade_capable"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || r.Method != http.MethodPost ||
			body.Token != "test-token" || body.ID != 19 || body.NodeID != 0 {
			t.Errorf("bad machine request: %s %s: %+v, %v", r.Method, r.URL.Path, body, err)
			http.Error(w, "bad auth", 403)
			return
		}
		switch r.URL.Path {
		case machineStatusPath:
			if body.Version != "v1.13.2" {
				t.Errorf("wrong reported version: %q", body.Version)
			}
			if body.Capable {
				fmt.Fprint(w, `{"data":true,"upgrade":{"id":"job-38","version":"v1.13.3"}}`)
			} else {
				fmt.Fprint(w, `{"data":true}`)
			}
		case machineUpgradePath + "/claim":
			if body.UpgradeID == "redirect" {
				http.Redirect(w, r, machineUpgradePath+"/failed", http.StatusTemporaryRedirect)
				return
			}
			if body.UpgradeID != "job-38" {
				t.Errorf("wrong task id: %q", body.UpgradeID)
			}
			fmt.Fprint(w, `{"data":{"claimed":true}}`)
		case machineUpgradePath + "/failed":
			if body.UpgradeID != "job-38" {
				t.Errorf("unexpected task ID: %q", body.UpgradeID)
			}
			fmt.Fprint(w, `{"data":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer host.Close()
	c := NewClient(config.PanelConfig{URL: host.URL, Token: "test-token", MachineID: 19})
	c.httpClient = host.Client()
	ctx := context.Background()
	metrics := [2]uint64{20, 10}
	task, err := c.ReportMachineStatus(ctx, 50, metrics, metrics, metrics, 0, 0, "v1.13.2", true)
	if err != nil || task == nil || task.ID != "job-38" || task.Version != "v1.13.3" {
		t.Fatalf("task=%+v err=%v", task, err)
	}
	if claimed, err := c.ClaimMachineUpgrade(ctx, task.ID); err != nil || !claimed {
		t.Fatalf("claim=%t %v", claimed, err)
	}
	if err := c.ReportMachineUpgradeFailure(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	if task, err := c.ReportMachineStatus(ctx, 50, metrics, metrics, metrics, 0, 0, "v1.13.2", false); err != nil || task != nil {
		t.Fatalf("legacy %v %v", task, err)
	}
	if claimed, err := c.ClaimMachineUpgrade(ctx, "redirect"); err == nil || claimed {
		t.Fatalf("redirect claim: %t %v", claimed, err)
	}
	if len(calls) != 5 {
		t.Fatalf("redirect was followed; requests %d", len(calls))
	}
}
