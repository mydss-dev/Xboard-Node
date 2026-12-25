package panel

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/identityrelay"
)

func TestRelayProfileRetriesTransientFailures(t *testing.T) {
	tests := []struct {
		name        string
		responses   []int
		successBody string
		wantCalls   int32
		wantPort    uint16
		wantError   bool
	}{
		{"temporary timeout then success", []int{0, 200}, `{"profile":{"listen_port":18443}}`, 2, 18443, false},
		{"temporary upstream error then success", []int{503, 200}, `{"profile":{"listen_port":18443}}`, 2, 18443, false},
		{"persistent failure", []int{503, 503, 503}, "", 3, 0, true},
		{"authorization rejected", []int{403}, "", 1, 0, true},
		{"explicit revocation", []int{200}, `{"profile":null}`, 1, 0, false},
		{"malformed response", []int{200}, `{"unexpected":true}`, 1, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				i := int(calls.Add(1)) - 1
				var b map[string]any
				if r.Method != http.MethodPost || r.URL.Path != "/api/v2/server/relay-profile" || json.NewDecoder(r.Body).Decode(&b) != nil || b["machine_id"] != float64(7) || b["node_id"] != float64(23) || b["token"] != "fixture-token" {
					t.Error("unexpected authenticated relay request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if i >= len(tt.responses) {
					t.Error("unexpected retry")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if tt.responses[i] == 0 {
					<-r.Context().Done()
					return
				}
				w.WriteHeader(tt.responses[i])
				if tt.responses[i] == 200 {
					fmt.Fprint(w, tt.successBody)
				}
			}))
			defer srv.Close()
			c := NewClient(config.PanelConfig{URL: srv.URL, MachineID: 7, NodeID: 23, Token: "fixture-token"})
			c.httpClient = srv.Client()
			if tt.responses[0] == 0 {
				c.httpClient.Timeout = 200 * time.Millisecond
			}
			p, err := c.RelayProfile(context.Background())
			if (err != nil) != tt.wantError || calls.Load() != tt.wantCalls {
				t.Fatalf("got error=%v, calls=%d; want error=%v, calls=%d", err, calls.Load(), tt.wantError, tt.wantCalls)
			}
			if !tt.wantError && ((tt.wantPort == 0 && p != nil) || (tt.wantPort != 0 && (p == nil || p.ListenPort != tt.wantPort))) {
				t.Fatalf("wrong profile: %+v", p)
			}
		})
	}
}

func TestRelayUsersRetriesTransientButNotUnauthorized(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			fmt.Fprint(w, `{"sources":{"23":[101]}}`)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer srv.Close()
	c := NewClient(config.PanelConfig{URL: srv.URL, MachineID: 7, NodeID: 15, Token: "fixture-token"})
	c.httpClient = srv.Client()
	users, err := c.GetRelayUsers(context.Background())
	if err != nil || len(users[23]) != 1 || users[23][0] != 101 || calls.Load() != 2 {
		t.Fatalf("users=%v error=%v calls=%d", users, err, calls.Load())
	}
	if users, err = c.GetRelayUsers(context.Background()); err == nil || users != nil || calls.Load() != 3 {
		t.Fatalf("authorization failure must not be retried: users=%v error=%v calls=%d", users, err, calls.Load())
	}
}

func TestRelayProfileRetryRetainsRuntimeThenRevokes(t *testing.T) {
	rt, err := identityrelay.NewManaged(23, t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	var calls atomic.Int32
	var ca string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1, 3:
			json.NewEncoder(w).Encode(map[string]any{"profile": map[string]any{
				"ca": ca, "targets": map[string]any{"15": map[string]string{"address": "127.0.0.1:18443", "server_name": "node-15.relay.invalid"}},
			}})
		case 2:
			if !rt.HasTarget(15) {
				t.Error("active relay was lost before retry")
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		case 4:
			fmt.Fprint(w, `{"profile":null}`)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer srv.Close()
	ca = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	c := NewClient(config.PanelConfig{URL: srv.URL, MachineID: 7, NodeID: 23, Token: "fixture-token"})
	c.httpClient = srv.Client()
	// The service applies the returned profile only after the authenticated
	// read succeeds; nil explicitly revokes, including after a retry.
	for i := 0; i < 3; i++ {
		p, err := c.RelayProfile(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if err = rt.ApplyProfile(p); err != nil {
			t.Fatal(err)
		}
		if rt.HasTarget(15) != (i < 2) {
			t.Fatalf("cycle %d: unexpected target state", i)
		}
	}
	if calls.Load() != 4 {
		t.Fatalf("expected four requests, got %d", calls.Load())
	}
}
