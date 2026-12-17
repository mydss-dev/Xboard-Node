package machine

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func TestRediscoverRestartsNodeAfterFailedInitialConfiguration(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()

	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	mn := panel.MachineNode{ID: 25, Type: "vless", Name: "local-fixture"}
	var configured atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var response any
		switch r.URL.Path {
		case "/api/v2/server/machine/nodes":
			response = panel.MachineNodesResponse{Nodes: []panel.MachineNode{mn}}
		case "/api/v2/server/handshake":
			response = panel.HandshakeResponse{}
		case "/api/v2/server/config":
			cfg := panel.NodeConfig{
				Protocol: "vless", Network: "tcp", ListenIP: "127.0.0.1",
				ServerPort: port, TLS: 2,
				TLSSettings: map[string]any{"server_name": "localhost", "short_id": "0102"},
			}
			if configured.Load() {
				cfg.TLSSettings["private_key"] = base64.RawURLEncoding.EncodeToString(key.Bytes())
			}
			response = cfg
		case "/api/v2/server/user":
			response = panel.UsersResponse{Users: []panel.User{
				{ID: 1, UUID: "00000000-0000-4000-8000-000000000001"},
			}}
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Errorf("encode %s: %v", r.URL.Path, err)
		}
	}))
	defer server.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := New(&config.Config{
		Panel:   config.PanelConfig{URL: server.URL},
		Machine: &config.MachineConfig{MachineID: 9, Token: "fixture"},
		Kernel:  config.KernelConfig{Type: "xray", ConfigDir: t.TempDir()},
		Node:    config.NodeConfig{TrackInterval: 10, DeviceReportInterval: 30},
		WS:      config.WSConfig{DiscoveryInterval: 300},
	})
	defer o.stopAll()

	// Wait for the local panel to take the failed node through the real discovery
	// and service paths; the machine itself stays running throughout this test.
	o.rediscover(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for {
		o.mu.Lock()
		handle := o.nodes[mn.ID]
		o.mu.Unlock()
		if handle == nil {
			break
		}
		select {
		case <-handle.done:
			o.mu.Lock()
			stale := o.nodes[mn.ID] == handle
			o.mu.Unlock()
			if stale {
				t.Fatal("failed node exited but still occupies its machine slot")
			}
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("node with missing private key did not exit")
		}
		time.Sleep(10 * time.Millisecond)
	}

	configured.Store(true)
	o.rediscover(ctx)
	dialAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline = time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp4", dialAddr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("same machine did not start corrected node: %v", err)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestFinishNodeDoesNotClearReplacement(t *testing.T) {
	mailbox := controlplane.NewNodeMailbox()
	old := &nodeHandle{}
	replacement := &nodeHandle{mailbox: mailbox}
	o := &Orchestrator{
		nodes:     map[int]*nodeHandle{25: replacement},
		mailboxes: map[int]*controlplane.NodeMailbox{25: mailbox},
	}
	o.finishNode(25, old)
	if o.nodes[25] != replacement || o.mailboxes[25] != mailbox {
		t.Fatal("old service cleanup removed the replacement")
	}
	o.finishNode(25, replacement)
	if o.nodes[25] != nil || o.mailboxes[25] != nil {
		t.Fatal("exited service still occupies its slot")
	}
}
