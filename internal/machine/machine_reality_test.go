//go:build with_utls

package machine

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/cedar2025/xboard-node/internal/panel"
)

func TestRediscoverRestartsRealityAfterAddingMissingKey(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	testRediscoverRestartsNode(t, func(c *panel.NodeConfig) {
		c.TLSSettings["private_key"] = base64.RawURLEncoding.EncodeToString(key.Bytes())
	})
}
