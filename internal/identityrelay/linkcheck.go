package identityrelay

import (
	"crypto/tls"
	"errors"
	"maps"
	"strings"
	"time"
)

// LinkCheck records the latest observed gateway-to-gateway attempt. It
// does not say whether a particular route, subscriber, or destination worked.
type LinkCheck struct {
	State         string `json:"state"`
	CheckedAt     int64  `json:"checked_at"`
	LastSuccessAt int64  `json:"last_success_at,omitempty"`
}

func handshakeError(err error) string {
	var verify *tls.CertificateVerificationError
	if errors.As(err, &verify) {
		return "certificate"
	}
	// The standard TLS stack may wrap a remote certificate alert in a
	// net.OpError. Report the class only; never report the original text.
	text := strings.ToLower(err.Error())
	if strings.Contains(text, "tls:") && strings.Contains(text, "certificate") {
		return "certificate"
	}
	return "handshake_failed"
}

func (r *Runtime) recordHandshake(exit int, state string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.linkChecks == nil {
		r.linkChecks = make(map[int]LinkCheck)
	}
	last := r.linkChecks[exit]
	last.State, last.CheckedAt = state, time.Now().Unix()
	if state == "ok" {
		last.LastSuccessAt = last.CheckedAt
	}
	r.linkChecks[exit] = last
}

func (r *Runtime) LinkChecks() map[int]LinkCheck {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return maps.Clone(r.linkChecks)
}
