package identityrelay

import (
	"net/netip"
	"testing"
)

func TestRelayAuthorizationIsScopedToEachPeer(t *testing.T) {
	first, second := Peer{1}, Peer{2}
	r := &Runtime{peers: map[Peer]int{first: 10, second: 20}}
	r.SetIncomingUsers(map[int][]uint64{10: {101}, 20: {202}})
	lease, ok := r.authorize(first, 101)
	if !ok {
		t.Fatal("the configured source should be authorized")
	}
	if _, ok := r.authorize(first, 202); ok {
		t.Fatal("first peer inherited another peer's users")
	}
	if _, ok := r.authorize(Peer{3}, 101); ok {
		t.Fatal("unknown peer accepted")
	}
	r.SetIncomingUsers(map[int][]uint64{20: {202}})
	select {
	case <-lease:
	default:
		t.Fatal("active user lease was not revoked")
	}
	if _, ok := r.authorize(second, 202); !ok {
		t.Fatal("another peer's lease was unexpectedly revoked")
	}
}

func TestRelayRejectsNonPublicDestinations(t *testing.T) {
	for _, value := range []string{"127.0.0.1", "10.8.0.1", "100.64.0.1", "169.254.169.254", "198.18.0.1", "192.168.1.5", "::1", "fd00::1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "2001:db8::1"} {
		if publicTarget(netip.MustParseAddr(value)) {
			t.Errorf("%s accepted", value)
		}
	}
	for _, value := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !publicTarget(netip.MustParseAddr(value)) {
			t.Errorf("%s rejected", value)
		}
	}
}
