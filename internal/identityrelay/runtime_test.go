package identityrelay

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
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

func TestRelayBindIsExplicitAndPublicByOptIn(t *testing.T) {
	for _, tc := range []struct {
		addr        string
		optin, want bool
	}{
		{"10.91.0.13:18443", false, true},
		{"127.0.0.1:18443", false, true},
		{"1.1.1.1:18443", false, false},
		{"1.1.1.1:18443", true, true},
		{"[2606:4700:4700::1111]:18443", true, true},
		{"[::ffff:0.0.0.0]:18443", true, false},
		{"0.0.0.0:18443", true, false},
		{"[::]:18443", true, false},
		{"[fe80::1%eth0]:18443", true, false},
		{"127.0.0.1:0", true, false},
		{"relay.local:18443", true, false},
	} {
		if got := validRelayBind(tc.addr, tc.optin); got != tc.want {
			t.Errorf("%s opt-in=%v: got %v want %v", tc.addr, tc.optin, got, tc.want)
		}
	}
}

func TestPublicRelayRequiresKnownVerifiedPeer(t *testing.T) {
	leaf := &x509.Certificate{RawSubjectPublicKeyInfo: []byte("authorized key")}
	unknown := &x509.Certificate{RawSubjectPublicKeyInfo: []byte("other CA-signed key")}
	peers := map[Peer]int{Peer(sha256.Sum256(leaf.RawSubjectPublicKeyInfo)): 23}
	if err := verifyRelayPeer(peers, tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}, PeerCertificates: []*x509.Certificate{leaf}}); err != nil {
		t.Fatal(err)
	}
	for _, state := range []tls.ConnectionState{
		{PeerCertificates: []*x509.Certificate{leaf}},
		{VerifiedChains: [][]*x509.Certificate{{unknown}}, PeerCertificates: []*x509.Certificate{unknown}},
	} {
		if err := verifyRelayPeer(peers, state); err == nil {
			t.Fatal("unverified or unconfigured peer passed")
		}
	}
}

func TestRelayUsageSnapshotsPreserveEachOriginalUser(t *testing.T) {
	r := &Runtime{session: "test-run"}
	a, b := r.counterForUser(101), r.counterForUser(202)
	a(100, 60)
	b(17, 5)
	id, first := r.Usage()
	a(2, 3)
	_, next := r.Usage()
	if id != "test-run" || first[101] != [2]int64{100, 60} || next[101] != [2]int64{102, 63} || next[202] != [2]int64{17, 5} || len(next) != 2 {
		t.Fatalf("unexpected cumulative isolation: %s %v %v", id, first, next)
	}
}
