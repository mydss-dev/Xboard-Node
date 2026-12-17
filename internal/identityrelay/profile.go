package identityrelay

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
)

// Profile is delivered only by the authenticated machine panel endpoint.
type Profile struct {
	CA         string           `json:"ca"`
	ListenPort uint16           `json:"listen_port"`
	Targets    map[int]endpoint `json:"targets"`
	Peers      map[string]int   `json:"peers"`
}

func NewManaged(node int, dir, previousProfile string) (*Runtime, error) {
	r := newRuntime()
	r.renewal = &managedCertificatePaths{node: node, cert: filepath.Join(dir, "leaf.pem"), key: filepath.Join(dir, "key.pem")}
	if previousProfile != "" {
		o, ok, err := readProfile(previousProfile, node)
		if err != nil {
			return nil, err
		}
		if ok && o.Listen != "" {
			// Keep the host's existing bind restriction; the panel still controls the port.
			if !validRelayBind(o.Listen, o.PublicListener) {
				return nil, errors.New("invalid existing relay listener address")
			}
			r.listenHost, _, _ = net.SplitHostPort(o.Listen)
		}
		if ok && o.ManagedCertificate {
			if !filepath.IsAbs(o.Certificate) || !filepath.IsAbs(o.Key) || filepath.Clean(o.Certificate) == filepath.Clean(o.Key) ||
				filepath.Clean(o.Certificate) == filepath.Clean(o.CA) || filepath.Clean(o.Key) == filepath.Clean(o.CA) {
				return nil, errors.New("invalid existing managed relay identity paths")
			}
			r.renewal.cert, r.renewal.key = o.Certificate, o.Key
		}
	}
	r.certificate.client, r.certificate.server = true, true
	return r, r.createSession()
}

// ApplyProfile retains the per-node private key, user state and billing session.
// Removing a peer immediately closes its existing inbound connection leases.
func (r *Runtime) ApplyProfile(profile *Profile) error {
	if profile == nil {
		profile = &Profile{}
	}
	if (profile.ListenPort != 0 || len(profile.Targets) != 0) && profile.CA == "" {
		return errors.New("relay profile is missing its issuer")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("relay is closed")
	}
	if profile.CA != "" && r.managedCA != profile.CA {
		if r.managedCA != "" {
			return errors.New("relay issuer changed; refusing to replace established trust")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(profile.CA)) {
			return errors.New("invalid relay issuer")
		}
		r.certificate.roots = pool
		r.managedCA = profile.CA
		r.loadManagedCertificate()
	}

	peers := make(map[Peer]int, len(profile.Peers))
	sources := make(map[int]struct{}, len(profile.Peers))
	for key, source := range profile.Peers {
		raw, err := hex.DecodeString(key)
		if err != nil || len(raw) != len(Peer{}) || source <= 0 || source == r.renewal.node || profile.ListenPort == 0 {
			return errors.New("invalid managed relay peer")
		}
		peers[Peer(raw)] = source
		sources[source] = struct{}{}
	}
	clients := make(map[int]Client, len(profile.Targets))
	for id, dst := range profile.Targets {
		if id <= 0 || id == r.renewal.node || !validTarget(dst.Address) || dst.ServerName != fmt.Sprintf("node-%d.relay.invalid", id) {
			return errors.New("invalid managed relay destination")
		}
		clients[id] = Client{Address: dst.Address, publicPeer: true, TLS: &tls.Config{
			RootCAs: r.certificate.roots, ServerName: dst.ServerName, GetClientCertificate: r.certificate.forClient,
		}}
	}

	r.clients, r.peers = clients, peers
	for target := range r.linkChecks {
		if _, keep := clients[target]; !keep {
			delete(r.linkChecks, target)
		}
	}
	for source, users := range r.incoming {
		if _, keep := sources[source]; !keep {
			for _, revoke := range users {
				close(revoke)
			}
			delete(r.incoming, source)
		}
	}
	if r.listenPort != profile.ListenPort && r.server != nil {
		r.server.Close()
		r.listener.Close()
		r.server, r.listener, r.listenPort = nil, nil, 0
	}
	if profile.ListenPort != 0 && r.server == nil {
		l, err := net.Listen("tcp", net.JoinHostPort(r.listenHost, strconv.Itoa(int(profile.ListenPort))))
		if err != nil {
			return fmt.Errorf("open managed relay listener: %w", err)
		}
		server := r.listenerServer(r.certificate.roots)
		r.listener, r.server, r.listenPort = l, server, profile.ListenPort
		go func() {
			_ = server.Serve(tls.NewListener(l, server.TLSConfig))
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.server == server {
				_ = l.Close()
				r.listener, r.server, r.listenPort = nil, nil, 0
			}
		}()
	}
	return nil
}
