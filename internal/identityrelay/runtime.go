package identityrelay

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
)

const Protocol = "identity-relay"

type Options struct {
	ExitNodeID  int    `json:"exit_node_id"`
	ConnectPort uint16 `json:"connect_port,omitempty"`
}

type runtimeKey struct{}

func WithRuntime(ctx context.Context, r *Runtime) context.Context {
	return context.WithValue(ctx, runtimeKey{}, r)
}

func FromContext(ctx context.Context) *Runtime {
	r, _ := ctx.Value(runtimeKey{}).(*Runtime)
	return r
}

type endpoint struct {
	Address    string `json:"address"`
	ServerName string `json:"server_name"`
}

type nodeOptions struct {
	ManagedCertificate bool             `json:"managed_certificate,omitempty"`
	Certificate        string           `json:"certificate"`
	Key                string           `json:"key"`
	CA                 string           `json:"ca"`
	Targets            map[int]endpoint `json:"targets"`
	Listen             string           `json:"listen"`
	PublicListener     bool             `json:"public_listener"`
	Peers              map[string]int   `json:"peers"`
}

type userLease struct {
	credential string
	revoked    chan struct{}
}

// Runtime is local to one node. Managed trust comes from the HTTPS panel;
// the node private key always remains local.
type Runtime struct {
	renewal     *managedCertificatePaths
	linkChecks  map[int]LinkCheck
	certificate liveCertificate
	mu          sync.RWMutex
	byID        map[uint64]userLease
	incoming    map[int]map[uint64]chan struct{}
	byKey       map[string]uint64
	clients     map[int]Client
	peers       map[Peer]int
	listener    net.Listener
	server      *http.Server
	session     string
	userUsage   sync.Map // uint64 -> *relayUserMeter
	closed      bool
	listenPort  uint16
	listenHost  string
	managedCA   string
	active      sync.WaitGroup
}

func readProfile(path string, nodeID int) (nodeOptions, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nodeOptions{}, false, err
	}
	defer f.Close()
	decoder := json.NewDecoder(io.LimitReader(f, 1<<20))
	decoder.DisallowUnknownFields()
	var nodes map[int]nodeOptions
	if err := decoder.Decode(&nodes); err != nil {
		return nodeOptions{}, false, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nodeOptions{}, false, errors.New("unexpected data after relay configuration")
	}
	o, ok := nodes[nodeID]
	return o, ok, nil
}

func Load(path string, nodeID int) (*Runtime, error) {
	o, ok, err := readProfile(path, nodeID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	if len(o.Targets) == 0 && o.Listen == "" {
		return nil, errors.New("relay node requires a target or a listener")
	}
	var cert *tls.Certificate
	if !o.ManagedCertificate {
		pair, err := tls.LoadX509KeyPair(o.Certificate, o.Key)
		if err != nil {
			return nil, fmt.Errorf("load relay key pair: %w", err)
		}
		cert = &pair
	}
	pem, err := os.ReadFile(o.CA)
	if err != nil {
		return nil, fmt.Errorf("read relay CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid relay CA")
	}
	r := newRuntime()
	r.certificate.current.Store(cert)
	r.certificate.roots = pool
	r.certificate.client = len(o.Targets) > 0
	r.certificate.server = o.Listen != ""
	if o.ManagedCertificate {
		if !filepath.IsAbs(o.Certificate) || !filepath.IsAbs(o.Key) || filepath.Clean(o.Certificate) == filepath.Clean(o.Key) ||
			filepath.Clean(o.Certificate) == filepath.Clean(o.CA) || filepath.Clean(o.Key) == filepath.Clean(o.CA) {
			return nil, fmt.Errorf("managed relay needs distinct absolute output paths")
		}
		r.renewal = &managedCertificatePaths{node: nodeID, cert: o.Certificate, key: o.Key}
		// A missing, stale, or damaged leaf must not prevent normal ingress
		// from starting, and must not report the relay as ready.
		r.loadManagedCertificate()
	}
	for id, target := range o.Targets {
		if id <= 0 || id == nodeID || !validTarget(target.Address) || target.ServerName == "" {
			return nil, fmt.Errorf("invalid relay target %d", id)
		}
		r.clients[id] = Client{Address: target.Address, TLS: &tls.Config{
			RootCAs: pool, ServerName: target.ServerName, GetClientCertificate: r.certificate.forClient,
		}}
	}
	if o.Listen == "" {
		return r, nil
	}
	for value, source := range o.Peers {
		b, err := hex.DecodeString(value)
		if err != nil || len(b) != len(Peer{}) || source <= 0 || source == nodeID {
			return nil, errors.New("invalid relay peer public-key fingerprint")
		}
		r.peers[Peer(b)] = source
	}
	if len(r.peers) == 0 || !validTarget(o.Listen) {
		return nil, errors.New("relay listener requires explicit address and peer identities")
	}
	if !validRelayBind(o.Listen, o.PublicListener) {
		return nil, errors.New("relay listener must bind to an explicit local IP; public bindings require explicit opt-in")
	}
	l, err := net.Listen("tcp", o.Listen)
	if err != nil {
		return nil, err
	}
	if err := r.createSession(); err != nil {
		l.Close()
		return nil, err
	}
	r.listener, r.server = l, r.listenerServer(pool)
	return r, nil
}

func newRuntime() *Runtime {
	return &Runtime{byID: map[uint64]userLease{}, byKey: map[string]uint64{}, incoming: map[int]map[uint64]chan struct{}{}, clients: map[int]Client{}, peers: map[Peer]int{}}
}

func (r *Runtime) createSession() error {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	r.session = fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:])
	return nil
}

func (r *Runtime) listenerServer(pool *x509.CertPool) *http.Server {
	handler := Server{
		Authorize: func(_ context.Context, p Peer, uid uint64, _ string) (<-chan struct{}, bool) {
			return r.authorize(p, uid)
		},
		DialTarget: dialPublicTarget,
		DialPacketTarget: func(ctx context.Context, target string) (net.Conn, error) {
			return dialPublicNetwork(ctx, "udp", target)
		}, Record: func(Usage) {},
		UserCounter: r.counterForUser,
	}
	return &http.Server{
		ReadHeaderTimeout: handshakeTimeout, MaxHeaderBytes: 2048,

		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
			GetCertificate: r.certificate.forServer, ClientCAs: pool, NextProtos: []string{"http/1.1"},
			VerifyConnection: func(state tls.ConnectionState) error {
				r.mu.RLock()
				defer r.mu.RUnlock()
				if err := verifyRelayPeer(r.peers, state); err != nil {
					return err
				}
				if r.managedCA != "" {
					leaf := state.PeerCertificates[0]
					pin := Peer(sha256.Sum256(leaf.RawSubjectPublicKeyInfo))
					return leaf.VerifyHostname(fmt.Sprintf("node-%d.relay.invalid", r.peers[pin]))
				}
				return nil
			},
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			r.mu.Lock()
			if r.closed {
				r.mu.Unlock()
				http.Error(w, "relay unavailable", http.StatusServiceUnavailable)
				return
			}
			r.active.Add(1)
			r.mu.Unlock()
			defer r.active.Done()
			handler.ServeHTTP(w, req)
		}),
	}
}

// A public mapping to a private bind needs no public-listener override.
func validRelayBind(addr string, public bool) bool {
	if !validTarget(addr) {
		return false
	}
	host, _, _ := net.SplitHostPort(addr)
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.IsUnspecified() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	return ip.IsPrivate() || ip.IsLoopback() || (public && publicTarget(ip))
}

// Default TLS verification checks the CA and client-auth usage first. The
// application must still authorize the specific source and subscriber.
func verifyRelayPeer(peers map[Peer]int, state tls.ConnectionState) error {
	if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return errors.New("relay peer is not authenticated")
	}
	pin := Peer(sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo))
	if peers[pin] < 1 {
		return errors.New("relay peer is not configured")
	}
	return nil
}

func (r *Runtime) authorize(peer Peer, uid uint64) (<-chan struct{}, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	lease, ok := r.incoming[r.peers[peer]][uid]
	return lease, ok
}

func (r *Runtime) Serve() error {
	if r == nil || r.server == nil {
		return nil
	}
	err := r.server.Serve(tls.NewListener(r.listener, r.server.TLSConfig))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (r *Runtime) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.closed = true
	for _, x := range r.byID {
		close(x.revoked)
	}
	r.byID = nil
	for _, users := range r.incoming {
		for _, cancel := range users {
			close(cancel)
		}
	}
	r.incoming = nil
	r.byKey = nil
	server, listener := r.server, r.listener
	r.server, r.listener = nil, nil
	r.mu.Unlock()
	if server != nil {
		server.Close()
		listener.Close()
	}
	r.active.Wait()
}

// SetUsers receives the node's existing eligible-user snapshot. Credential
// changes invalidate pending dials and existing streams even if the ID is stable.
func (r *Runtime) SetUsers(users map[uint64]string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	for id, lease := range r.byID {
		if users[id] != lease.credential {
			close(lease.revoked)
			delete(r.byID, id)
		}
	}
	r.byKey = make(map[string]uint64, len(users))
	for id, key := range users {
		if key == "" || id == 0 {
			continue
		}
		if _, ok := r.byID[id]; !ok {
			r.byID[id] = userLease{credential: key, revoked: make(chan struct{})}
		}
		r.byKey[key] = id
	}
}

// SetIncomingUsers refreshes the independent relay-only authorization snapshot.
func (r *Runtime) SetIncomingUsers(allowed map[int][]uint64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	next := make(map[int]map[uint64]chan struct{}, len(allowed))
	for source, users := range allowed {
		if source <= 0 {
			continue
		}
		ready := make(map[uint64]chan struct{}, len(users))
		next[source] = ready
		for _, id := range users {
			if id == 0 {
				continue
			}
			if c, ok := r.incoming[source][id]; ok {
				ready[id] = c
			} else if ready[id] == nil {
				ready[id] = make(chan struct{})
			}
		}
	}
	for source, users := range r.incoming {
		for id, c := range users {
			if next[source][id] == nil {
				close(c)
			}
		}
	}
	r.incoming = next
}

func (r *Runtime) UserID(key string) uint64 {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.byKey[key]
}

// UserKey resolves an already authenticated numeric account name for kernels
// that report the configured numeric name instead of the UUID.
func (r *Runtime) UserKey(id uint64) string {
	if r == nil {
		return ""
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.byID[id].credential
}

func (r *Runtime) HasTarget(id int) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.clients[id]
	return ok
}

func (r *Runtime) Dial(ctx context.Context, exit int, uid uint64, target string, connectPort ...uint16) (net.Conn, error) {
	return r.dial(ctx, exit, uid, target, false, connectPort...)
}

func (r *Runtime) DialPacket(ctx context.Context, exit int, uid uint64, target string, connectPort ...uint16) (PacketTunnel, error) {
	conn, err := r.dial(ctx, exit, uid, target, true, connectPort...)
	if err != nil {
		return nil, err
	}
	return wrapPackets(conn, target), nil
}

func (r *Runtime) dial(ctx context.Context, exit int, uid uint64, target string, packet bool, connectPort ...uint16) (net.Conn, error) {
	if r == nil {
		return nil, errors.New("relay not configured")
	}
	r.mu.RLock()
	client, ok := r.clients[exit]
	lease, userOK := r.byID[uid]
	r.mu.RUnlock()
	if !ok || !userOK {
		return nil, errors.New("relay target or user is not authorized")
	}
	if len(connectPort) > 0 && connectPort[0] != 0 {
		// The port comes from the panel's exit node setting. The host and
		// certificate trust stay in the explicitly provisioned peer profile.
		host, _, err := net.SplitHostPort(client.Address)
		if err != nil {
			return nil, err
		}
		client.Address = net.JoinHostPort(host, strconv.Itoa(int(connectPort[0])))
	}
	dialCtx, cancel := context.WithCancel(ctx)
	stop := make(chan struct{})
	go func() {
		select {
		case <-lease.revoked:
			cancel()
		case <-stop:
		}
	}()
	client.onHandshake = func(state string) { r.recordHandshake(exit, state) }
	conn, err := client.dial(dialCtx, uid, target, packet)
	if err != nil {
		close(stop)
		cancel()
		return nil, err
	}
	wrapped := &ownedRelayConn{Conn: conn, closeFn: func() { close(stop); cancel() }}
	go func() {
		<-dialCtx.Done()
		wrapped.Close()
	}()
	return wrapped, nil
}

type ownedRelayConn struct {
	net.Conn
	closeFn func()
	once    sync.Once
}

func (c *ownedRelayConn) Close() error {
	c.once.Do(c.closeFn)
	return c.Conn.Close()
}
func (c *ownedRelayConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}

type relayUserMeter struct {
	up, down atomic.Int64
}

func (r *Runtime) counterForUser(uid uint64) func(up, down int64) {
	var meter *relayUserMeter
	if v, ok := r.userUsage.Load(uid); ok {
		meter = v.(*relayUserMeter)
	} else {
		v, _ := r.userUsage.LoadOrStore(uid, &relayUserMeter{})
		meter = v.(*relayUserMeter)
	}
	return func(up, down int64) { meter.up.Add(up); meter.down.Add(down) }
}

// Usage is cumulative per original subscriber, within one boot session.
// Failed or ambiguous reports can be retried without recharging the exit leg.
func (r *Runtime) Usage() (string, map[uint64][2]int64) {
	if r == nil || r.session == "" {
		return "", nil
	}
	sample := make(map[uint64][2]int64)
	r.userUsage.Range(func(id, value any) bool {
		m := value.(*relayUserMeter)
		if totals := [2]int64{m.up.Load(), m.down.Load()}; totals != [2]int64{} {
			sample[id.(uint64)] = totals
		}
		return true
	})
	return r.session, sample
}

var blockedV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
}
var publicV6 = netip.MustParsePrefix("2000::/3")
var blockedV6 = []netip.Prefix{
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

func publicTarget(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	ranges := blockedV4
	if ip.Is6() {
		if !publicV6.Contains(ip) {
			return false
		}
		ranges = blockedV6
	}
	for _, p := range ranges {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func dialPublicTarget(ctx context.Context, target string) (net.Conn, error) {
	dialer := publicTCPDialer()
	return dialer.DialContext(ctx, "tcp", target)
}

func publicTCPDialer() net.Dialer {
	return net.Dialer{
		// Let Go resolve the hostname and race address families. Control runs
		// before each connect with the concrete address that socket will use,
		// so every attempt still passes the relay's public-destination policy.
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(host)
			if err != nil || !publicTarget(ip) {
				return errors.New("relay destination is not a public address")
			}
			return nil
		},
	}
}

func dialPublicNetwork(ctx context.Context, network string, target string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for _, ip := range addrs {
		if !publicTarget(ip) {
			continue
		}
		// Dial the validated address, never resolve the hostname again.
		c, err := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
	}
	return nil, errors.New("relay has no reachable public destination")
}

func (r *Runtime) HasListener() bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.listener != nil && !r.closed
}

func (r *Runtime) Readiness() (bool, []int) {
	if r == nil {
		return false, nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return false, nil
	}
	if r.renewal != nil && !r.managedCertificateUsable() {
		return false, nil
	}
	targets := make([]int, 0, len(r.clients))
	for id := range r.clients {
		targets = append(targets, id)
	}
	sort.Ints(targets)
	return r.listener != nil, targets
}
