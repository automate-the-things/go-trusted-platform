//go:build integration

// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package sdn

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	api "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/server"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/deviceverdict"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/anycast"
)

// The anycast lab: two gateways, each a platform BGP speaker driven by its
// own anycast Originator, peer with one upstream GoBGP router, which dials
// both from 127.0.0.2, and with each other over a mesh session. The mesh
// is what lets a gateway see the other announcer: the upstream advertises
// only its best path, so the gateway whose path it prefers never learns of
// the other through it and would hold its prefix as the last announcer.
// The gateways use distinct ASNs so each accepts the other's path.
const (
	acUpstreamAddress = "127.0.0.2"
	acUpstreamASN     = 64513

	acInterval      = 100 * time.Millisecond
	acFailThreshold = 3
	acPassThreshold = 2
	acHoldDown      = 300 * time.Millisecond
	acVerdictMaxAge = 2 * time.Second
	acVerifierGrace = 30 * time.Second

	// acPropagateBound is the time a withdrawal's UPDATE has to leave the
	// upstream's table once the owner has withdrawn.
	acPropagateBound = 2 * time.Second
	// acWithdrawBound is the configured time a hard gate (failed verdict,
	// expired permit, stale verdict) has to withdraw: the next round, plus
	// the UPDATE's trip to the upstream.
	acWithdrawBound = 2*acInterval + acPropagateBound
	acSessionBound  = 30 * time.Second
	acPoll          = 25 * time.Millisecond
)

var acPrefix = netip.MustParsePrefix("203.0.113.0/24")

// acGatewaySpec names one gateway of the lab.
type acGatewaySpec struct {
	name     string
	address  string
	routerID string
	asn      uint32
	deviceID uint64
}

var (
	acGatewayA = acGatewaySpec{name: "a", address: "127.0.0.1", routerID: "192.0.2.11", asn: 64512, deviceID: 1}
	acGatewayB = acGatewaySpec{name: "b", address: "127.0.0.3", routerID: "192.0.2.13", asn: 64514, deviceID: 2}
)

// acVerdicts is a Verifier that re-attests the gateway on every read while
// it is up: each read returns a verdict recorded now. Down, it is
// unreachable.
type acVerdicts struct {
	mu     sync.Mutex
	passed bool
	down   bool
	// last is the attestation time of the last verdict served.
	last time.Time
	// now is the clock verdicts are recorded by; nil is the wall clock.
	now func() time.Time
}

func (v *acVerdicts) LatestDeviceVerdict(_ context.Context, deviceID uint64) (*deviceverdict.RecordedDeviceVerdict, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.down {
		return nil, errors.New("dial verifier: connection refused")
	}
	if v.now != nil {
		v.last = v.now()
	} else {
		v.last = time.Now()
	}
	return &deviceverdict.RecordedDeviceVerdict{
		Verdict:    deviceverdict.DeviceVerdict{DeviceID: deviceID, Passed: v.passed, BaselineSource: "signed"},
		RecordedAt: v.last,
	}, nil
}

func (v *acVerdicts) set(passed bool) {
	v.mu.Lock()
	v.passed = passed
	v.mu.Unlock()
}

// outage takes the Verifier down and returns the attestation time of the
// last verdict it served: the verdict the owner carries through the outage.
func (v *acVerdicts) outage() time.Time {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.down = true
	return v.last
}

// acClock is a clock the test sets: the owner judges a round, and the
// Verifier records a verdict, at the time it holds.
type acClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *acClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *acClock) set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

// acCheck is a health check the test fails at will.
type acCheck struct{ failing atomic.Bool }

func (c *acCheck) Name() string { return "upstream-probe" }
func (c *acCheck) Check(context.Context) error {
	if c.failing.Load() {
		return errors.New("probe timed out")
	}
	return nil
}

// acPermits serves the signed announce permit the test last set.
type acPermits struct {
	mu sync.Mutex
	sp *anycast.SignedPermit
}

func (p *acPermits) Permit(context.Context) (*anycast.SignedPermit, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sp, nil
}

func (p *acPermits) set(sp anycast.SignedPermit) {
	p.mu.Lock()
	p.sp = &sp
	p.mu.Unlock()
}

// acSignPermit signs a permit for gateway a's prefix valid until notAfter.
func acSignPermit(priv ed25519.PrivateKey, notAfter time.Time) anycast.SignedPermit {
	return anycast.SignPermit(anycast.Permit{
		Prefix: acPrefix, Holder: acGatewayA.name,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
	}, priv)
}

// acCountingRouter counts the owner's withdraws, and those the speaker
// refused: the owner is the only author of a withdraw, so a withdraw it did
// not issue shows here as zero.
type acCountingRouter struct {
	anycast.Router
	withdraws       atomic.Int32
	failedWithdraws atomic.Int32
}

func (r *acCountingRouter) Withdraw(ctx context.Context, prefix netip.Prefix) error {
	r.withdraws.Add(1)
	err := r.Router.Withdraw(ctx, prefix)
	if err != nil {
		r.failedWithdraws.Add(1)
	}
	return err
}

// acGateway is one running gateway of the lab.
type acGateway struct {
	spec acGatewaySpec
	// port is the speaker's listener; peers dial dialPort, which is port
	// unless a wire proxy stands in front of the gateway.
	port     uint16
	dialPort uint16
	proxy    *acWireProxy
	// mesh is the other gateway; dialsMesh makes this side open the
	// session between them.
	mesh      *acGateway
	dialsMesh bool
	// child is the routing child's process when it runs in its own; its
	// speaker and owner are then out of reach.
	child *exec.Cmd
	// The routing child: its speaker and its anycast owner, both replaced
	// when the child restarts.
	server    bgp.BGPServerInterface
	router    *acCountingRouter
	owner     *anycast.Originator
	stopOwner func()
	mod       func(*anycast.Config, *anycast.Deps)
	// announcers is the view of the other announcers the owner reads.
	announcers anycast.AnnouncerView
	verdicts   *acVerdicts
	check      *acCheck
}

type acLab struct {
	upstream bgp.BGPServerInterface
	a, b     *acGateway
}

// acLabOptions shapes the lab: modA adjusts gateway a's owner,
// wireProxyA puts a wire proxy between gateway a and both its peers, and
// childA runs gateway a's routing child in its own process, behind the
// wire proxy, so the test can kill it.
type acLabOptions struct {
	modA       func(*anycast.Config, *anycast.Deps)
	wireProxyA bool
	childA     bool
}

// newAnycastLab starts the upstream and both gateways and waits until the
// upstream holds the prefix from both.
func newAnycastLab(t *testing.T, opts acLabOptions) *acLab {
	t.Helper()
	a := &acGateway{spec: acGatewayA, port: acFreePort(t, acGatewayA.address)}
	b := &acGateway{spec: acGatewayB, port: acFreePort(t, acGatewayB.address)}
	a.dialPort, b.dialPort = a.port, b.port
	if opts.wireProxyA || opts.childA {
		a.proxy = acStartWireProxy(t, a)
		a.dialPort = a.proxy.port
	}
	a.mesh, b.mesh, b.dialsMesh = b, a, true
	lab := &acLab{upstream: acStartUpstream(t, a, b), a: a, b: b}
	if opts.childA {
		require.Nil(t, opts.modA, "a routing child in its own process takes no owner adjustments")
		acStartIsolatedGateway(t, a)
	} else {
		acStartGateway(t, a, opts.modA)
	}
	acStartGateway(t, b, nil)
	lab.awaitAnnouncers(t, acSessionBound, a, b)
	return lab
}

// acWireProxy stands between a gateway and its peers on the wire. It dials
// the gateway from the address each peer dialed from, so the gateway sees
// its configured neighbors. It reads every message the gateway sends on
// every session until the gateway's end of the transport ends, counting
// them, NOTIFICATIONs and UPDATEs that withdraw a route apart; sever closes
// every session's TCP connection.
type acWireProxy struct {
	port          uint16
	target        string
	mu            sync.Mutex
	conns         map[net.Conn]struct{}
	relays        map[*acRelay]struct{}
	down          bool
	messages      atomic.Int32
	notifications atomic.Int32
	withdrawals   atomic.Int32
	// open counts the sessions whose gateway side is still being read;
	// cut counts those the proxy closed before the gateway's side ended.
	open atomic.Int32
	cut  atomic.Int32
	// holdPeer, while open, keeps each new relay's copy of the peer's side
	// from starting: what the peer sends, its end included, stays unread.
	holdPeer chan struct{}
}

// acRelay is one session through the wire proxy: what the gateway sent on
// it alone, so a check on the sessions that matter is not swayed by an
// earlier connection attempt's messages. done closes once the gateway's
// side has been read to its end; peerDone closes once the peer's side has
// been read to its end, which can be long before done: the gateway's side
// is still read after the peer has gone. peerConn is the proxy's socket to
// the peer, whose TCP state shows the peer's end before the copy reads it.
type acRelay struct {
	messages      atomic.Int32
	notifications atomic.Int32
	withdrawals   atomic.Int32
	cut           atomic.Bool
	done          chan struct{}
	peerDone      chan struct{}
	peerConn      net.Conn
	// peer is the address the peer dialed from: which neighbor's session
	// the relay carries.
	peer string
}

// BGP message and path attribute types (RFC 4271, RFC 4760).
const (
	acBGPUpdate       = 2
	acBGPNotification = 3
	acBGPMPUnreach    = 15
)

func acStartWireProxy(t *testing.T, g *acGateway) *acWireProxy {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(g.spec.address, "0"))
	require.NoError(t, err)
	p := &acWireProxy{
		port:   uint16(listener.Addr().(*net.TCPAddr).Port),
		target: net.JoinHostPort(g.spec.address, strconv.Itoa(int(g.port))),
		conns:  map[net.Conn]struct{}{},
		relays: map[*acRelay]struct{}{},
	}
	go func() {
		for {
			peer, err := listener.Accept()
			if err != nil {
				return
			}
			go p.relay(peer)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		p.sever()
	})
	return p
}

func (p *acWireProxy) relay(peer net.Conn) {
	from := peer.RemoteAddr().(*net.TCPAddr).IP
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: from}, Timeout: time.Second}
	gateway, err := dialer.Dial("tcp", p.target)
	if err != nil {
		_ = peer.Close()
		return
	}
	r := &acRelay{peer: from.String(), peerConn: peer, done: make(chan struct{}), peerDone: make(chan struct{})}
	hold, ok := p.track(r, peer, gateway)
	if !ok {
		_ = peer.Close()
		_ = gateway.Close()
		return
	}
	// The peer's side ending only half-closes the gateway's: closing both
	// here could cut the gateway's side while the reader still has its
	// last messages to read. The reader closes the session once the
	// gateway's transport ends.
	go func() {
		if hold != nil {
			<-hold
		}
		_, _ = io.Copy(gateway, peer)
		// Closed before the gateway sees the half-close, so a gateway that
		// has read the peer's end always finds peerDone closed.
		close(r.peerDone)
		acCloseWrite(gateway)
	}()
	go func() {
		defer close(r.done)
		p.relayFromGateway(r, peer, gateway)
		p.drop(r, peer, gateway)
	}()
}

// relayFromGateway forwards the gateway's messages one at a time,
// counting them.
func (p *acWireProxy) relayFromGateway(r *acRelay, peer, gateway net.Conn) {
	header := make([]byte, 19)
	forward := true
	for {
		if _, err := io.ReadFull(gateway, header); err != nil {
			p.ended(r, err)
			return
		}
		length := int(binary.BigEndian.Uint16(header[16:18]))
		if length < len(header) {
			return
		}
		msg := make([]byte, length)
		copy(msg, header)
		if _, err := io.ReadFull(gateway, msg[len(header):]); err != nil {
			p.ended(r, err)
			return
		}
		p.messages.Add(1)
		r.messages.Add(1)
		switch header[18] {
		case acBGPNotification:
			p.notifications.Add(1)
			r.notifications.Add(1)
		case acBGPUpdate:
			if acWithdraws(msg[len(header):]) {
				p.withdrawals.Add(1)
				r.withdrawals.Add(1)
			}
		}
		// A peer that is gone stops the forwarding, not the reading: what
		// the gateway sends to the end is still inspected.
		if forward {
			if _, err := peer.Write(msg); err != nil {
				forward = false
			}
		}
	}
}

// acCloseWrite half-closes a TCP connection: no more is sent on it, and
// what the other end sends can still be read.
func acCloseWrite(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
		return
	}
	_ = c.Close()
}

// ended records how the gateway's side of a session ended: closed by the
// proxy, not by the gateway's transport, counts as cut.
func (p *acWireProxy) ended(r *acRelay, err error) {
	if errors.Is(err, net.ErrClosed) {
		p.cut.Add(1)
		r.cut.Store(true)
	}
}

// acWithdraws reports whether an UPDATE body withdraws a route: in its
// Withdrawn Routes, or in an MP_UNREACH_NLRI attribute that carries any.
func acWithdraws(body []byte) bool {
	if len(body) < 2 {
		return false
	}
	if binary.BigEndian.Uint16(body[:2]) > 0 {
		return true
	}
	body = body[2:]
	if len(body) < 2 {
		return false
	}
	attrs := body[2:]
	if n := int(binary.BigEndian.Uint16(body[:2])); n < len(attrs) {
		attrs = attrs[:n]
	}
	for len(attrs) >= 3 {
		flags, typ := attrs[0], attrs[1]
		hdr, n := 3, int(attrs[2])
		if flags&0x10 != 0 {
			if len(attrs) < 4 {
				return false
			}
			hdr, n = 4, int(binary.BigEndian.Uint16(attrs[2:4]))
		}
		// AFI and SAFI alone are an End-of-RIB marker, not a withdrawal.
		if typ == acBGPMPUnreach && n > 3 {
			return true
		}
		if hdr+n > len(attrs) {
			return false
		}
		attrs = attrs[hdr+n:]
	}
	return false
}

// track adds the relay to the live set, and returns the hold its copy of
// the peer's side waits on, if any; false if the proxy is severed.
func (p *acWireProxy) track(r *acRelay, conns ...net.Conn) (<-chan struct{}, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down {
		return nil, false
	}
	for _, c := range conns {
		p.conns[c] = struct{}{}
	}
	// The relay counts as open from here until drop, under the same lock
	// as the set live reads, so open always equals the relays live lists.
	p.relays[r] = struct{}{}
	p.open.Add(1)
	return p.holdPeer, true
}

func (p *acWireProxy) drop(r *acRelay, conns ...net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
		delete(p.conns, c)
	}
	delete(p.relays, r)
	p.open.Add(-1)
}

// live lists the sessions whose gateway side is still being read.
func (p *acWireProxy) live() []*acRelay {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]*acRelay, 0, len(p.relays))
	for r := range p.relays {
		out = append(out, r)
	}
	return out
}

// sever closes every relayed connection and refuses new ones.
func (p *acWireProxy) sever() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.down = true
	for c := range p.conns {
		_ = c.Close()
		delete(p.conns, c)
	}
}

func acStartUpstream(t *testing.T, gateways ...*acGateway) bgp.BGPServerInterface {
	t.Helper()
	ctx := context.Background()
	srv := bgp.NewGoBGPServerAdapter(server.NewBgpServer())
	require.NoError(t, srv.Start())
	t.Cleanup(func() { srv.Stop() })
	require.NoError(t, srv.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{
		Asn: acUpstreamASN, RouterId: "192.0.2.12", ListenPort: -1,
	}}))
	ipv4 := &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST}
	for _, g := range gateways {
		require.NoError(t, srv.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
			Conf:      &api.PeerConf{NeighborAddress: g.spec.address, PeerAsn: g.spec.asn},
			Transport: &api.Transport{LocalAddress: acUpstreamAddress, RemotePort: uint32(g.dialPort)},
			Timers:    &api.Timers{Config: &api.TimersConfig{ConnectRetry: 1}},
			AfiSafis:  []*api.AfiSafi{{Config: &api.AfiSafiConfig{Family: ipv4, Enabled: true}}},
		}}))
	}
	return srv
}

// acStartSpeaker starts a platform speaker for the gateway, peered
// passively with the upstream and with the other gateway over the mesh
// session (one side dials), importing and exporting every prefix.
func acStartSpeaker(t *testing.T, g *acGateway) (*bgp.Speaker, bgp.BGPServerInterface) {
	t.Helper()
	ctx := context.Background()
	srv := acMeshServer{
		BGPServerInterface: bgp.NewGoBGPServerAdapter(server.NewBgpServer()),
		local:              g.spec.address,
		remote:             g.mesh.spec.address,
		remotePort:         uint32(g.mesh.dialPort),
	}
	off := false
	cfg := &bgp.BGPConfig{
		RouterID:        netip.MustParseAddr(g.spec.routerID),
		ASN:             g.spec.asn,
		ListenPort:      g.port,
		ListenAddresses: []netip.Addr{netip.MustParseAddr(g.spec.address)},
		EnabledFamilies: []bgp.AddressFamily{bgp.AFamilyIPv4Unicast},
		GracefulRestart: &off,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	sp, err := bgp.NewSpeaker(cfg, logger, bgp.WithBGPServer(srv))
	require.NoError(t, err)
	require.NoError(t, sp.Start(ctx))
	t.Cleanup(func() { srv.Stop() })
	acceptAll := bgp.PeerPolicyConfig{ImportDefaultAccept: true, ExportDefaultAccept: true}
	ipv4 := []bgp.AddressFamily{bgp.AFamilyIPv4Unicast}
	require.NoError(t, sp.AddPeer(ctx, &bgp.NeighborConfig{
		Address: netip.MustParseAddr(acUpstreamAddress), ASN: acUpstreamASN,
		PassiveMode: true, EnabledFamilies: ipv4, Policy: acceptAll,
	}))
	require.NoError(t, sp.AddPeer(ctx, &bgp.NeighborConfig{
		Address: netip.MustParseAddr(g.mesh.spec.address), ASN: g.mesh.spec.asn, ConnectRetry: 1,
		PassiveMode: !g.dialsMesh, EnabledFamilies: ipv4, Policy: acceptAll,
	}))
	return sp, srv
}

// acMeshServer points the gateway's outgoing mesh session at the other
// gateway's test port and source address; the speaker's own config has no
// remote port because production sessions use 179.
type acMeshServer struct {
	bgp.BGPServerInterface
	local      string
	remote     string
	remotePort uint32
}

func (m acMeshServer) AddPeer(ctx context.Context, req *api.AddPeerRequest) error {
	if req.GetPeer().GetConf().GetNeighborAddress() == m.remote {
		if req.Peer.Transport == nil {
			req.Peer.Transport = &api.Transport{}
		}
		req.Peer.Transport.RemotePort = m.remotePort
		req.Peer.Transport.LocalAddress = m.local
	}
	return m.BGPServerInterface.AddPeer(ctx, req)
}

// acStartGateway starts the gateway's routing child. The verifier and the
// health check stand outside the child and outlive its restarts.
func acStartGateway(t *testing.T, g *acGateway, mod func(*anycast.Config, *anycast.Deps)) {
	t.Helper()
	g.verdicts = &acVerdicts{passed: true}
	g.check = &acCheck{}
	g.mod = mod
	acStartRoutingChild(t, g)
}

// acStartRoutingChild starts the gateway's routing child as gatewayd does:
// a fresh speaker and a fresh anycast owner on it, which counts its
// withdraws on a fresh router. The owner runs until stopOwner or the end of
// the test; ending it withdraws nothing.
func acStartRoutingChild(t *testing.T, g *acGateway) {
	t.Helper()
	sp, srv := acStartSpeaker(t, g)
	g.server = srv
	g.router = &acCountingRouter{Router: anycast.SpeakerRouter{Speaker: sp}}
	cfg := anycast.Config{
		Prefix: acPrefix, OriginASN: g.spec.asn, DeviceID: g.spec.deviceID, Holder: g.spec.name,
		Interval: acInterval, FailThreshold: acFailThreshold, PassThreshold: acPassThreshold,
		HoldDown: acHoldDown, VerdictMaxAge: acVerdictMaxAge, VerdictClockSkew: time.Second,
		VerifierGrace: acVerifierGrace,
	}
	deps := anycast.Deps{
		Router:     g.router,
		Verdicts:   g.verdicts,
		Announcers: anycast.SpeakerView{Speaker: sp, LocalASN: g.spec.asn},
		Checks:     []anycast.HealthCheck{g.check},
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if g.mod != nil {
		g.mod(&cfg, &deps)
	}
	owner, err := anycast.NewOriginator(cfg, deps)
	require.NoError(t, err)
	g.owner = owner
	g.announcers = deps.Announcers
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = owner.Run(ctx)
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
	g.stopOwner = stop
	t.Cleanup(stop)
}

// acRoutingChildEnv carries the listener and mesh ports to the isolated
// routing child; a test binary started without it runs no child.
const acRoutingChildEnv = "ANYCAST_LAB_ROUTING_CHILD"

// acStartIsolatedGateway starts gateway a's routing child in its own
// process: this test binary, running TestAnycastOrigination_RoutingChild
// on the gateway's ports. The verifier and the health check for the child
// gatewayd later restarts in place stand ready outside it.
func acStartIsolatedGateway(t *testing.T, g *acGateway) {
	t.Helper()
	g.verdicts = &acVerdicts{passed: true}
	g.check = &acCheck{}
	exe, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.Command(exe, "-test.run=^TestAnycastOrigination_RoutingChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%d:%d", acRoutingChildEnv, g.port, g.mesh.dialPort))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	// The child runs until it is killed or its stdin closes with the test.
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	g.child = cmd
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("routing child output:\n%s", out.String())
		}
	})
}

// TestAnycastOrigination_RoutingChild is the isolated routing child of the
// crash case: gateway a's speaker and anycast owner, run until the parent
// test kills the process. Run without the parent's environment it skips.
func TestAnycastOrigination_RoutingChild(t *testing.T) {
	ports := os.Getenv(acRoutingChildEnv)
	if ports == "" {
		t.Skip("runs only as the routing child the crash case starts")
	}
	listen, mesh, ok := strings.Cut(ports, ":")
	require.True(t, ok, "malformed %s=%q", acRoutingChildEnv, ports)
	port, err := strconv.ParseUint(listen, 10, 16)
	require.NoError(t, err)
	meshPort, err := strconv.ParseUint(mesh, 10, 16)
	require.NoError(t, err)
	g := &acGateway{spec: acGatewayA, port: uint16(port), mesh: &acGateway{spec: acGatewayB, dialPort: uint16(meshPort)}}
	acStartGateway(t, g, nil)
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// announcers returns the gateway addresses the upstream holds a path to
// the prefix from that the gateway itself originated; a path a gateway
// only relays from the other over the mesh is not its announcement.
func (l *acLab) announcers(t *testing.T) map[string]bool {
	t.Helper()
	return acAnnouncers(l.paths(t))
}

// paths returns every path the upstream holds to the prefix, relayed ones
// included.
func (l *acLab) paths(t acTB) []*api.Path {
	t.Helper()
	var got []*api.Path
	err := l.upstream.ListPath(context.Background(), &api.ListPathRequest{
		TableType: api.TableType_TABLE_TYPE_GLOBAL,
		Family:    &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST},
	}, func(dest *api.Destination) {
		if dest.GetPrefix() == acPrefix.String() {
			got = append(got, dest.GetPaths()...)
		}
	})
	require.NoError(t, err)
	return got
}

// acAnnouncers returns the neighbors that originated one of the paths.
func acAnnouncers(paths []*api.Path) map[string]bool {
	got := map[string]bool{}
	for _, p := range paths {
		if acOriginatedByNeighbor(p) {
			got[p.GetNeighborIp()] = true
		}
	}
	return got
}

// acDescribePaths names each path by its neighbor and AS path.
func acDescribePaths(paths []*api.Path) string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		var asns []uint32
		for _, attr := range p.GetPattrs() {
			for _, seg := range attr.GetAsPath().GetSegments() {
				asns = append(asns, seg.GetNumbers()...)
			}
		}
		out = append(out, fmt.Sprintf("%s via %v", p.GetNeighborIp(), asns))
	}
	return "[" + strings.Join(out, ", ") + "]"
}

// acOriginatedByNeighbor reports whether the path's AS path is one ASN: the
// neighbor that sent it originated it.
func acOriginatedByNeighbor(p *api.Path) bool {
	n := 0
	for _, attr := range p.GetPattrs() {
		if asPath := attr.GetAsPath(); asPath != nil {
			for _, seg := range asPath.GetSegments() {
				n += len(seg.GetNumbers())
			}
		}
	}
	return n == 1
}

// acSession is the upstream's session with one gateway: a session that
// drops and comes back has a later uptime and one more flop.
type acSession struct {
	state  api.PeerState_SessionState
	uptime time.Time
	flops  uint32
}

// acPeerSession is the session srv holds with the peer at address; a
// peer srv does not list reads as UNSPECIFIED. A read error fails.
func acPeerSession(t acTB, srv bgp.BGPServerInterface, address string) acSession {
	t.Helper()
	got := acSession{state: api.PeerState_SESSION_STATE_UNSPECIFIED}
	require.NoError(t, srv.ListPeer(context.Background(), &api.ListPeerRequest{Address: address}, func(p *api.Peer) {
		got = acSession{
			state:  p.GetState().GetSessionState(),
			uptime: p.GetTimers().GetState().GetUptime().AsTime(),
			flops:  p.GetState().GetFlops(),
		}
	}))
	return got
}

func (l *acLab) upstreamSession(t *testing.T, g *acGateway) acSession {
	t.Helper()
	got := acPeerSession(t, l.upstream, g.spec.address)
	require.NotEqual(t, api.PeerState_SESSION_STATE_UNSPECIFIED, got.state, "the upstream has no peer %s", g.spec.address)
	return got
}

// acEstablished is a gateway's two BGP sessions as awaitSessionsEstablished
// found them ESTABLISHED: the upstream's with it and the other gateway's
// over the mesh, each as its peer sees it, and, behind the wire proxy, the
// relay carrying each one.
type acEstablished struct {
	upstream, mesh           acSession
	upstreamRelay, meshRelay *acRelay
}

// relays lists the relays carrying the two sessions, none without a proxy.
func (e acEstablished) relays() []*acRelay {
	if e.upstreamRelay == nil {
		return nil
	}
	return []*acRelay{e.upstreamRelay, e.meshRelay}
}

// awaitSessionsEstablished waits up to bound until both of the gateway's
// BGP sessions are ESTABLISHED and returns them. A gateway behind the wire
// proxy is ready only once the proxy relays exactly those two sessions,
// one from each peer's address, and each relay is tied to the session it
// carries: both sessions read the same, still ESTABLISHED with no flop,
// before and after the relays are listed, and the relays are still live.
// A session that drops in between, and a retry that takes its relay's
// place, are waited out, not counted. A read error fails.
func (l *acLab) awaitSessionsEstablished(t *testing.T, bound time.Duration, g *acGateway) acEstablished {
	t.Helper()
	deadline := time.Now().Add(bound)
	poll := time.NewTicker(acPoll)
	defer poll.Stop()
	for {
		got, ok, why := l.sampleSessions(t, g)
		if ok {
			return got
		}
		if time.Now().After(deadline) {
			require.FailNow(t, "the gateway's sessions did not establish", "gateway %s after %s: %s", g.spec.name, bound, why)
		}
		<-poll.C
	}
}

// sampleSessions reads the gateway's two sessions, the relays carrying
// them and the sessions again; ok only if both reads agree, both sessions
// are ESTABLISHED, and the proxy relays exactly one live session from each
// peer's address, the same before and after the second read.
func (l *acLab) sampleSessions(t acTB, g *acGateway) (acEstablished, bool, string) {
	t.Helper()
	read := func() (acSession, acSession) {
		return acPeerSession(t, l.upstream, g.spec.address), acPeerSession(t, g.mesh.server, g.spec.address)
	}
	upstream, mesh := read()
	got := acEstablished{upstream: upstream, mesh: mesh}
	var live []*acRelay
	if g.proxy != nil {
		live = g.proxy.live()
		for _, r := range live {
			switch r.peer {
			case acUpstreamAddress:
				if got.upstreamRelay != nil {
					return got, false, fmt.Sprintf("two sessions relayed from the upstream, %d in all", len(live))
				}
				got.upstreamRelay = r
			case g.mesh.spec.address:
				if got.meshRelay != nil {
					return got, false, fmt.Sprintf("two sessions relayed from %s, %d in all", g.mesh.spec.name, len(live))
				}
				got.meshRelay = r
			default:
				return got, false, fmt.Sprintf("a session relayed from %s", r.peer)
			}
		}
		if got.upstreamRelay == nil || got.meshRelay == nil {
			return got, false, fmt.Sprintf("%d sessions relayed, not one from each peer", len(live))
		}
	}
	if upstream.state != api.PeerState_SESSION_STATE_ESTABLISHED || mesh.state != api.PeerState_SESSION_STATE_ESTABLISHED {
		return got, false, fmt.Sprintf("upstream session %s, mesh session %s", upstream.state, mesh.state)
	}
	if again, meshAgain := read(); again != upstream || meshAgain != mesh {
		return got, false, "a session changed while its relay was read"
	}
	if g.proxy != nil {
		if why := acRelaysIntact(g.proxy.live(), live); why != "" {
			return got, false, "while the sessions were read, " + why
		}
	}
	return got, true, ""
}

// requireSessionsUnchanged fails if either of the gateway's sessions is no
// longer the one awaitSessionsEstablished returned, ESTABLISHED with no
// flop since, or if its relay is no longer the one carrying it: a dropped
// session's NOTIFICATION or withdrawal would then go unread.
func (l *acLab) requireSessionsUnchanged(t acTB, g *acGateway, est acEstablished) {
	t.Helper()
	require.Equal(t, est.upstream, acPeerSession(t, l.upstream, g.spec.address), "the upstream's session with gateway %s changed", g.spec.name)
	require.Equal(t, est.mesh, acPeerSession(t, g.mesh.server, g.spec.address), "the mesh session with gateway %s changed", g.spec.name)
	if g.proxy == nil {
		return
	}
	// Checked after the session states are read: a peer that closed its
	// session after its state was read shows here, even while the relay is
	// still live and draining the gateway's side.
	if why := acRelaysIntact(g.proxy.live(), est.relays()); why != "" {
		require.FailNow(t, "an established session of gateway "+g.spec.name+" is no longer intact", why)
	}
}

// acRelaysIntact says why the relays est are not still carrying the
// sessions they carried, or "" if they are: live must hold exactly est, and
// neither side of any of them may have ended. A relay stays live, with done
// open, while the gateway's side drains after the peer has gone, so the
// peer's side is checked on its own, down to its socket's TCP state: the
// copy of the peer's side can still be forwarding, or not yet scheduled,
// when the peer has closed.
func acRelaysIntact(live, est []*acRelay) string {
	if !acSameRelays(live, est) {
		return "the wire proxy no longer relays exactly the established sessions"
	}
	for _, r := range est {
		select {
		case <-r.done:
			return fmt.Sprintf("the relay of the session from %s ended", r.peer)
		default:
		}
		if r.peerGone() {
			return fmt.Sprintf("the peer %s closed its side of the session", r.peer)
		}
	}
	return ""
}

// peerGone reports whether the peer has ended its side of the session: the
// copy toward the gateway has read its end, or the kernel has already taken
// the peer's FIN or RST on the proxy's socket while the copy has yet to read
// it, still forwarding what came before or not yet scheduled. A socket whose
// state cannot be read counts as gone.
func (r *acRelay) peerGone() bool {
	select {
	case <-r.peerDone:
		return true
	default:
	}
	state, err := acTCPState(r.peerConn)
	return err != nil || state != unix.BPF_TCP_ESTABLISHED
}

// acTCPState reads the kernel's TCP state of the connection.
func acTCPState(c net.Conn) (uint8, error) {
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return 0, fmt.Errorf("%T is not a TCP connection", c)
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return 0, err
	}
	var info *unix.TCPInfo
	var infoErr error
	if err := raw.Control(func(fd uintptr) {
		info, infoErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil {
		return 0, err
	}
	if infoErr != nil {
		return 0, infoErr
	}
	return info.State, nil
}

// acSameRelays reports whether a and b list the same relays.
func acSameRelays(a, b []*acRelay) bool {
	if len(a) != len(b) {
		return false
	}
	set := map[*acRelay]bool{}
	for _, r := range a {
		set[r] = true
	}
	for _, r := range b {
		if !set[r] {
			return false
		}
	}
	return true
}

// awaitAnnouncers waits up to bound until the upstream holds the prefix
// from exactly the given gateways.
func (l *acLab) awaitAnnouncers(t *testing.T, bound time.Duration, want ...*acGateway) {
	t.Helper()
	l.awaitAnnouncersWhile(t, bound, nil, want...)
}

// awaitAnnouncersWhile is awaitAnnouncers that also runs each on every
// poll, so a condition that must hold while the upstream converges is
// asserted throughout.
func (l *acLab) awaitAnnouncersWhile(t *testing.T, bound time.Duration, each func(), want ...*acGateway) {
	t.Helper()
	wantSet := map[string]bool{}
	for _, g := range want {
		wantSet[g.spec.address] = true
	}
	l.awaitUpstream(t, bound, each, fmt.Sprintf("%s from exactly %v", acPrefix, wantSet), func(paths []*api.Path) bool {
		return acSameSet(acAnnouncers(paths), wantSet)
	})
}

// awaitNoRoute waits up to bound until the upstream holds no path to the
// prefix at all: neither one a gateway originated nor one it relays from
// the other over the mesh.
func (l *acLab) awaitNoRoute(t *testing.T, bound time.Duration) {
	t.Helper()
	l.awaitUpstream(t, bound, nil, fmt.Sprintf("no path to %s", acPrefix), func(paths []*api.Path) bool {
		return len(paths) == 0
	})
}

// awaitUpstream waits up to bound until the upstream's paths to the prefix
// match, running each on every poll. A snapshot counts only if it was
// observed by the deadline: the time taken once the RIB read returns is
// compared with it, so a match that a late poll or a slow read sees past
// the deadline fails the bound.
func (l *acLab) awaitUpstream(t acTB, bound time.Duration, each func(), want string, match func([]*api.Path) bool) {
	t.Helper()
	deadline := time.Now().Add(bound)
	poll := time.NewTicker(acPoll)
	defer poll.Stop()
	for {
		if each != nil {
			each()
		}
		paths := l.paths(t)
		observedAt := time.Now()
		if observedAt.After(deadline) {
			require.FailNow(t, "the upstream did not converge", "want %s within %s, got %s %s past the deadline (%s)",
				want, bound, acDescribePaths(paths), observedAt.Sub(deadline), l.ownerStatuses())
		}
		if match(paths) {
			return
		}
		<-poll.C
	}
}

// ownerStatuses describes both gateways' owners for a failure message; a
// gateway whose routing child runs in its own process has none here.
func (l *acLab) ownerStatuses() string {
	describe := func(g *acGateway) string {
		if g.owner == nil {
			return "in a child process"
		}
		return fmt.Sprintf("%+v", g.owner.Status())
	}
	return fmt.Sprintf("owner a: %s, owner b: %s", describe(l.a), describe(l.b))
}

// awaitNoOtherAnnouncer waits up to bound until the gateway's owner, reading
// its own RIB, sees no other announcer of the prefix. A read error fails.
func (g *acGateway) awaitNoOtherAnnouncer(t *testing.T, bound time.Duration) {
	t.Helper()
	deadline := time.Now().Add(bound)
	poll := time.NewTicker(acPoll)
	defer poll.Stop()
	for {
		got, err := g.announcers.Announcers(context.Background(), acPrefix)
		require.NoError(t, err, "gateway %s could not list the announcers of %s", g.spec.name, acPrefix)
		if len(got) == 0 {
			return
		}
		if time.Now().After(deadline) {
			require.FailNow(t, "the gateway still sees another announcer",
				"gateway %s sees %+v for %s after %s", g.spec.name, got, acPrefix, bound)
		}
		<-poll.C
	}
}

// awaitAnnouncerFrom waits up to bound until the gateway's owner, reading its
// own RIB, holds the prefix learned directly from gateway from: a path whose
// source is from's mesh neighbor address and whose origin is from's ASN. The
// same route relayed by the upstream does not count. A read error fails.
func (g *acGateway) awaitAnnouncerFrom(t *testing.T, bound time.Duration, from *acGateway) {
	t.Helper()
	source := netip.MustParseAddr(from.spec.address)
	deadline := time.Now().Add(bound)
	poll := time.NewTicker(acPoll)
	defer poll.Stop()
	for {
		got, err := g.announcers.Announcers(context.Background(), acPrefix)
		require.NoError(t, err, "gateway %s could not list the announcers of %s", g.spec.name, acPrefix)
		for _, a := range got {
			if a.Source == source && a.OriginASN == from.spec.asn {
				return
			}
		}
		if time.Now().After(deadline) {
			require.FailNow(t, "the gateway has no path from the other gateway",
				"gateway %s sees %+v for %s after %s, none learned from gateway %s at %s",
				g.spec.name, got, acPrefix, bound, from.spec.name, source)
		}
		<-poll.C
	}
}

func acSameSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range b {
		if !a[k] {
			return false
		}
	}
	return true
}

// acTB is the part of testing.T the upstream helpers use, so a test can
// watch them fail.
type acTB interface {
	require.TestingT
	Helper()
}

// acRecordingTB records a failure; FailNow ends the calling goroutine as
// testing.T's does.
type acRecordingTB struct {
	mu     sync.Mutex
	failed bool
	msg    string
}

func (r *acRecordingTB) Helper() {}
func (r *acRecordingTB) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failed = true
	r.msg = fmt.Sprintf(format, args...)
}
func (r *acRecordingTB) FailNow() {
	r.mu.Lock()
	r.failed = true
	r.mu.Unlock()
	runtime.Goexit()
}

// acSlowUpstream answers every RIB read with one path to the prefix, after
// delay.
type acSlowUpstream struct {
	bgp.BGPServerInterface
	delay time.Duration
}

func (u acSlowUpstream) ListPath(ctx context.Context, _ *api.ListPathRequest, fn func(*api.Destination)) error {
	select {
	case <-time.After(u.delay):
	case <-ctx.Done():
		return ctx.Err()
	}
	fn(&api.Destination{Prefix: acPrefix.String(), Paths: []*api.Path{{NeighborIp: acGatewayA.address}}})
	return nil
}

// TestAnycastOrigination_AwaitUpstreamDeadline: the convergence helper
// accepts a matching snapshot only if it was observed by the deadline. The
// upstream's delay and the bound pass on the bubble's clock.
func TestAnycastOrigination_AwaitUpstreamDeadline(t *testing.T) {
	synctest.Test(t, testAwaitUpstreamDeadline)
}

func testAwaitUpstreamDeadline(t *testing.T) {
	run := func(delay, bound time.Duration) *acRecordingTB {
		lab := &acLab{upstream: acSlowUpstream{delay: delay}, a: &acGateway{}, b: &acGateway{}}
		rec := &acRecordingTB{}
		done := make(chan struct{})
		go func() {
			defer close(done)
			lab.awaitUpstream(rec, bound, nil, "one path", func(paths []*api.Path) bool { return len(paths) == 1 })
		}()
		<-done
		return rec
	}
	rec := run(0, time.Second)
	require.False(t, rec.failed, "a match observed in time failed: %s", rec.msg)
	rec = run(200*time.Millisecond, 50*time.Millisecond)
	require.True(t, rec.failed, "a match observed past the deadline was accepted")
	require.Contains(t, rec.msg, "past the deadline")
}

// TestAnycastOrigination_WireProxyPeerLeavesFirst: a peer that goes away
// first only half-closes the gateway's side, so the proxy still reads what
// the gateway sends until the gateway's transport ends, and does not count
// the session as cut.
func TestAnycastOrigination_WireProxyPeerLeavesFirst(t *testing.T) {
	listener, err := net.Listen("tcp", net.JoinHostPort(acGatewayA.address, "0"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := listener.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	proxy := acStartWireProxy(t, &acGateway{spec: acGatewayA, port: uint16(listener.Addr().(*net.TCPAddr).Port)})

	peer, err := net.Dial("tcp", net.JoinHostPort(acGatewayA.address, strconv.Itoa(int(proxy.port))))
	require.NoError(t, err)
	var gateway net.Conn
	select {
	case gateway = <-accepted:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the wire proxy did not dial the gateway")
	}
	t.Cleanup(func() { _ = gateway.Close() })
	require.Eventually(t, func() bool { return proxy.open.Load() == 1 }, 5*time.Second, acPoll)

	// The peer leaves: the gateway reads the end of the peer's stream.
	require.NoError(t, peer.Close())
	require.NoError(t, gateway.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = io.ReadAll(gateway)
	require.NoError(t, err, "the gateway did not see the peer's stream end")

	// What the gateway sends after that is still read, and its own close
	// ends the session uncut.
	keepalive := append(bytes.Repeat([]byte{0xff}, 16), 0, 19, 4)
	_, err = gateway.Write(keepalive)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return proxy.messages.Load() == 1 }, 5*time.Second, acPoll,
		"the wire proxy stopped reading the gateway once the peer left")
	require.NoError(t, gateway.Close())
	require.Eventually(t, func() bool { return proxy.open.Load() == 0 }, 5*time.Second, acPoll,
		"the wire proxy did not see the gateway's transport end")
	require.Zero(t, proxy.cut.Load(), "the wire proxy closed the gateway's side before its transport ended")
}

// TestAnycastOrigination_WireProxyPeerClosesWhileDraining: a peer that
// closes its session after the session was sampled fails the pre-kill
// guard, though its relay is still live with done open while the gateway's
// side drains.
func TestAnycastOrigination_WireProxyPeerClosesWhileDraining(t *testing.T) {
	listener, err := net.Listen("tcp", net.JoinHostPort(acGatewayA.address, "0"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := listener.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	proxy := acStartWireProxy(t, &acGateway{spec: acGatewayA, port: uint16(listener.Addr().(*net.TCPAddr).Port)})

	peer, err := net.Dial("tcp", net.JoinHostPort(acGatewayA.address, strconv.Itoa(int(proxy.port))))
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer.Close() })
	var gateway net.Conn
	select {
	case gateway = <-accepted:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the wire proxy did not dial the gateway")
	}
	t.Cleanup(func() { _ = gateway.Close() })
	require.Eventually(t, func() bool { return len(proxy.live()) == 1 }, 5*time.Second, acPoll)

	// The session is sampled while both sides are up.
	sampled := proxy.live()
	require.Empty(t, acRelaysIntact(proxy.live(), sampled), "a session with both sides up is not intact")

	// The peer closes: the gateway reads the end of the peer's stream, and
	// its own side stays open, so the relay keeps draining it.
	require.NoError(t, peer.Close())
	require.NoError(t, gateway.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = io.ReadAll(gateway)
	require.NoError(t, err, "the gateway did not see the peer's stream end")

	// What the guard once checked alone still holds: the relay is live and
	// its gateway side is still being read.
	require.True(t, acSameRelays(proxy.live(), sampled), "the relay left the live set before the gateway's side ended")
	select {
	case <-sampled[0].done:
		require.FailNow(t, "the relay ended before the gateway's side did")
	default:
	}
	// The guard sees the peer gone all the same.
	require.Contains(t, acRelaysIntact(proxy.live(), sampled), "closed its side",
		"the guard accepts a session whose peer closed it after it was sampled")

	// The gateway's side ending ends the relay.
	require.NoError(t, gateway.Close())
	select {
	case <-sampled[0].done:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the wire proxy did not see the gateway's transport end")
	}
	require.Contains(t, acRelaysIntact(proxy.live(), sampled), "no longer relays")
}

// acPeerSnapshots is a BGP server whose ListPeer reports one ESTABLISHED
// session that never changes. Once the read numbered at has handed its
// snapshot over, it runs after: a peer that closes its session right after
// its state was captured.
type acPeerSnapshots struct {
	bgp.BGPServerInterface
	reads atomic.Int32
	at    atomic.Int32
	after func()
}

func (s *acPeerSnapshots) ListPeer(_ context.Context, _ *api.ListPeerRequest, fn func(*api.Peer)) error {
	fn(&api.Peer{State: &api.PeerState{SessionState: api.PeerState_SESSION_STATE_ESTABLISHED}})
	if s.reads.Add(1) == s.at.Load() && s.after != nil {
		s.after()
	}
	return nil
}

// TestAnycastOrigination_PreKillGuardPeerClosesAfterSnapshot: the upstream
// closes its session through the wire proxy right after the last ListPeer
// snapshot the caller takes, while the relay's copy of the upstream's side
// is held, so the relay is live with done and peerDone both open. The
// session sampler and the pre-kill guard each reject the snapshot all the
// same: each checks the relays after its last BGP state read, down to the
// peer socket's TCP state.
func TestAnycastOrigination_PreKillGuardPeerClosesAfterSnapshot(t *testing.T) {
	setup := func(t *testing.T) (*acLab, *acPeerSnapshots, *acRelay) {
		t.Helper()
		listener, err := net.Listen("tcp", net.JoinHostPort(acGatewayA.address, "0"))
		require.NoError(t, err)
		t.Cleanup(func() { _ = listener.Close() })
		accepted := make(chan net.Conn, 2)
		go func() {
			for {
				c, err := listener.Accept()
				if err != nil {
					return
				}
				accepted <- c
			}
		}()
		upstream, mesh := &acPeerSnapshots{}, &acPeerSnapshots{}
		g := &acGateway{
			spec: acGatewayA,
			port: uint16(listener.Addr().(*net.TCPAddr).Port),
			mesh: &acGateway{spec: acGatewayB, server: mesh},
		}
		g.proxy = acStartWireProxy(t, g)
		hold := make(chan struct{})
		g.proxy.mu.Lock()
		g.proxy.holdPeer = hold
		g.proxy.mu.Unlock()
		t.Cleanup(func() { close(hold) })

		// One session from each of the gateway's peers, as the lab runs them.
		var upstreamPeer net.Conn
		for _, from := range []string{acUpstreamAddress, acGatewayB.address} {
			dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, Timeout: 5 * time.Second}
			peer, err := dialer.Dial("tcp", net.JoinHostPort(acGatewayA.address, strconv.Itoa(int(g.proxy.port))))
			require.NoError(t, err)
			t.Cleanup(func() { _ = peer.Close() })
			if from == acUpstreamAddress {
				upstreamPeer = peer
			}
			select {
			case gateway := <-accepted:
				t.Cleanup(func() { _ = gateway.Close() })
			case <-time.After(5 * time.Second):
				require.FailNow(t, "the wire proxy did not dial the gateway")
			}
		}
		require.Eventually(t, func() bool { return len(g.proxy.live()) == 2 }, 5*time.Second, acPoll)
		var relay *acRelay
		for _, r := range g.proxy.live() {
			if r.peer == acUpstreamAddress {
				relay = r
			}
		}
		require.NotNil(t, relay, "the wire proxy relays no session from the upstream")

		// The upstream closes once its snapshot was taken: the proxy's
		// socket has its end before the caller reads on, and the relay's
		// copy, held, has read none of it.
		// It runs on the caller's goroutine, which may not be the test's:
		// it reports with Errorf, never FailNow.
		mesh.after = func() {
			if err := upstreamPeer.Close(); err != nil {
				t.Errorf("closing the upstream's session: %v", err)
				return
			}
			poll := time.NewTicker(time.Millisecond)
			defer poll.Stop()
			for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); <-poll.C {
				if state, err := acTCPState(relay.peerConn); err == nil && state != unix.BPF_TCP_ESTABLISHED {
					return
				}
			}
			t.Errorf("the proxy's socket did not see the upstream close")
		}
		return &acLab{upstream: upstream, a: g, b: g.mesh}, mesh, relay
	}
	// draining asserts the relay is as the old guard accepted it: live,
	// with neither side read to its end.
	draining := func(t *testing.T, g *acGateway, r *acRelay) {
		t.Helper()
		require.Contains(t, g.proxy.live(), r, "the relay left the live set")
		select {
		case <-r.done:
			require.FailNow(t, "the relay's gateway side ended")
		case <-r.peerDone:
			require.FailNow(t, "the relay's copy read the peer's end: the race is not exercised")
		default:
		}
	}

	t.Run("the session sampler", func(t *testing.T) {
		lab, mesh, relay := setup(t)
		_, ok, why := lab.sampleSessions(t, lab.a)
		require.True(t, ok, "sessions with every side up are not sampled: %s", why)

		// The mesh session's second read is the sampler's last BGP read.
		mesh.at.Store(mesh.reads.Load() + 2)
		_, ok, why = lab.sampleSessions(t, lab.a)
		require.Equal(t, mesh.reads.Load(), mesh.at.Load(), "the sampler did not read the sessions twice")
		draining(t, lab.a, relay)
		require.False(t, ok, "the sampler accepts a session whose peer closed it after its state was read")
		require.Contains(t, why, "closed its side")
	})

	t.Run("the pre-kill guard", func(t *testing.T) {
		lab, mesh, relay := setup(t)
		est, ok, why := lab.sampleSessions(t, lab.a)
		require.True(t, ok, "sessions with every side up are not sampled: %s", why)

		// The mesh session's read is the guard's last BGP read.
		mesh.at.Store(mesh.reads.Load() + 1)
		rec := &acRecordingTB{}
		done := make(chan struct{})
		go func() {
			defer close(done)
			lab.requireSessionsUnchanged(rec, lab.a, est)
		}()
		<-done
		require.Equal(t, mesh.reads.Load(), mesh.at.Load(), "the guard did not read the mesh session")
		draining(t, lab.a, relay)
		require.True(t, rec.failed, "the guard permits the kill though the upstream closed its session after its state was read")
		require.Contains(t, rec.msg, "closed its side")
	})
}

// TestAnycastOrigination_WireProxyCountsPerRelay: an earlier connection
// attempt that sent a NOTIFICATION before closing shows in the proxy-wide
// counters but not in the counters of the session that is still live.
func TestAnycastOrigination_WireProxyCountsPerRelay(t *testing.T) {
	listener, err := net.Listen("tcp", net.JoinHostPort(acGatewayA.address, "0"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	proxy := acStartWireProxy(t, &acGateway{spec: acGatewayA, port: uint16(listener.Addr().(*net.TCPAddr).Port)})
	dial := func() (net.Conn, net.Conn) {
		t.Helper()
		peer, err := net.Dial("tcp", net.JoinHostPort(acGatewayA.address, strconv.Itoa(int(proxy.port))))
		require.NoError(t, err)
		t.Cleanup(func() { _ = peer.Close() })
		select {
		case gateway := <-accepted:
			t.Cleanup(func() { _ = gateway.Close() })
			return peer, gateway
		case <-time.After(5 * time.Second):
			require.FailNow(t, "the wire proxy did not dial the gateway")
			return nil, nil
		}
	}

	// The first attempt: the gateway sends a NOTIFICATION and closes.
	_, first := dial()
	require.Eventually(t, func() bool { return len(proxy.live()) == 1 }, 5*time.Second, acPoll)
	attempt := proxy.live()[0]
	notification := append(bytes.Repeat([]byte{0xff}, 16), 0, 21, acBGPNotification, 6, 0)
	_, err = first.Write(notification)
	require.NoError(t, err)
	require.NoError(t, first.Close())
	select {
	case <-attempt.done:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the wire proxy did not see the first attempt end")
	}
	require.Equal(t, int32(1), attempt.notifications.Load())

	// The second session sends only a KEEPALIVE.
	peer, second := dial()
	require.Eventually(t, func() bool { return len(proxy.live()) == 1 }, 5*time.Second, acPoll)
	session := proxy.live()[0]
	require.NotSame(t, attempt, session)
	keepalive := append(bytes.Repeat([]byte{0xff}, 16), 0, 19, 4)
	_, err = second.Write(keepalive)
	require.NoError(t, err)
	// The relay forwards a message only once it has counted and classified
	// it: the peer reading it means the counters are final for it.
	receive := func(want []byte) {
		t.Helper()
		got := make([]byte, len(want))
		require.NoError(t, peer.SetReadDeadline(time.Now().Add(5*time.Second)))
		_, err := io.ReadFull(peer, got)
		require.NoError(t, err, "the peer did not receive the forwarded message")
		require.Equal(t, want, got)
	}
	receive(keepalive)
	require.Equal(t, int32(1), session.messages.Load())

	require.Equal(t, int32(1), proxy.notifications.Load(), "the proxy-wide counter lost the first attempt's NOTIFICATION")
	require.Zero(t, session.notifications.Load(), "the live session counts the first attempt's NOTIFICATION")
	require.Equal(t, int32(1), proxy.open.Load())

	// A withdrawal UPDATE on the second session counts on its relay alone:
	// Withdrawn Routes of length 4 carrying 192.0.2.0/24, no attributes.
	withdrawal := append(bytes.Repeat([]byte{0xff}, 16), 0, 27, acBGPUpdate, 0, 4, 24, 192, 0, 2, 0, 0)
	_, err = second.Write(withdrawal)
	require.NoError(t, err)
	receive(withdrawal)
	require.Equal(t, int32(2), session.messages.Load())
	require.Equal(t, int32(1), session.withdrawals.Load(), "the relay that carried the withdrawal UPDATE did not count it")
	require.Zero(t, attempt.withdrawals.Load(), "the other relay counts a withdrawal it never carried")
	require.Equal(t, int32(1), proxy.withdrawals.Load(), "the proxy-wide counter lost the withdrawal UPDATE")
	require.Zero(t, session.notifications.Load(), "a withdrawal UPDATE counts as a NOTIFICATION")
}

// holdAnnouncers asserts the upstream keeps holding the prefix from g for
// the whole window.
func (l *acLab) holdAnnouncers(t *testing.T, window time.Duration, g *acGateway) {
	t.Helper()
	deadline := time.Now().Add(window)
	poll := time.NewTicker(acPoll)
	defer poll.Stop()
	for time.Now().Before(deadline) {
		require.True(t, l.announcers(t)[g.spec.address], "the upstream lost %s from gateway %s: %+v",
			acPrefix, g.spec.name, g.owner.Status())
		<-poll.C
	}
}

// TestAnycastOrigination_TwoGatewayLab is the SPEC row anycast-origination
// acceptance on real BGP sessions: a failed verdict or an expired permit
// withdraws within the configured time, the last announcer keeps
// announcing, a Verifier outage that leaves the verdict stale withdraws the
// prefix inside the grace window (last announcer included), and a crashed
// routing child withdraws nothing by itself.
func TestAnycastOrigination_TwoGatewayLab(t *testing.T) {
	t.Run("failed verdict withdraws within the configured time", func(t *testing.T) {
		lab := newAnycastLab(t, acLabOptions{wireProxyA: true})
		lab.a.verdicts.set(false)
		lab.awaitAnnouncers(t, acWithdrawBound, lab.b)
		require.False(t, lab.a.owner.Status().Announced)
		// The wire proxy sees the withdrawal UPDATE: the crash case relies
		// on it to show a withdrawal the crashed child sent.
		require.NotZero(t, lab.a.proxy.withdrawals.Load(), "the wire proxy saw no withdrawal UPDATE from gateway a")
		require.Equal(t, int32(0), lab.b.router.withdraws.Load(), "the passing gateway withdrew")
	})

	t.Run("expired permit withdraws within the configured time", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(nil)
		require.NoError(t, err)
		// The lab converges on a permit that outlives any setup; only once
		// both routes are up does gateway a get the short-lived permit it must
		// withdraw on.
		permits := &acPermits{}
		permits.set(acSignPermit(priv, time.Now().Add(time.Hour)))
		lab := newAnycastLab(t, acLabOptions{modA: func(c *anycast.Config, d *anycast.Deps) {
			c.PermitAuthorities = []ed25519.PublicKey{pub}
			d.Permits = permits
		}})
		notAfter := time.Now().Add(time.Second)
		permits.set(acSignPermit(priv, notAfter))
		lab.holdAnnouncers(t, time.Until(notAfter)-2*acInterval, lab.a)

		// The route leaves the upstream by a's withdrawal, not by its
		// session dropping: the session stays up throughout.
		session := lab.upstreamSession(t, lab.a)
		require.Equal(t, api.PeerState_SESSION_STATE_ESTABLISHED, session.state)
		sessionKept := func() {
			require.Equal(t, session, lab.upstreamSession(t, lab.a), "the upstream's session with gateway a dropped")
		}
		lab.awaitAnnouncersWhile(t, time.Until(notAfter)+acWithdrawBound, sessionKept, lab.b)
		require.Eventually(t, func() bool { return !lab.a.owner.Status().Announced }, time.Second, acPoll,
			"gateway a's owner still holds the prefix announced")
		st := lab.a.owner.Status()
		require.False(t, st.WithdrawnAt.Before(notAfter), "withdrawn before the permit expired")
		require.Equal(t, "announce permit has expired", st.LastReason)
		require.Equal(t, int32(1), lab.a.router.withdraws.Load(), "gateway a did not withdraw exactly once")
		require.Zero(t, lab.a.router.failedWithdraws.Load(), "gateway a's withdrawal failed")
		lab.holdAnnouncers(t, 5*acInterval, lab.b)
		sessionKept()
	})

	t.Run("the last announcer keeps announcing", func(t *testing.T) {
		lab := newAnycastLab(t, acLabOptions{})
		lab.b.verdicts.set(false)
		lab.awaitAnnouncers(t, acWithdrawBound, lab.a)

		lab.a.check.failing.Store(true)
		lab.holdAnnouncers(t, 3*acFailThreshold*acInterval+time.Second, lab.a)
		st := lab.a.owner.Status()
		require.True(t, st.Announced)
		require.True(t, st.FloorHeld, "the failing gate was not held by the last-announcer floor: %+v", st)
		require.Equal(t, int32(0), lab.a.router.withdraws.Load(), "the last announcer withdrew")
	})

	t.Run("a Verifier outage that leaves the verdict stale withdraws inside the grace window", func(t *testing.T) {
		// Gateway a's owner and its Verifier run on a clock the test sets,
		// so the rounds around the verdict going stale are driven, not
		// raced against a ticker.
		clock := &acClock{t: time.Now()}
		lab := newAnycastLab(t, acLabOptions{modA: func(_ *anycast.Config, d *anycast.Deps) {
			d.Now = clock.now
			d.Verdicts.(*acVerdicts).now = clock.now
		}})
		// a is the last announcer, so only the stale verdict can withdraw it.
		// The upstream can lose b's path before b's withdrawal reaches a over
		// the mesh, and a applies the last-announcer floor from its own RIB:
		// a must see no other announcer before its rounds are driven. b's
		// announcement can still be in flight to a when the upstream holds
		// both paths, and a can first hold b's route relayed by the upstream:
		// a holds b's route from b's mesh address first, so the empty RIB
		// below is b's withdrawal over the mesh and not a direct announcement
		// yet to arrive.
		lab.a.awaitAnnouncerFrom(t, acSessionBound, lab.b)
		lab.b.verdicts.set(false)
		lab.awaitAnnouncers(t, acWithdrawBound, lab.a)
		lab.a.awaitNoOtherAnnouncer(t, acWithdrawBound)
		// From here on the test runs a's rounds itself.
		lab.a.stopOwner()

		outageAt := lab.a.verdicts.outage()
		staleAt := outageAt.Add(acVerdictMaxAge)

		// The last round before the verdict goes stale: the verdict the owner
		// carries through the outage is still fresh, and it keeps the prefix.
		clock.set(staleAt.Add(-acInterval / 2))
		lab.a.owner.Step(context.Background())
		st := lab.a.owner.Status()
		require.True(t, st.Announced, "the owner withdrew on a fresh verdict: %+v", st)
		require.Zero(t, lab.a.router.withdraws.Load(), "gateway a withdrew on a fresh verdict")
		require.True(t, lab.announcers(t)[acGatewayA.address], "the upstream lost the prefix on a fresh verdict")

		// The first round after the verdict goes stale withdraws, and by the
		// time that round ends the speaker has taken the withdrawal.
		roundAt := staleAt.Add(acInterval / 2)
		clock.set(roundAt)
		lab.a.owner.Step(context.Background())
		withdrawnBy := time.Now()
		st = lab.a.owner.Status()
		require.False(t, st.Announced, "the owner kept the prefix on a stale verdict: %+v", st)
		require.Equal(t, "the verdict is stale", st.LastReason)
		require.Equal(t, roundAt, st.WithdrawnAt, "the withdrawal is not the first stale round's")
		require.Equal(t, int32(1), lab.a.router.withdraws.Load(), "gateway a did not withdraw exactly once")
		require.Zero(t, lab.a.router.failedWithdraws.Load(), "gateway a's withdrawal failed")
		require.Less(t, st.WithdrawnAt.Sub(outageAt), acVerifierGrace, "withdrawn only once the grace window ran out")

		// The withdrawal then has its own budget to reach the upstream, which
		// must be left with no route at all: a path a still holds relayed
		// through b would keep the stale route usable.
		lab.awaitNoRoute(t, time.Until(withdrawnBy.Add(acPropagateBound)))
	})

	t.Run("a crashed routing child withdraws nothing by itself", func(t *testing.T) {
		lab := newAnycastLab(t, acLabOptions{childA: true})
		// The upstream's announcements can arrive before b's mesh session
		// with a is up: wait for both of a's BGP sessions, each relayed by
		// the proxy, to be ESTABLISHED before the kill, each tied to the
		// relay carrying it (an earlier attempt's reader has ended). The
		// checks below read those two relays' own counters: an earlier
		// attempt that sent a NOTIFICATION before closing is not the crash,
		// and a retry standing in for a session that dropped is not one of
		// the sessions the crash ends.
		established := lab.awaitSessionsEstablished(t, acSessionBound, lab.a)
		killed := established.relays()
		require.Len(t, killed, 2, "gateway a's upstream and mesh sessions do not both run through the wire proxy")
		for _, r := range killed {
			require.NotZero(t, r.messages.Load(), "the wire proxy relayed nothing on one of gateway a's sessions")
		}
		// Neither session may have dropped since: its withdrawal or
		// NOTIFICATION would be on a relay the checks below do not read.
		lab.requireSessionsUnchanged(t, lab.a, established)

		// SIGKILL a's routing child: the kernel closes its TCP connections.
		// The proxy reads both sessions to the transport's end, so any
		// withdrawal UPDATE or NOTIFICATION the child sent on them shows.
		require.NoError(t, lab.a.child.Process.Kill())
		_ = lab.a.child.Wait()
		for _, r := range killed {
			select {
			case <-r.done:
			case <-time.After(acSessionBound):
				require.FailNow(t, "the wire proxy did not see a session of gateway a end")
			}
			require.False(t, r.cut.Load(), "a session was closed before the crashed gateway's transport ended")
			require.Zero(t, r.withdrawals.Load(), "the crashed gateway sent a withdrawal UPDATE")
			require.Zero(t, r.notifications.Load(), "the crashed gateway sent a NOTIFICATION")
		}

		// The upstream loses a's route by the session dropping alone.
		lab.awaitAnnouncers(t, acSessionBound, lab.b)
		lab.holdAnnouncers(t, 5*acInterval, lab.b)
		require.NotEqual(t, api.PeerState_SESSION_STATE_ESTABLISHED, lab.upstreamSession(t, lab.a).state,
			"the upstream still holds a session with the crashed gateway")

		// The routing child restarts as gatewayd restarts it: a fresh
		// speaker on the same listener and a fresh owner on that speaker.
		acStartRoutingChild(t, lab.a)
		lab.awaitAnnouncers(t, acSessionBound, lab.a, lab.b)
		require.Zero(t, lab.a.router.withdraws.Load(), "the restarted gateway's owner withdrew")
		require.Zero(t, lab.b.router.withdraws.Load(), "the other gateway withdrew")
		// The restarted gateway's sessions, not its connection attempts on
		// the way up, are the ones that must carry no withdrawal.
		for _, r := range lab.awaitSessionsEstablished(t, acSessionBound, lab.a).relays() {
			require.Zero(t, r.withdrawals.Load(), "gateway a sent a withdrawal UPDATE")
			require.Zero(t, r.notifications.Load(), "gateway a sent a NOTIFICATION")
		}
	})
}

// acFreePort reserves a port on the gateway's loopback address.
func acFreePort(t *testing.T, address string) uint16 {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(address, "0"))
	require.NoError(t, err)
	_, portText, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	require.NoError(t, listener.Close())
	port, err := strconv.ParseUint(portText, 10, 16)
	require.NoError(t, err)
	return uint16(port)
}
