// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package ipsec

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipsec/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Tunnel is a relay tunnel whose carrier TunnelService protects.
type Tunnel struct {
	// Name is the tunnel's name. It tells apart two tunnels that have the
	// same endpoints and carrier.
	Name string
	// Local and Remote are the carrier's outer addresses. They are also
	// the IKE identities of the two ends.
	Local, Remote netip.Addr
	// Carrier is the tunnel's encapsulation.
	Carrier Carrier
	// SA is the tunnel's ipsec section; nil means the defaults.
	SA *config.TunnelSAConfig
}

// TunnelSession describes the CHILD_SA a tunnel's carrier passes in.
type TunnelSession struct {
	// Installed is when the CHILD_SA was installed, which is when its keys
	// were made, by charon's count of whole seconds.
	Installed time.Time
	// RekeyInterval is how often charon replaces the keys.
	RekeyInterval time.Duration
}

// tunnelKey identifies a protected tunnel.
type tunnelKey struct {
	name    string
	pair    endpointPair
	carrier Carrier
}

// TunnelService protects the carriers of relay tunnels with IKEv2: charon
// holds one connection for each pair of endpoints, and the kernel blocks a
// protected carrier wherever it would leave or arrive outside an SA.
//
// Protect is called before the carrier exists and Release after it is
// gone. Between the two the carrier passes encrypted or not at all,
// whether charon runs or not. Run keeps charon attached; tunnels protected
// before Run keep the SAs an earlier process left in charon.
//
// Tunnels on one pair of endpoints share its connection. It selects their
// carriers' protocols and nothing else, is rekeyed at the shortest of
// their intervals and has the widest of their replay windows.
type TunnelService struct {
	handle   xfrmHandle
	block    carrierBlock
	identity closingIdentity
	ctl      *Controller
	runner   *Runner
	crlFiles []string
	logger   *slog.Logger
	now      func() time.Time
	after    func(time.Duration) <-chan time.Time
	wake     chan struct{} // signalled when dirty has a pair

	// applyMu makes reading what a pair should be and telling the
	// controller one step, so that no connection comes back after Release.
	// It is held while charon is asked, so Protect must not take it. It is
	// taken before mu.
	applyMu sync.Mutex

	mu      sync.Mutex // guards the fields below and the block policies
	tunnels map[tunnelKey]*config.TunnelSAConfig
	dirty   map[endpointPair]struct{} // pairs the controller has not been told of
}

// NewTunnelService builds the service from the gateway.tunnel-ipsec
// section. It opens a netlink connection to XFRM in the current network
// namespace; Protect needs CAP_NET_ADMIN. The IKE identity is refused
// unless its chain ends in a certificate of anchor, the platform anchor. A
// nil section or anchor is ErrMissingDependency. A nil logger discards.
func NewTunnelService(cfg *config.TunnelsConfig, anchor AnchorSource, logger *slog.Logger) (*TunnelService, error) {
	if cfg == nil || anchor == nil {
		return nil, ErrMissingDependency
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	file, err := tunnelFileIdentity(cfg)
	if err != nil {
		return nil, config.InTunnels(err)
	}
	identity, err := NewAnchoredIdentity(file, anchor)
	if err != nil {
		file.Close()
		return nil, err
	}
	handle, err := netlink.NewHandleAt(netns.None(), unix.NETLINK_XFRM)
	if err != nil {
		identity.Close()
		return nil, &OpError{Op: "xfrm connect", Err: err}
	}
	s, err := newTunnelService(cfg, handle, identity, NewVICIDialer(cfg.EffectiveVICISocket(), charonUID), logger)
	if err != nil {
		handle.Close()
		identity.Close()
		return nil, err
	}
	return s, nil
}

// tunnelFileIdentity is the identity cfg, a valid section, names.
func tunnelFileIdentity(cfg *config.TunnelsConfig) (*FileIdentity, error) {
	keyID, err := hex.DecodeString(cfg.Token.Handle)
	if err != nil {
		return nil, &config.ConfigError{Field: "token.handle", Err: config.ErrInvalidHandle}
	}
	f := &FileIdentity{
		chainFile: cfg.CertificateFile,
		key:       TokenKey{Module: cfg.EffectiveTokenModule(), Slot: cfg.Token.Slot, KeyID: keyID},
	}
	if cfg.Token.PINFile != "" {
		if f.pin, err = readPIN(cfg.Token.PINFile); err != nil {
			return nil, err
		}
	}
	return f, nil
}

func newTunnelService(cfg *config.TunnelsConfig, handle xfrmHandle, identity closingIdentity, dialer Dialer, logger *slog.Logger) (*TunnelService, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	ctl, err := newController(settings{profile: relayProfile(), reauthTime: cfg.ReauthTime()},
		nil, staticPeersOnly{}, noDropper{}, tunnelsIdentity{identity})
	if err != nil {
		return nil, err
	}
	runner, err := NewRunner(ctl, dialer, logger)
	if err != nil {
		return nil, err
	}
	return &TunnelService{
		handle:   handle,
		block:    carrierBlock{handle: handle},
		identity: identity,
		ctl:      ctl,
		runner:   runner,
		crlFiles: slices.Clone(cfg.CRLFiles),
		logger:   logger,
		now:      time.Now,
		after:    time.After,
		wake:     make(chan struct{}, 1),
		tunnels:  make(map[tunnelKey]*config.TunnelSAConfig),
		dirty:    make(map[endpointPair]struct{}),
	}, nil
}

// noDropper is the Dropper of a controller nobody evicts peers from: the
// peers of relay tunnels are configured, and a tunnel is released instead.
type noDropper struct{}

// Drop implements Dropper.
func (noDropper) Drop(context.Context, netip.Addr) error { return nil }

// Undrop implements Dropper.
func (noDropper) Undrop(context.Context, netip.Addr) error { return nil }

// tunnelsIdentity reports a file the wrapped provider could not read under
// the gateway.tunnel-ipsec section.
type tunnelsIdentity struct{ inner IdentityProvider }

// TunnelIdentity implements IdentityProvider.
func (t tunnelsIdentity) TunnelIdentity(ctx context.Context) (*TunnelIdentity, error) {
	id, err := t.inner.TunnelIdentity(ctx)
	return id, config.InTunnels(err)
}

// Protect blocks t's carrier in the kernel and has the connection between
// its endpoints brought up. It returns once the block is in place: the
// caller may then make the carrier, which passes nothing until charon has
// installed an SA. charon need not be there; Run hands it the connection
// when it is, and retries until it takes it.
//
// Protecting a tunnel again replaces its SA settings. After a failure the
// carrier must not be made; Release then removes what went in.
func (s *TunnelService) Protect(ctx context.Context, t Tunnel) error {
	key, err := t.key()
	if err != nil {
		return t.failed("protect", err)
	}
	if err := t.SA.Validate(); err != nil {
		return t.failed("protect", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.block.install(ctx, key.pair, key.carrier); err != nil {
		return t.failed("protect", err)
	}
	var sa config.TunnelSAConfig
	if t.SA != nil {
		sa = *t.SA
	}
	s.tunnels[key] = &sa
	s.dirty[key.pair] = struct{}{}
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

// Release ends the protection of t, whose carrier the caller has removed.
// The connection goes first: it is unloaded and its SAs are ended with the
// last tunnel between the two endpoints, and until then only stops
// selecting a carrier no tunnel is left of. The block goes last.
//
// When charon fails to give the connection up, the block stays and the
// failure is returned; Release may be called again. While charon is away
// the connection is given up as soon as it is back. Releasing a tunnel
// that is not protected is not an error.
func (s *TunnelService) Release(ctx context.Context, t Tunnel) error {
	key, err := t.key()
	if err != nil {
		return t.failed("release", err)
	}
	s.mu.Lock()
	delete(s.tunnels, key)
	s.mu.Unlock()
	if err := s.apply(ctx, key.pair); err != nil {
		return t.failed("release", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	proto, _ := key.carrier.protocol()
	if child, _ := s.childSettings(key.pair); slices.Contains(child.protocols, proto) {
		// Another tunnel needs the block.
		return nil
	}
	if err := s.block.remove(ctx, key.pair, key.carrier); err != nil {
		return t.failed("release", err)
	}
	return nil
}

// Session reports the CHILD_SA t's carrier passes in, the newest when
// charon is replacing one. The error is ErrTunnelNotProtected for a tunnel
// Protect did not take, ErrCharonGone while charon is away, and
// ErrNoChildSA while there is no SA, so the carrier is blocked.
func (s *TunnelService) Session(ctx context.Context, t Tunnel) (TunnelSession, error) {
	key, err := t.key()
	if err != nil {
		return TunnelSession{}, t.failed("session", err)
	}
	s.mu.Lock()
	_, protected := s.tunnels[key]
	child, _ := s.childSettings(key.pair)
	s.mu.Unlock()
	if !protected {
		return TunnelSession{}, t.failed("session", ErrTunnelNotProtected)
	}
	held, err := s.ctl.childSAs(ctx, key.pair, child)
	if err != nil {
		return TunnelSession{}, t.failed("session", err)
	}
	held = slices.DeleteFunc(held, func(h HeldChild) bool { return !h.installed() })
	if len(held) == 0 {
		return TunnelSession{}, t.failed("session", ErrNoChildSA)
	}
	newest := slices.MinFunc(held, func(a, b HeldChild) int { return cmp.Compare(a.Age, b.Age) })
	return TunnelSession{Installed: s.now().Add(-newest.Age), RekeyInterval: child.rekeyTime}, nil
}

// Run keeps charon attached, its connections equal to the protected
// tunnels, and the CRLs pushed, until ctx ends. It returns once all of
// that has stopped. The connections and the blocks stay.
func (s *TunnelService) Run(ctx context.Context) {
	// Before the runner attaches: it unloads the connections of an earlier
	// process that no tunnel wants.
	s.applyDirty(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { s.runner.Run(ctx) })
	wg.Go(func() { s.follow(ctx) })
	wg.Go(func() { s.feedCRLs(ctx) })
	wg.Wait()
}

// Close releases the netlink connection and the token PIN. The blocks stay
// installed.
func (s *TunnelService) Close() {
	s.handle.Close()
	s.identity.Close()
}

// follow tells the controller of each tunnel Protect takes.
func (s *TunnelService) follow(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
			s.applyDirty(ctx)
		}
	}
}

// applyDirty applies every pair the controller has not been told of. What
// charon refuses is retried by the runner.
func (s *TunnelService) applyDirty(ctx context.Context) {
	s.mu.Lock()
	pairs := make([]endpointPair, 0, len(s.dirty))
	for pair := range s.dirty {
		pairs = append(pairs, pair)
	}
	s.mu.Unlock()
	slices.SortFunc(pairs, endpointPair.compare)
	for _, pair := range pairs {
		if err := s.apply(ctx, pair); err != nil {
			s.logger.Warn("ipsec: tunnel connection not loaded",
				"local", pair.local, "remote", pair.remote, "error", err)
		}
	}
}

// apply tells the controller what pair's connection is to be: what its
// tunnels need, or gone with the last of them.
func (s *TunnelService) apply(ctx context.Context, pair endpointPair) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.mu.Lock()
	child, shared := s.childSettings(pair)
	delete(s.dirty, pair)
	s.mu.Unlock()
	if !shared {
		return s.ctl.dropPair(ctx, pair)
	}
	return s.ctl.setPair(ctx, pair, child)
}

// childSettings are the CHILD_SA parameters that serve every tunnel on
// pair, or false when there is none. Callers hold mu.
func (s *TunnelService) childSettings(pair endpointPair) (childSettings, bool) {
	var out childSettings
	for key, sa := range s.tunnels {
		if key.pair != pair {
			continue
		}
		if rekey := sa.EffectiveRekeyInterval(); out.rekeyTime == 0 || rekey < out.rekeyTime {
			out.rekeyTime = rekey
		}
		out.replayWindow = max(out.replayWindow, sa.EffectiveReplayWindow())
		if proto, ok := key.carrier.protocol(); ok && !slices.Contains(out.protocols, proto) {
			out.protocols = append(out.protocols, proto)
		}
	}
	slices.Sort(out.protocols)
	return out, len(out.protocols) > 0
}

// feedCRLs pushes the CRLs of every file now and every CRLRefresh until ctx
// ends, as Service does.
func (s *TunnelService) feedCRLs(ctx context.Context) {
	for {
		for i, path := range s.crlFiles {
			if err := s.pushCRLs(ctx, path); err != nil {
				s.logger.Warn("ipsec: tunnel CRL feed", "file", config.CRLFileField(i), "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-s.after(CRLRefresh):
		}
	}
}

// pushCRLs pushes the CRLs of one file. One the controller refuses does not
// stop the rest.
func (s *TunnelService) pushCRLs(ctx context.Context, path string) error {
	ders, err := readCRLs(path)
	if err != nil {
		return err
	}
	var errs []error
	for _, der := range ders {
		errs = append(errs, s.ctl.PushCRL(ctx, der))
	}
	return errors.Join(errs...)
}

// key checks t's endpoints and carrier, and returns what identifies it.
func (t Tunnel) key() (tunnelKey, error) {
	if _, ok := t.Carrier.protocol(); !ok {
		return tunnelKey{}, ErrUnknownCarrier
	}
	pair := endpointPair{local: t.Local.Unmap(), remote: t.Remote.Unmap()}
	if !candidate(pair.remote, pair.local) || !candidate(pair.local, pair.remote) ||
		pair.local.Is6() != (t.Carrier == CarrierGRE6) {
		return tunnelKey{}, ErrInvalidEndpoints
	}
	return tunnelKey{name: t.Name, pair: pair, carrier: t.Carrier}, nil
}

// failed is err as a TunnelError of t.
func (t Tunnel) failed(op string, err error) error {
	return &TunnelError{Local: t.Local, Remote: t.Remote, Op: op, Err: err}
}
