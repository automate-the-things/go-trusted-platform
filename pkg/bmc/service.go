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

package bmc

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
)

// Service manages BMC client lifecycle and provides the business logic layer.
type Service struct {
	// cacheMu guards clients, the client cached per profile ID: whoever
	// removes a client under it (Invalidate, Close, or clientFor when the
	// profile's settings changed) is the one to close it. It also guards
	// builds, the clientFor calls per profile ID that read a configuration or
	// build a client from it, so Invalidate marks those of its own profile
	// stale and no other: a client built from a configuration read before an
	// Invalidate is never cached after it. An entry lasts only while such a
	// call runs, which keeps the state bounded however many profile IDs
	// callers ask for. replaced holds the clients clientFor replaced until
	// they are closed, so Close can wait for them.
	cacheMu  sync.Mutex
	clients  map[uint64]*cachedClient
	builds   map[uint64]*pendingBuild
	replaced map[*cachedClient]struct{}
	factory  ClientFactory
	profiles ProfileStore
	logger   *slog.Logger

	// certTrust moves the pin, TLSA records and enrollment around a web
	// certificate replace; nil refuses the replace.
	certTrust CertTrustTransition

	// userLocks are striped 1-slot channels serializing CreateUser per
	// profile from the session open through the write, so two creates for
	// one free slot cannot both pass the check; a waiter gives up when its
	// context ends. A fixed array keeps the storage bounded however many
	// distinct (even nonexistent) profile IDs are requested.
	userLocksOnce sync.Once
	userLocks     [64]chan struct{}
}

// cachedClient is a client, the connection settings it was built from and the
// operations running on it. clientFor adds an operation under cacheMu while
// the client is cached, so once the client is out of the cache no operation
// can start on it and closeWhenIdle waits for the last one.
type cachedClient struct {
	Client
	config Config
	ops    sync.WaitGroup
	// running counts the operations in ops, for idle.
	running atomic.Int64
	// closed is closed after the client was replaced and then closed.
	closed chan struct{}
}

// newCachedClient returns a client built from config, with no operations.
func newCachedClient(client Client, config Config) *cachedClient {
	return &cachedClient{Client: client, config: config, closed: make(chan struct{})}
}

// builtFrom reports whether the client was built from config's endpoint,
// protocol and account.
func (c *cachedClient) builtFrom(config *Config) bool {
	return c.config.Address == config.Address &&
		c.config.Port == config.Port &&
		c.config.Protocol == config.Protocol &&
		c.config.Username == config.Username &&
		c.config.Password == config.Password &&
		c.config.EncryptionKey == config.EncryptionKey &&
		c.config.SOLPayloadInstance == config.SOLPayloadInstance
}

// startLocked starts an operation, which release ends. The client is cached
// and the caller holds cacheMu.
func (c *cachedClient) startLocked() {
	c.ops.Add(1)
	c.running.Add(1)
}

// release ends an operation clientFor started.
func (c *cachedClient) release() {
	c.running.Add(-1)
	c.ops.Done()
}

// idle reports whether no operation runs on the client. Once the client is out
// of the cache, an idle client stays idle.
func (c *cachedClient) idle() bool {
	return c.running.Load() == 0
}

// closeWhenIdle waits for the operations in flight and closes the client. The
// client must be out of the cache, and the caller must not hold cacheMu or an
// operation on the client.
func (c *cachedClient) closeWhenIdle() error {
	c.ops.Wait()
	return c.Close()
}

// pendingBuild is the clientFor calls in flight for one profile that no
// Invalidate has overtaken. cacheMu guards it.
type pendingBuild struct {
	builders int
	stale    bool
}

// userLockStripes returns the lock stripes, making them on first use.
func (s *Service) userLockStripes() *[64]chan struct{} {
	s.userLocksOnce.Do(func() {
		for i := range s.userLocks {
			s.userLocks[i] = make(chan struct{}, 1)
		}
	})
	return &s.userLocks
}

// userLock returns the lock stripe serializing user-slot writes on a profile.
// One profile always maps to the same stripe, so its occupancy check and
// create stay serialized; distinct profiles may share a stripe.
func (s *Service) userLock(profileID uint64) chan struct{} {
	stripes := s.userLockStripes()
	return stripes[profileID%uint64(len(stripes))]
}

// ServiceParams holds dependencies for creating a BMC Service.
type ServiceParams struct {
	Factory  ClientFactory
	Profiles ProfileStore
	Logger   *slog.Logger
	// CertTrust is optional: without it ReplaceWebCertificate is refused.
	CertTrust CertTrustTransition
}

// NewService creates a new BMC service with the given dependencies.
func NewService(params ServiceParams) (*Service, error) {
	if params.Factory == nil {
		return nil, ErrInvalidConfig{Reason: "client factory is required"}
	}
	// Profiles is optional — when nil, callers must provide BMC config directly
	// via ConnectDirect() instead of using profile-based methods.
	logger := params.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		factory:   params.Factory,
		profiles:  params.Profiles,
		logger:    logger,
		certTrust: params.CertTrust,
	}, nil
}

// clientFor returns the BMC client of the given profile ID. The client stays
// open until the caller calls its release, which the caller must do when its
// operation ends.
//
// The profile's configuration is read on every call, so a profile or stored
// account that can no longer be used fails the call, and a cached client is
// used only while its endpoint and account are the current ones. Otherwise a
// new client takes its place, and the old one is closed once the operations
// running on it ended; the call does not wait for them.
func (s *Service) clientFor(ctx context.Context, profileID uint64) (*cachedClient, error) {
	for {
		// The build is registered and the cache entry read before the
		// configuration is, so a stale mark or another entry at store time
		// means this build may have read an older configuration than the one
		// in use.
		s.cacheMu.Lock()
		before := s.clients[profileID]
		build := s.startBuildLocked(profileID)
		s.cacheMu.Unlock()

		// Profiles is an optional dependency (see NewService): when no profile
		// store is wired, profile-based methods cannot resolve config and must
		// report the profile as missing rather than dereferencing a nil store.
		config, err := s.profileConfig(ctx, profileID)

		s.cacheMu.Lock()
		if err != nil {
			s.endBuildLocked(profileID, build)
			s.cacheMu.Unlock()
			return nil, err
		}
		if cached, ok := s.clients[profileID]; ok && cached.builtFrom(config) {
			s.endBuildLocked(profileID, build)
			cached.startLocked()
			s.cacheMu.Unlock()
			return cached, nil
		}
		s.cacheMu.Unlock()

		settings := *config
		client, err := s.factory.NewClient(config)

		s.cacheMu.Lock()
		s.endBuildLocked(profileID, build)
		if err != nil {
			s.cacheMu.Unlock()
			return nil, err
		}
		previous, ok := s.clients[profileID]
		if ok && !build.stale && previous.builtFrom(&settings) {
			previous.startLocked()
			s.cacheMu.Unlock()
			// Another goroutine created the client first; close ours.
			s.closeClient(profileID, client.Close, "bmc: failed to close duplicate client")
			return previous, nil
		}
		if build.stale || (ok && previous != before) {
			s.cacheMu.Unlock()
			// An Invalidate ran, or another caller cached a client of other
			// settings, while this client was built: only a fresh read tells
			// which settings are current, so close it and read the profile
			// again.
			s.closeClient(profileID, client.Close, "bmc: failed to close stale client")
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			continue
		}
		built := newCachedClient(client, settings)
		s.cacheLocked(profileID, built)
		built.startLocked()
		if ok {
			s.trackReplacedLocked(previous)
		}
		s.cacheMu.Unlock()
		if ok {
			s.closeReplaced(profileID, previous)
		}
		return built, nil
	}
}

// trackReplacedLocked records a client clientFor took out of the cache until
// closeReplaced closed it. The caller holds cacheMu.
func (s *Service) trackReplacedLocked(client *cachedClient) {
	if s.replaced == nil {
		s.replaced = make(map[*cachedClient]struct{})
	}
	s.replaced[client] = struct{}{}
}

// closeReplaced closes a replaced client: at once when it is idle, else in the
// background after its last operation, so a call with the current settings
// never waits for one that runs with the earlier ones.
func (s *Service) closeReplaced(profileID uint64, client *cachedClient) {
	closeIt := func() {
		s.closeClient(profileID, client.closeWhenIdle, "bmc: failed to close replaced client")
		s.cacheMu.Lock()
		delete(s.replaced, client)
		s.cacheMu.Unlock()
		close(client.closed)
	}
	if client.idle() {
		closeIt()
		return
	}
	go closeIt()
}

// startBuildLocked registers a client build for the profile. The caller holds
// cacheMu and ends the build with endBuildLocked.
func (s *Service) startBuildLocked(profileID uint64) *pendingBuild {
	build, ok := s.builds[profileID]
	if !ok {
		if s.builds == nil {
			s.builds = make(map[uint64]*pendingBuild)
		}
		build = &pendingBuild{}
		s.builds[profileID] = build
	}
	build.builders++
	return build
}

// endBuildLocked ends a build and drops the profile's entry with its last
// builder. A stale entry is already out of the map, and the profile may have
// a newer one, which is left alone. The caller holds cacheMu.
func (s *Service) endBuildLocked(profileID uint64, build *pendingBuild) {
	build.builders--
	if build.builders == 0 && s.builds[profileID] == build {
		delete(s.builds, profileID)
	}
}

// cacheLocked caches the profile's client. The caller holds cacheMu.
func (s *Service) cacheLocked(profileID uint64, client *cachedClient) {
	if s.clients == nil {
		s.clients = make(map[uint64]*cachedClient)
	}
	s.clients[profileID] = client
}

// closeClient closes, with closeFn, a client that is not (or no longer) cached
// and logs a failure as a warning with the profile ID only: no address or
// credential.
func (s *Service) closeClient(profileID uint64, closeFn func() error, msg string) {
	if err := closeFn(); err != nil {
		s.logger.Warn(msg,
			slog.Uint64("profile_id", profileID),
			slog.String("error", err.Error()))
	}
}

// Invalidate drops the profile's cached client and closes it, so the next
// call builds a client from the configuration the profile store holds then.
// A client built from a configuration read before Invalidate is not cached
// after it returns. A profile with neither a cached client nor a build in
// flight is a no-op, and other profiles are never affected. A failed close is
// logged and not returned: the client is out of the cache either way.
//
// Operations already running on the client finish on it: Invalidate waits for
// them before the close, so none of them fails with ErrClientClosed. The wait
// and the close hold no lock, and calls made meanwhile use a new client.
func (s *Service) Invalidate(profileID uint64) {
	s.cacheMu.Lock()
	if build, ok := s.builds[profileID]; ok {
		build.stale = true
		delete(s.builds, profileID)
	}
	cached, ok := s.clients[profileID]
	delete(s.clients, profileID)
	s.cacheMu.Unlock()
	if !ok {
		return
	}
	s.closeClient(profileID, cached.closeWhenIdle, "bmc: failed to close invalidated client")
}

// PowerOn powers on the system identified by the given profile ID.
func (s *Service) PowerOn(ctx context.Context, profileID uint64) error {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return err
	}
	defer client.release()
	return client.PowerOn(ctx)
}

// PowerOff powers off the system identified by the given profile ID.
func (s *Service) PowerOff(ctx context.Context, profileID uint64) error {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return err
	}
	defer client.release()
	return client.PowerOff(ctx)
}

// PowerReset performs a hard reset on the system identified by the given profile ID.
func (s *Service) PowerReset(ctx context.Context, profileID uint64) error {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return err
	}
	defer client.release()
	return client.PowerReset(ctx)
}

// PowerCycle power cycles the system identified by the given profile ID.
func (s *Service) PowerCycle(ctx context.Context, profileID uint64) error {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return err
	}
	defer client.release()
	return client.PowerCycle(ctx)
}

// PowerStatus returns the power state of the system identified by the given profile ID.
func (s *Service) PowerStatus(ctx context.Context, profileID uint64) (PowerState, error) {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return PowerStateUnknown, err
	}
	defer client.release()
	return client.PowerStatus(ctx)
}

// SetBootDevice sets the boot device for the system identified by the given profile ID.
func (s *Service) SetBootDevice(ctx context.Context, profileID uint64, device BootDevice, persistent bool) error {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return err
	}
	defer client.release()
	return client.SetBootDevice(ctx, device, persistent)
}

// GetBootDevice returns the boot device override for the system identified by the given profile ID.
func (s *Service) GetBootDevice(ctx context.Context, profileID uint64) (BootDevice, error) {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return BootDeviceNone, err
	}
	defer client.release()
	return client.GetBootDevice(ctx)
}

// MountISO mounts an ISO image on the system identified by the given profile ID.
func (s *Service) MountISO(ctx context.Context, profileID uint64, isoURL string) error {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return err
	}
	defer client.release()
	return client.MountISO(ctx, isoURL)
}

// UnmountISO unmounts virtual media on the system identified by the given profile ID.
func (s *Service) UnmountISO(ctx context.Context, profileID uint64) error {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return err
	}
	defer client.release()
	return client.UnmountISO(ctx)
}

// VirtualMediaStatus returns virtual media state for the system identified by the given profile ID.
func (s *Service) VirtualMediaStatus(ctx context.Context, profileID uint64) (*VirtualMediaInfo, error) {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return nil, err
	}
	defer client.release()
	return client.VirtualMediaStatus(ctx)
}

// GetSensors returns sensor readings from the system identified by the given profile ID.
func (s *Service) GetSensors(ctx context.Context, profileID uint64) ([]SensorReading, error) {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return nil, err
	}
	defer client.release()
	return client.GetSensors(ctx)
}

// GetSystemInfo returns system info from the system identified by the given profile ID.
func (s *Service) GetSystemInfo(ctx context.Context, profileID uint64) (*SystemInfo, error) {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return nil, err
	}
	defer client.release()
	return client.GetSystemInfo(ctx)
}

// DiscoverMACs returns every MAC address the controller of the given profile ID
// reports for its machine, the primary first. Its errors are those of the
// package function DiscoverMACs, which opens its own connection.
func (s *Service) DiscoverMACs(ctx context.Context, profileID uint64) ([]string, error) {
	config, err := s.profileConfig(ctx, profileID)
	if err != nil {
		return nil, err
	}
	return DiscoverMACs(ctx, config, s.logger)
}

// Close removes the clients cached when it is called and closes each one,
// returning the first close error. The removal is one step under cacheMu, so
// Close and Invalidate never both take one client, and a replacement cached
// while Close runs stays cached for the next Invalidate or Close. Like
// Invalidate, it waits for the operations running on a client before closing
// it, with no lock held. It also waits until the clients replaced before it was
// called are closed; a failure to close one of those is logged, not returned.
func (s *Service) Close() error {
	s.cacheMu.Lock()
	detached := s.clients
	s.clients = nil
	replaced := make([]*cachedClient, 0, len(s.replaced))
	for client := range s.replaced {
		replaced = append(replaced, client)
	}
	s.cacheMu.Unlock()

	var firstErr error
	for _, client := range detached {
		if err := client.closeWhenIdle(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, client := range replaced {
		<-client.closed
	}
	return firstErr
}
