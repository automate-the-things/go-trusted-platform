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
)

// Service manages BMC client lifecycle and provides the business logic layer.
type Service struct {
	// cacheMu guards clients, the client cached per profile ID: whoever
	// removes a client under it, Invalidate or Close, is the one to close it.
	// It also guards builds, the client builds in flight per profile ID, so
	// Invalidate marks the builds of its own profile stale and no other: a
	// client built from a configuration read before an Invalidate is never
	// cached after it. An entry lasts only while a build runs, which keeps the
	// state bounded however many profile IDs callers ask for.
	cacheMu  sync.Mutex
	clients  map[uint64]*cachedClient
	builds   map[uint64]*pendingBuild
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

// userLockStripes returns the lock stripes, making them on first use.
// cachedClient is a cached client and the operations running on it. clientFor
// adds an operation under cacheMu while the client is cached, so once the
// client is out of the cache no operation can start on it and closeWhenIdle
// waits for the last one.
type cachedClient struct {
	Client
	ops sync.WaitGroup
}

// release ends an operation clientFor started.
func (c *cachedClient) release() {
	c.ops.Done()
}

// closeWhenIdle waits for the operations in flight and closes the client. The
// client must be out of the cache, and the caller must not hold cacheMu or an
// operation on the client.
func (c *cachedClient) closeWhenIdle() error {
	c.ops.Wait()
	return c.Close()
}

// pendingBuild is the client builds in flight for one profile that no
// Invalidate has overtaken. cacheMu guards it.
type pendingBuild struct {
	builders int
	stale    bool
}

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

// clientFor returns a cached BMC client for the given profile ID,
// creating one if it does not already exist. The client stays open until the
// caller calls its release, which the caller must do when its operation ends.
func (s *Service) clientFor(ctx context.Context, profileID uint64) (*cachedClient, error) {
	for {
		// The build is registered before the configuration is read, so a
		// stale mark on it at store time means an Invalidate may have dropped
		// a configuration this build read.
		s.cacheMu.Lock()
		existing, ok := s.clients[profileID]
		if ok {
			existing.ops.Add(1)
			s.cacheMu.Unlock()
			return existing, nil
		}
		build := s.startBuildLocked(profileID)
		s.cacheMu.Unlock()

		client, err := s.newClient(ctx, profileID)

		s.cacheMu.Lock()
		s.endBuildLocked(profileID, build)
		if err != nil {
			s.cacheMu.Unlock()
			return nil, err
		}
		if build.stale {
			s.cacheMu.Unlock()
			// An Invalidate ran while this client was built: it may hold a
			// stale configuration, so close it and read the profile again.
			s.closeClient(profileID, client.Close, "bmc: failed to close stale client")
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			continue
		}
		cached, ok := s.clients[profileID]
		if !ok {
			cached = s.cacheLocked(profileID, client)
		}
		cached.ops.Add(1)
		s.cacheMu.Unlock()
		if ok {
			// Another goroutine created the client first; close ours.
			s.closeClient(profileID, client.Close, "bmc: failed to close duplicate client")
		}
		return cached, nil
	}
}

// newClient reads the profile's configuration and builds a client from it.
func (s *Service) newClient(ctx context.Context, profileID uint64) (Client, error) {
	// Profiles is an optional dependency (see NewService): when no profile
	// store is wired, profile-based methods cannot resolve config and must
	// report the profile as missing rather than dereferencing a nil store.
	config, err := s.profileConfig(ctx, profileID)
	if err != nil {
		return nil, err
	}
	return s.factory.NewClient(config)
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
func (s *Service) cacheLocked(profileID uint64, client Client) *cachedClient {
	if s.clients == nil {
		s.clients = make(map[uint64]*cachedClient)
	}
	cached := &cachedClient{Client: client}
	s.clients[profileID] = cached
	return cached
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

// Close removes the clients cached when it is called and closes each one,
// returning the first close error. The removal is one step under cacheMu, so
// Close and Invalidate never both take one client, and a replacement cached
// while Close runs stays cached for the next Invalidate or Close. Like
// Invalidate, it waits for the operations running on a client before closing
// it, with no lock held.
func (s *Service) Close() error {
	s.cacheMu.Lock()
	detached := s.clients
	s.clients = nil
	s.cacheMu.Unlock()

	var firstErr error
	for _, client := range detached {
		if err := client.closeWhenIdle(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
