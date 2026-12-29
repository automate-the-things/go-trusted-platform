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

// cachedClient is a client and the connection settings it was built from.
type cachedClient struct {
	client Client
	config Config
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

// Service manages BMC client lifecycle and provides the business logic layer.
type Service struct {
	clients sync.Map // map[uint64]*cachedClient
	// cacheMu orders the store of a newly built client against Invalidate,
	// and generation counts the Invalidate calls: clientFor stores a client
	// only if no Invalidate ran since it began to read the configuration, so
	// a client built from a configuration read before an Invalidate is never
	// cached after it. One counter for the whole service keeps the state
	// bounded however many profile IDs callers ask for.
	cacheMu    sync.Mutex
	generation uint64
	factory    ClientFactory
	profiles   ProfileStore
	logger     *slog.Logger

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

// clientFor returns the BMC client of the given profile ID. The profile's
// configuration is read on every call, so a profile or stored account that
// can no longer be used fails the call, and a cached client is used only
// while its endpoint and account are the current ones. Otherwise a new client
// takes its place and the old one is closed.
func (s *Service) clientFor(ctx context.Context, profileID uint64) (Client, error) {
	for {
		// The generation and the cache entry are read before the configuration,
		// so a change in either at store time means this build may have read an
		// older configuration than the one in use.
		s.cacheMu.Lock()
		generation := s.generation
		before, _ := s.cached(profileID)
		s.cacheMu.Unlock()

		// Profiles is an optional dependency (see NewService): when no profile
		// store is wired, profile-based methods cannot resolve config and must
		// report the profile as missing rather than dereferencing a nil store.
		config, err := s.profileConfig(ctx, profileID)
		if err != nil {
			return nil, err
		}
		if cached, ok := s.cached(profileID); ok && cached.builtFrom(config) {
			return cached.client, nil
		}

		built := &cachedClient{config: *config}
		built.client, err = s.factory.NewClient(config)
		if err != nil {
			return nil, err
		}

		s.cacheMu.Lock()
		if s.generation != generation {
			s.cacheMu.Unlock()
			// An Invalidate ran while this client was built: it may hold a
			// stale configuration, so close it and read the profile again.
			s.closeClient(profileID, built.client, "bmc: failed to close stale client")
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			continue
		}
		previous, ok := s.cached(profileID)
		if ok && previous.builtFrom(config) {
			s.cacheMu.Unlock()
			// Another goroutine created the client first; close ours.
			s.closeClient(profileID, built.client, "bmc: failed to close duplicate client")
			return previous.client, nil
		}
		if ok && previous != before {
			s.cacheMu.Unlock()
			// Another caller stored a client of other settings while this one
			// was built: only a fresh read tells which settings are current.
			s.closeClient(profileID, built.client, "bmc: failed to close stale client")
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			continue
		}
		s.clients.Store(profileID, built)
		s.cacheMu.Unlock()
		if ok {
			s.closeClient(profileID, previous.client, "bmc: failed to close replaced client")
		}
		return built.client, nil
	}
}

// cached returns the profile's cache entry.
func (s *Service) cached(profileID uint64) (*cachedClient, bool) {
	value, ok := s.clients.Load(profileID)
	if !ok {
		return nil, false
	}
	return value.(*cachedClient), true
}

// closeClient closes a client that is not (or no longer) cached and logs a
// failure as a warning with the profile ID only: no address or credential.
func (s *Service) closeClient(profileID uint64, client Client, msg string) {
	if err := client.Close(); err != nil {
		s.logger.Warn(msg,
			slog.Uint64("profile_id", profileID),
			slog.String("error", err.Error()))
	}
}

// Invalidate drops the profile's cached client and closes it, so the next
// call builds a client from the configuration the profile store holds then.
// A client built from a configuration read before Invalidate is not cached
// after it returns. A profile with no cached client is a no-op. A failed
// close is logged and not returned: the client is out of the cache either
// way. The close runs without a lock held, since closing a client waits for
// its operations in flight.
func (s *Service) Invalidate(profileID uint64) {
	s.cacheMu.Lock()
	s.generation++
	cached, ok := s.clients.LoadAndDelete(profileID)
	s.cacheMu.Unlock()
	if !ok {
		return
	}
	s.closeClient(profileID, cached.(*cachedClient).client, "bmc: failed to close invalidated client")
}

// PowerOn powers on the system identified by the given profile ID.
func (s *Service) PowerOn(ctx context.Context, profileID uint64) error {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return err
	}
	return client.PowerOn(ctx)
}

// PowerOff powers off the system identified by the given profile ID.
func (s *Service) PowerOff(ctx context.Context, profileID uint64) error {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return err
	}
	return client.PowerOff(ctx)
}

// PowerReset performs a hard reset on the system identified by the given profile ID.
func (s *Service) PowerReset(ctx context.Context, profileID uint64) error {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return err
	}
	return client.PowerReset(ctx)
}

// PowerCycle power cycles the system identified by the given profile ID.
func (s *Service) PowerCycle(ctx context.Context, profileID uint64) error {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return err
	}
	return client.PowerCycle(ctx)
}

// PowerStatus returns the power state of the system identified by the given profile ID.
func (s *Service) PowerStatus(ctx context.Context, profileID uint64) (PowerState, error) {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return PowerStateUnknown, err
	}
	return client.PowerStatus(ctx)
}

// SetBootDevice sets the boot device for the system identified by the given profile ID.
func (s *Service) SetBootDevice(ctx context.Context, profileID uint64, device BootDevice, persistent bool) error {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return err
	}
	return client.SetBootDevice(ctx, device, persistent)
}

// GetBootDevice returns the boot device override for the system identified by the given profile ID.
func (s *Service) GetBootDevice(ctx context.Context, profileID uint64) (BootDevice, error) {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return BootDeviceNone, err
	}
	return client.GetBootDevice(ctx)
}

// MountISO mounts an ISO image on the system identified by the given profile ID.
func (s *Service) MountISO(ctx context.Context, profileID uint64, isoURL string) error {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return err
	}
	return client.MountISO(ctx, isoURL)
}

// UnmountISO unmounts virtual media on the system identified by the given profile ID.
func (s *Service) UnmountISO(ctx context.Context, profileID uint64) error {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return err
	}
	return client.UnmountISO(ctx)
}

// VirtualMediaStatus returns virtual media state for the system identified by the given profile ID.
func (s *Service) VirtualMediaStatus(ctx context.Context, profileID uint64) (*VirtualMediaInfo, error) {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return nil, err
	}
	return client.VirtualMediaStatus(ctx)
}

// GetSensors returns sensor readings from the system identified by the given profile ID.
func (s *Service) GetSensors(ctx context.Context, profileID uint64) ([]SensorReading, error) {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return nil, err
	}
	return client.GetSensors(ctx)
}

// GetSystemInfo returns system info from the system identified by the given profile ID.
func (s *Service) GetSystemInfo(ctx context.Context, profileID uint64) (*SystemInfo, error) {
	client, err := s.clientFor(ctx, profileID)
	if err != nil {
		return nil, err
	}
	return client.GetSystemInfo(ctx)
}

// Close closes all cached BMC clients and removes them from the cache.
func (s *Service) Close() error {
	var firstErr error
	s.clients.Range(func(key, value any) bool {
		client := value.(*cachedClient).client
		if err := client.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.clients.Delete(key)
		return true
	})
	return firstErr
}
