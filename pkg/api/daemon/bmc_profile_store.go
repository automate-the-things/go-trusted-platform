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

package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	bmcwebsvc "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/bmc"
)

// =============================================================================
// ProfileStore adapter
// =============================================================================

// ErrBMCProfileNilConfig indicates that the DeviceProfile has no BMC config.
type ErrBMCProfileNilConfig struct {
	ProfileID uint64
}

// Error returns the error message.
func (e ErrBMCProfileNilConfig) Error() string {
	return fmt.Sprintf("device profile %d has no BMC configuration", e.ProfileID)
}

// errStoredAccountIncomplete indicates that the credential store answered
// with a record that lacks a user name or a password.
type errStoredAccountIncomplete struct{}

// Error returns the error message.
func (errStoredAccountIncomplete) Error() string {
	return "stored BMC account record is incomplete"
}

// errStoredAccountRead indicates that the credential store failed to answer.
// Its text is fixed because it reaches the client; errors.Is and errors.As
// find the store's error.
type errStoredAccountRead struct {
	cause error
}

// Error returns the error message.
func (errStoredAccountRead) Error() string {
	return "stored BMC account could not be read"
}

// Unwrap returns the store's error.
func (e errStoredAccountRead) Unwrap() error { return e.cause }

// storedAccountReadError logs the credential store's error and returns the
// lookup failure for profile id, whose text does not repeat it.
func storedAccountReadError(ctx context.Context, id uint64, err error) error {
	slog.ErrorContext(ctx, "bmc: stored account could not be read",
		slog.Uint64("profile_id", id),
		slog.String("error", err.Error()))
	return bmc.ErrProfileLookup{ProfileID: id, Cause: errStoredAccountRead{cause: err}}
}

// deviceProfileStore adapts a device.DeviceProfileService and an optional
// app.App into the bmc.ProfileStore interface. It translates DeviceProfile.BMC
// (entities.BMCConfig) into the *bmc.Config that the bmc.Service requires,
// and optionally wires in a TLS provider from the app's trust resolver.
type deviceProfileStore struct {
	profileSvc  device.DeviceProfileService
	tlsProvider bmc.TLSProvider     // may be nil
	credStore   bmc.CredentialStore // may be nil
}

// Compile-time check.
var _ bmc.ProfileEndpointStore = (*deviceProfileStore)(nil)

// newDeviceProfileStore constructs a deviceProfileStore. tlsProvider may be
// nil; when non-nil it is injected into every *bmc.Config returned by Get so
// daemon-mode BMC operations route TLS through the platform trust resolver.
// credStore may be nil; when non-nil the account stored for the profile's
// BMC address and port replaces the profile's own (see profileBMCConfig).
func newDeviceProfileStore(profileSvc device.DeviceProfileService, tlsProvider bmc.TLSProvider, credStore bmc.CredentialStore) *deviceProfileStore {
	return &deviceProfileStore{
		profileSvc:  profileSvc,
		tlsProvider: tlsProvider,
		credStore:   credStore,
	}
}

// bmcProfileLookupError classifies a device.ProfileService.Get failure: a
// real miss (or an ID that names no profile) is bmc.ErrProfileNotFound, any
// other failure is bmc.ErrProfileLookup carrying the storage error, so an
// outage never reaches the caller as a 404.
func bmcProfileLookupError(id uint64, err error) error {
	if device.IsProfileNotFound(err) {
		return bmc.ErrProfileNotFound{ProfileID: id}
	}
	return bmc.ErrProfileLookup{ProfileID: id, Cause: err}
}

// Get retrieves the DeviceProfile by id, extracts its BMC sub-config, and
// maps it into a *bmc.Config. Returns bmc.ErrProfileNotFound when the profile
// is absent or has no BMC configuration.
func (s *deviceProfileStore) Get(ctx context.Context, id uint64) (*bmc.Config, error) {
	profile, err := s.profile(ctx, id)
	if err != nil {
		return nil, err
	}
	return profileBMCConfig(ctx, id, profile, s.tlsProvider, s.credStore)
}

// Endpoint implements bmc.ProfileEndpointStore: it reads the profile alone,
// never the stored account.
func (s *deviceProfileStore) Endpoint(ctx context.Context, id uint64) (*bmc.Config, error) {
	profile, err := s.profile(ctx, id)
	if err != nil {
		return nil, err
	}
	cfg := profileBMCToConfig(profile, s.tlsProvider)
	cfg.Username, cfg.Password = "", ""
	return cfg, nil
}

// Account implements bmc.ProfileEndpointStore: one read of the profile gives
// both the controller check sees and the one whose account is settled.
func (s *deviceProfileStore) Account(ctx context.Context, id uint64, check func(*bmc.Config) error) (*bmc.Config, error) {
	profile, err := s.profile(ctx, id)
	if err != nil {
		return nil, err
	}
	endpoint := profileBMCToConfig(profile, s.tlsProvider)
	endpoint.Username, endpoint.Password = "", ""
	if err := check(endpoint); err != nil {
		return nil, err
	}
	return profileBMCConfig(ctx, id, profile, s.tlsProvider, s.credStore)
}

// profile reads the device profile id, which must have a BMC.
func (s *deviceProfileStore) profile(ctx context.Context, id uint64) (*entities.DeviceProfile, error) {
	profile, err := s.profileSvc.Get(ctx, id)
	if err != nil {
		return nil, bmcProfileLookupError(id, err)
	}
	if profile.BMC == nil {
		return nil, bmc.ErrProfileNotFound{ProfileID: id}
	}
	return profile, nil
}

// profileBMCConfig is the one place a device profile becomes the *bmc.Config
// a BMC operation or an enrollment uses. It maps the profile with
// profileBMCToConfig and, when credStore is non-nil, replaces the account
// with the one stored under bmc.ConfigCredentialName of the profile's BMC
// config: the name enrollment stores it under. With no record
// (bmc.ErrCredentialsNotFound) the profile's own account stays. Any other
// store failure, and a record without a user name or a password, is
// bmc.ErrProfileLookup and never falls back to the profile's password, which
// can be an old one. The error's text holds neither a password nor the
// store's own text. A record with the two passwords of an unfinished rotation
// is settled first (settleStoredAccount), and its error passes through.
func profileBMCConfig(ctx context.Context, id uint64, profile *entities.DeviceProfile, tlsProvider bmc.TLSProvider, credStore bmc.CredentialStore) (*bmc.Config, error) {
	cfg := profileBMCToConfig(profile, tlsProvider)
	if credStore == nil || cfg.Address == "" {
		return cfg, nil
	}
	name := bmc.ConfigCredentialName(cfg)
	creds, err := credStore.Get(ctx, name)
	if err != nil && !errors.As(err, new(bmc.ErrCredentialsNotFound)) {
		return nil, storedAccountReadError(ctx, id, err)
	}
	if creds != nil && creds.Pending != nil {
		creds.Destroy()
		creds, err = settleStoredAccount(ctx, id, name, cfg, credStore)
	}
	if errors.As(err, new(bmc.ErrCredentialsNotFound)) {
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}
	if creds == nil || creds.Password == nil {
		return nil, bmc.ErrProfileLookup{ProfileID: id, Cause: errStoredAccountIncomplete{}}
	}
	defer creds.Destroy()
	cfg.Username = creds.Username
	if err := creds.Password.Open(func(pw []byte) error {
		cfg.Password = string(pw)
		return nil
	}); err != nil {
		return nil, storedAccountReadError(ctx, id, err)
	}
	if cfg.Username == "" || cfg.Password == "" {
		return nil, bmc.ErrProfileLookup{ProfileID: id, Cause: errStoredAccountIncomplete{}}
	}
	return cfg, nil
}

// credentialSettler is a credential store that settles an uncertain
// credential.
type credentialSettler interface {
	Settle(ctx context.Context, profileID uint64, name string, cfg *bmc.Config) (*bmc.Credentials, error)
}

// Compile-time check.
var _ credentialSettler = (*bmc.CredentialSettler)(nil)

// settleStoredAccount returns the account stored under name after the
// controller of cfg has shown which of its two passwords it has. A store that
// cannot settle leaves the credential uncertain: neither password is used.
func settleStoredAccount(ctx context.Context, id uint64, name string, cfg *bmc.Config, credStore bmc.CredentialStore) (*bmc.Credentials, error) {
	settler, ok := credStore.(credentialSettler)
	if !ok {
		return nil, bmc.ErrCredentialUncertain{Name: name}
	}
	creds, err := settler.Settle(ctx, id, name, cfg)
	if errors.As(err, new(bmc.ErrCredentialSettleStore)) {
		return nil, bmc.ErrProfileLookup{ProfileID: id, Cause: err}
	}
	return creds, err
}

// profileBMCToConfig maps entities.BMCConfig into *bmc.Config. The tlsProvider
// is injected when non-nil; this overrides any static TLS settings so every
// daemon connection uses the class-BMC trust chain. The profile ID is the
// device ID for enrollment purposes (DeviceProfile and Device share the same
// ID namespace for BMC-managed devices enrolled this way).
func profileBMCToConfig(profile *entities.DeviceProfile, tlsProvider bmc.TLSProvider) *bmc.Config {
	eb := profile.BMC
	cfg := &bmc.Config{
		Address:  eb.Address,
		Port:     eb.EffectivePort(),
		Username: eb.Username,
		Password: eb.Password,
		Protocol: bmc.Protocol(eb.Protocol),
		TLS:      tlsProvider,
	}
	return cfg
}

// =============================================================================
// BMCEnroller interface
// =============================================================================

// BMCEnroller performs the BMC enrollment ceremony. It is satisfied by
// *app.App and injected into the gRPC service, REST handler, MCP provider,
// and QUIC handler so every transport uses the same logic.
type BMCEnroller interface {
	// EnrollBMC performs the BMC enrollment ceremony for the device
	// identified by deviceID using bmcCfg and the given opts.
	EnrollBMC(ctx context.Context, deviceID uint64, bmcCfg *bmc.Config, opts *app.BMCEnrollOptions) (*app.BMCEnrollResult, error)

	// BMCTLSProvider returns a bmc.TLSProvider backed by the platform's
	// trust resolver (ClassBMC). Returns nil when no resolver is available.
	BMCTLSProvider() bmc.TLSProvider
}

// ErrBMCEnrollerNotConfigured indicates the BMC enroller is not wired into
// the daemon. Returned by all EnrollBMC entry points when the App is absent.
type ErrBMCEnrollerNotConfigured struct{}

// Error returns the error message.
func (ErrBMCEnrollerNotConfigured) Error() string {
	return "bmc enroller not configured (daemon started without App)"
}

// =============================================================================
// REST ProfileLookup adapter
// =============================================================================

// profileLookupAdapter adapts a device.DeviceProfileService into the
// bmcwebsvc.ProfileLookup interface so the REST handler can resolve
// *bmc.Config from a profileID without importing device directly.
type profileLookupAdapter struct {
	profileSvc device.DeviceProfileService
	credStore  bmc.CredentialStore // may be nil
}

// BMCConfig implements bmcwebsvc.ProfileLookup.
func (a *profileLookupAdapter) BMCConfig(ctx context.Context, profileID uint64, tlsProvider bmc.TLSProvider) (*bmc.Config, error) {
	if a.profileSvc == nil {
		return nil, bmc.ErrProfileNotFound{ProfileID: profileID}
	}
	profile, err := a.profileSvc.Get(ctx, profileID)
	if err != nil {
		return nil, bmcProfileLookupError(profileID, err)
	}
	if profile.BMC == nil {
		return nil, bmc.ErrProfileNotFound{ProfileID: profileID}
	}
	return profileBMCConfig(ctx, profileID, profile, tlsProvider, a.credStore)
}

// =============================================================================
// REST BMCEnrollerServicer adapter
// =============================================================================

// restBMCEnrollerAdapter adapts a BMCEnroller (which uses app.* types) into
// the bmcwebsvc.BMCEnrollerServicer interface (which uses webservice-local
// types) so the REST handler stays decoupled from pkg/app.
type restBMCEnrollerAdapter struct {
	enroller BMCEnroller
}

// Compile-time check.
var _ bmcwebsvc.BMCEnrollerServicer = (*restBMCEnrollerAdapter)(nil)

// newRESTBMCEnrollerAdapter wraps a BMCEnroller as a bmcwebsvc.BMCEnrollerServicer.
func newRESTBMCEnrollerAdapter(e BMCEnroller) *restBMCEnrollerAdapter {
	return &restBMCEnrollerAdapter{enroller: e}
}

// EnrollBMC implements bmcwebsvc.BMCEnrollerServicer. It converts the webservice-
// local EnrollOptions to app.BMCEnrollOptions, calls the underlying BMCEnroller,
// and maps the result back to the webservice-local EnrollResult.
func (a *restBMCEnrollerAdapter) EnrollBMC(ctx context.Context, deviceID uint64, bmcCfg *bmc.Config, opts *bmcwebsvc.EnrollOptions) (*bmcwebsvc.EnrollResult, error) {
	appOpts := restEnrollOptsToApp(opts)
	result, err := a.enroller.EnrollBMC(ctx, deviceID, bmcCfg, appOpts)
	if err != nil {
		return nil, err
	}
	return appEnrollResultToREST(result), nil
}

// BMCTLSProvider implements bmcwebsvc.BMCEnrollerServicer.
func (a *restBMCEnrollerAdapter) BMCTLSProvider() bmc.TLSProvider {
	return a.enroller.BMCTLSProvider()
}

// restEnrollOptsToApp converts the webservice-local EnrollOptions to the
// app.BMCEnrollOptions type expected by the BMCEnroller.
func restEnrollOptsToApp(opts *bmcwebsvc.EnrollOptions) *app.BMCEnrollOptions {
	if opts == nil {
		return &app.BMCEnrollOptions{}
	}
	return &app.BMCEnrollOptions{
		ReplaceCertificate: opts.ReplaceCertificate,
		RotatePassword:     opts.RotatePassword,
		DNSRegister:        opts.DNSRegister,
		DANEPublish:        opts.DANEPublish,
		DeviceID:           opts.DeviceID,
	}
}

// appEnrollResultToREST converts app.BMCEnrollResult to the webservice-local
// EnrollResult so the REST handler can serialize it without importing pkg/app.
func appEnrollResultToREST(r *app.BMCEnrollResult) *bmcwebsvc.EnrollResult {
	if r == nil {
		return &bmcwebsvc.EnrollResult{}
	}
	steps := make([]bmcwebsvc.EnrollStep, len(r.Steps))
	for i, s := range r.Steps {
		steps[i] = bmcwebsvc.EnrollStep{
			Name:   s.Name,
			OK:     s.OK,
			Detail: s.Detail,
		}
	}
	return &bmcwebsvc.EnrollResult{
		DeviceID:       r.DeviceID,
		Endpoint:       r.Endpoint,
		Hostname:       r.Hostname,
		DNSName:        r.DNSName,
		PinSPKISHA256:  r.PinSPKISHA256,
		FactoryCertPEM: r.FactoryCertPEM,
		FactoryCertMeta: bmcwebsvc.FactoryCertMeta{
			Subject:      r.FactoryCertMeta.Subject,
			Issuer:       r.FactoryCertMeta.Issuer,
			SerialNumber: r.FactoryCertMeta.SerialNumber,
			NotBefore:    r.FactoryCertMeta.NotBefore,
			NotAfter:     r.FactoryCertMeta.NotAfter,
			SPKISHA256:   r.FactoryCertMeta.SPKISHA256,
			SHA256:       r.FactoryCertMeta.SHA256,
			CapturedAt:   r.FactoryCertMeta.CapturedAt,
		},
		NewCertPEM: r.NewCertPEM,
		CACertPEM:  r.CACertPEM,
		Steps:      steps,
	}
}
