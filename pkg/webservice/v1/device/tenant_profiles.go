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

package device

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

const entityDeviceProfile = "DeviceProfile"

// ErrProfileTenantForbidden refuses a profile request that names a tenant
// other than the caller's own.
type ErrProfileTenantForbidden struct {
	Requested string
}

func (e ErrProfileTenantForbidden) Error() string {
	return fmt.Sprintf("device profile request names tenant %q: caller may not act on another tenant", e.Requested)
}

// ErrProfileCallerRefused refuses a profile request whose caller acts in no
// tenant. Cause says why, when the caller's identity was refused.
type ErrProfileCallerRefused struct {
	Cause error
}

func (e ErrProfileCallerRefused) Error() string {
	const reason = "device profile request refused: caller acts in no tenant"
	if e.Cause == nil {
		return reason
	}
	return reason + ": " + e.Cause.Error()
}

func (e ErrProfileCallerRefused) Unwrap() error { return e.Cause }

// tenantProfileService is a device.DeviceProfileService held to the tenant of
// the caller on each call's context, as tenantTemplateService holds templates:
// a profile records the caller's tenant when it is stored, another tenant's
// profile is answered as one that is not stored, and a profile stored without
// a tenant belongs to the system tenant, or to nobody when none is configured.
type tenantProfileService struct {
	device.DeviceProfileService
	records        device.TenantRecords[*entities.DeviceProfile]
	systemTenantID string
	caller         TemplateCaller
}

var _ device.ConfigForDeviceFinder = (*tenantProfileService)(nil)

// NewTenantProfileService holds profiles to the tenant caller names. A nil
// caller reads the platform token or IAM session of the webservice listener.
// A nil service stays nil, and one that is held already is returned as is.
func NewTenantProfileService(
	profiles device.DeviceProfileService,
	systemTenantID string,
	caller TemplateCaller,
) device.DeviceProfileService {
	if profiles == nil {
		return nil
	}
	if held, ok := profiles.(*tenantProfileService); ok {
		return held
	}
	if caller == nil {
		caller = sessionTemplateCaller
	}
	return &tenantProfileService{
		DeviceProfileService: profiles,
		records:              profileRecords(profiles),
		systemTenantID:       systemTenantID,
		caller:               caller,
	}
}

// callerFor returns the caller's tenant for a request that names requested,
// where an empty requested means the caller's own.
func (s *tenantProfileService) callerFor(ctx context.Context, requested string) (string, error) {
	caller, err := s.caller(ctx)
	if err != nil || caller == "" {
		return "", ErrProfileCallerRefused{Cause: err}
	}
	if requested != "" && requested != caller {
		return "", ErrProfileTenantForbidden{Requested: requested}
	}
	return caller, nil
}

// adopted returns profile with the tenant it belongs to.
func adopted(profile *entities.DeviceProfile, caller string) *entities.DeviceProfile {
	if profile.TenantID == caller {
		return profile
	}
	owned := *profile
	owned.TenantID = caller
	return &owned
}

// lookup reads caller's profile id. msg opens the error of a miss.
func (s *tenantProfileService) lookup(ctx context.Context, caller string, id uint64, msg string) (*entities.DeviceProfile, error) {
	stored, owner, err := s.records.LookupTenant(ctx, id, tenantsOf(s.systemTenantID, caller)...)
	if err != nil {
		return nil, ErrTenantRecordRead{EntityType: entityDeviceProfile, Cause: err}
	}
	if owner != quicbaas.TenantLookupOwn {
		return nil, &device.WrappedError{Msg: msg, Err: quicbaas.ErrNotFound{EntityType: entityDeviceProfile, ID: id}}
	}
	return adopted(stored, caller), nil
}

// own reads every profile of the caller's tenant in ascending ID order.
func (s *tenantProfileService) own(ctx context.Context) ([]*entities.DeviceProfile, error) {
	caller, err := s.callerFor(ctx, "")
	if err != nil {
		return nil, err
	}
	stored, err := s.records.ListTenant(ctx, tenantsOf(s.systemTenantID, caller)...)
	if err != nil {
		return nil, ErrTenantRecordRead{EntityType: entityDeviceProfile, Cause: err}
	}
	profiles := make([]*entities.DeviceProfile, 0, len(stored))
	for _, profile := range stored {
		profiles = append(profiles, adopted(profile, caller))
	}
	return profiles, nil
}

// withOwn runs write once the caller is known to hold profile id, and keeps
// it so until write is done.
func (s *tenantProfileService) withOwn(ctx context.Context, caller string, id uint64, msg string, write func(ctx context.Context) error) error {
	return s.records.Exclusive(ctx, func(ctx context.Context) error {
		if _, err := s.lookup(ctx, caller, id, msg); err != nil {
			return err
		}
		return write(ctx)
	})
}

// Save stores profile in the caller's tenant. An ID another tenant's profile
// has is refused with device.ErrProfileIDTaken.
func (s *tenantProfileService) Save(ctx context.Context, profile *entities.DeviceProfile) error {
	if profile == nil || profile.ID == 0 {
		return device.ErrInvalidProfileID{}
	}
	caller, err := s.callerFor(ctx, profile.TenantID)
	if err != nil {
		return err
	}
	return s.records.Exclusive(ctx, func(ctx context.Context) error {
		_, owner, err := s.records.LookupTenant(ctx, profile.ID, tenantsOf(s.systemTenantID, caller)...)
		if err != nil {
			return ErrTenantRecordRead{EntityType: entityDeviceProfile, Cause: err}
		}
		if owner == quicbaas.TenantLookupForeign {
			return device.ErrProfileIDTaken{ID: profile.ID}
		}
		profile.TenantID = caller
		return s.DeviceProfileService.Save(ctx, profile)
	})
}

// Get returns the caller's profile id.
func (s *tenantProfileService) Get(ctx context.Context, id uint64) (*entities.DeviceProfile, error) {
	caller, err := s.callerFor(ctx, "")
	if err != nil {
		return nil, err
	}
	if id == 0 {
		return nil, device.ErrInvalidProfileID{}
	}
	return s.lookup(ctx, caller, id, "failed to get profile")
}

// Delete removes the caller's profile.
func (s *tenantProfileService) Delete(ctx context.Context, profile *entities.DeviceProfile) error {
	if profile == nil || profile.ID == 0 {
		return device.ErrInvalidProfileID{}
	}
	caller, err := s.callerFor(ctx, "")
	if err != nil {
		return err
	}
	return s.withOwn(ctx, caller, profile.ID, "failed to get profile", func(ctx context.Context) error {
		return s.DeviceProfileService.Delete(ctx, profile)
	})
}

// Update replaces the caller's profile. The profile stays in its tenant.
func (s *tenantProfileService) Update(ctx context.Context, profile *entities.DeviceProfile, opts ...device.ProfileUpdateOption) error {
	if profile == nil || profile.ID == 0 {
		return device.ErrInvalidProfileID{}
	}
	caller, err := s.callerFor(ctx, profile.TenantID)
	if err != nil {
		return err
	}
	return s.withOwn(ctx, caller, profile.ID, "failed to get profile for update", func(ctx context.Context) error {
		profile.TenantID = caller
		return s.DeviceProfileService.Update(ctx, profile, opts...)
	})
}

// AssignToDeviceWithEK binds the caller's profile to a device identity.
func (s *tenantProfileService) AssignToDeviceWithEK(ctx context.Context, profileID uint64, ekSerial, mac, ekCertPEM string) error {
	if profileID == 0 {
		return device.ErrInvalidProfileID{}
	}
	caller, err := s.callerFor(ctx, "")
	if err != nil {
		return err
	}
	return s.withOwn(ctx, caller, profileID, "failed to get profile for assignment", func(ctx context.Context) error {
		return s.DeviceProfileService.AssignToDeviceWithEK(ctx, profileID, ekSerial, mac, ekCertPEM)
	})
}

// UnassignFromDevice clears the device binding of the caller's profile.
func (s *tenantProfileService) UnassignFromDevice(ctx context.Context, profileID uint64) error {
	if profileID == 0 {
		return device.ErrInvalidProfileID{}
	}
	caller, err := s.callerFor(ctx, "")
	if err != nil {
		return err
	}
	return s.withOwn(ctx, caller, profileID, "failed to get profile for unassignment", func(ctx context.Context) error {
		return s.DeviceProfileService.UnassignFromDevice(ctx, profileID)
	})
}

// Count returns the number of the caller's profiles.
func (s *tenantProfileService) Count(ctx context.Context) (int, error) {
	profiles, err := s.own(ctx)
	return len(profiles), err
}

// Page returns one page of the caller's profiles. Its totals count the
// caller's profiles only.
func (s *tenantProfileService) Page(ctx context.Context, query datastore.PageQuery) (datastore.PageResult[*entities.DeviceProfile], error) {
	profiles, err := s.own(ctx)
	if err != nil {
		return datastore.PageResult[*entities.DeviceProfile]{}, err
	}
	return pageOf(profiles, query), nil
}

// first returns the caller's profile with the lowest ID that fits, or
// notFound.
func (s *tenantProfileService) first(ctx context.Context, fits func(*entities.DeviceProfile) bool, notFound error) (*entities.DeviceProfile, error) {
	profiles, err := s.own(ctx)
	if err != nil {
		return nil, err
	}
	for _, profile := range profiles {
		if fits(profile) {
			return profile, nil
		}
	}
	return nil, notFound
}

// hasPrefixFold reports whether value starts with prefix in any letter case.
// An empty prefix is no rule and fits nothing.
func hasPrefixFold(value, prefix string) bool {
	return prefix != "" && strings.HasPrefix(strings.ToLower(value), strings.ToLower(prefix))
}

// FindByMACAddress returns the caller's profile whose MAC prefix rule fits.
func (s *tenantProfileService) FindByMACAddress(ctx context.Context, macAddr string) (*entities.DeviceProfile, error) {
	return s.first(ctx, func(profile *entities.DeviceProfile) bool {
		return profile.MatchRules != nil && hasPrefixFold(macAddr, profile.MatchRules.MACPrefix)
	}, &device.WrappedError{
		Msg: "failed to find profile by MAC address",
		Err: quicbaas.ErrNotFoundByIndex{EntityType: entityDeviceProfile, IndexField: "MACPrefix", Value: macAddr},
	})
}

// FindBySerial returns the caller's profile whose serial prefix rule fits.
func (s *tenantProfileService) FindBySerial(ctx context.Context, serial string) (*entities.DeviceProfile, error) {
	return s.first(ctx, func(profile *entities.DeviceProfile) bool {
		return profile.MatchRules != nil && hasPrefixFold(serial, profile.MatchRules.SerialPrefix)
	}, &device.WrappedError{
		Msg: "failed to find profile by serial",
		Err: quicbaas.ErrNotFoundByIndex{EntityType: entityDeviceProfile, IndexField: "SerialPrefix", Value: serial},
	})
}

// FindMatchingProfile returns the caller's profile whose match rules fit.
func (s *tenantProfileService) FindMatchingProfile(ctx context.Context, macAddr, serial, model string) (*entities.DeviceProfile, error) {
	return s.first(ctx, func(profile *entities.DeviceProfile) bool {
		return quicbaas.ProfileRulesMatch(profile, macAddr, serial, model)
	}, &device.WrappedError{
		Msg: "failed to find matching profile",
		Err: quicbaas.ErrNotFoundByIndex{EntityType: entityDeviceProfile, IndexField: "MatchRules", Value: "no match"},
	})
}

// FindProfileForDevice returns the caller's profile of a registered device, in
// the order device.ProfileService.FindProfileForDevice resolves one: the
// serial of its EK certificate, then the match rules.
func (s *tenantProfileService) FindProfileForDevice(ctx context.Context, dev *entities.Device) (*entities.DeviceProfile, error) {
	if dev == nil {
		return nil, device.ErrDeviceRequired{}
	}
	profiles, err := s.own(ctx)
	if err != nil {
		return nil, err
	}
	// As in device.ProfileService: a stored EK certificate that does not parse
	// names no EK, and the match rules decide.
	ekSerial := ""
	if serial, err := entities.EKSerialFromCertPEM(dev.EKCert); err == nil {
		ekSerial = serial
	}
	for _, fits := range []func(*entities.DeviceProfile) bool{
		func(p *entities.DeviceProfile) bool { return ekSerial != "" && strings.EqualFold(p.EKSerial, ekSerial) },
		func(p *entities.DeviceProfile) bool { return quicbaas.ProfileRulesMatch(p, "", dev.Serial, dev.Model) },
	} {
		if i := slices.IndexFunc(profiles, fits); i >= 0 {
			return profiles[i], nil
		}
	}
	return nil, device.ErrNoProfileForDevice{DeviceID: dev.ID, Serial: dev.Serial, EKSerial: ekSerial}
}

// FindConfigForDevice returns the caller's profile for a booting machine, in
// the order device.ProfileService.FindConfigForDevice resolves one: the EK
// serial, then the exact MAC address, then the match rules.
func (s *tenantProfileService) FindConfigForDevice(ctx context.Context, ekSerial, mac string) (*entities.DeviceProfile, error) {
	if ekSerial == "" && mac == "" {
		return nil, device.ErrDeviceIdentityRequired{}
	}
	profiles, err := s.own(ctx)
	if err != nil {
		return nil, err
	}
	for _, fits := range []func(*entities.DeviceProfile) bool{
		func(p *entities.DeviceProfile) bool { return ekSerial != "" && strings.EqualFold(p.EKSerial, ekSerial) },
		func(p *entities.DeviceProfile) bool { return mac != "" && strings.EqualFold(p.MACAddress, mac) },
		func(p *entities.DeviceProfile) bool { return mac != "" && quicbaas.ProfileRulesMatch(p, mac, "", "") },
	} {
		if i := slices.IndexFunc(profiles, fits); i >= 0 {
			return profiles[i], nil
		}
	}
	return nil, device.ErrNoMatchingConfig{EKSerial: ekSerial, MAC: mac}
}
