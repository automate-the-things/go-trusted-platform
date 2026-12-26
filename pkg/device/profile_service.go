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
	"errors"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// ErrInvalidProfileID indicates an invalid or zero profile ID was provided.
type ErrInvalidProfileID struct{}

func (e ErrInvalidProfileID) Error() string { return "device: invalid profile ID" }

// ErrEKFirstUseSpent is returned by PinFirstUseEK when the profile already
// holds an EK certificate or does not carry EKFirstUse: its first use is
// spent, or it never had one.
type ErrEKFirstUseSpent struct {
	ProfileID uint64
}

func (e ErrEKFirstUseSpent) Error() string {
	return "device: profile " + strconv.FormatUint(e.ProfileID, 10) + " has no first-use EK to pin"
}

// ErrEKFirstUseUnguarded is returned by PinFirstUseEK when the profile store
// has no guarded create, so a once-per-cluster pin cannot be assured.
type ErrEKFirstUseUnguarded struct {
	ProfileID uint64
}

func (e ErrEKFirstUseUnguarded) Error() string {
	return "device: profile " + strconv.FormatUint(e.ProfileID, 10) + " first-use EK pin has no guarded store write"
}

// ErrEKCertPEMRequired is returned by PinFirstUseEK without a certificate.
type ErrEKCertPEMRequired struct{}

func (e ErrEKCertPEMRequired) Error() string { return "device: an EK certificate is required" }

// ErrProfileVLANsNotDistinct is returned when a profile's provisioning
// (enrollment) network and trusted (post-enrollment) network share a VLAN.
// The provisioning VLAN is the fail-closed revert target for physical port
// activation; if it equalled the admitted VLAN, "closed" would mean "open".
type ErrProfileVLANsNotDistinct struct {
	VLAN uint16
}

func (e ErrProfileVLANsNotDistinct) Error() string {
	return "device: invalid profile: provisioning and admitted networks share VLAN " +
		strconv.FormatUint(uint64(e.VLAN), 10) +
		"; the provisioning VLAN is the fail-closed revert target and must differ"
}

// ErrTLSServerNameClearConflict is returned when one update both names a
// TLSServerName and asks for it to be cleared: the request contradicts
// itself, and guessing which half was meant could leave the attestation
// collector verifying nodes against the wrong name.
type ErrTLSServerNameClearConflict struct{}

func (ErrTLSServerNameClearConflict) Error() string {
	return "device: invalid profile update: tls_server_name is both set and cleared"
}

// ProfileUpdateOption states an intent the entity handed to
// ProfileService.Update cannot carry: an empty field there is an omission
// and keeps the stored value, so asking for the empty value needs a
// separate, explicit signal.
type ProfileUpdateOption uint8

const (
	// ClearTLSServerName blanks the stored TLSServerName, so the
	// attestation collector verifies nodes of the profile against each
	// device's own FQDN again (#462). Without it an empty TLSServerName
	// keeps the stored name (#430).
	ClearTLSServerName ProfileUpdateOption = iota + 1
)

// ApplyTLSServerName applies an update request's tri-state tls_server_name
// to profile and returns the Update options it needs: nil keeps the stored
// name, a value replaces it, and "" clears it (#462).
func ApplyTLSServerName(profile *entities.DeviceProfile, name *string) []ProfileUpdateOption {
	if name == nil {
		return nil
	}
	profile.TLSServerName = *name
	if *name == "" {
		return []ProfileUpdateOption{ClearTLSServerName}
	}
	return nil
}

// ErrRetiredNetworkKey is returned for a profile that still keys a network
// "trusted", or names "trusted" as a phase network or zone. The trusted
// phase is now "admitted" (#708); pre-release there is no migration, so the
// profile is refused rather than silently ignored.
type ErrRetiredNetworkKey struct {
	// Field names where the retired value appears.
	Field string
}

func (e ErrRetiredNetworkKey) Error() string {
	return "device: invalid profile: " + e.Field + ` uses the retired "trusted" network; use "admitted" (the post-enrollment phase)`
}

// retiredNetwork is the post-enrollment network name and zone the reference
// network retired.
const retiredNetwork = "trusted"

// validateRetiredNetworks refuses a profile that still uses the retired
// "trusted" network as a Networks key, a phase network name or a zone.
func validateRetiredNetworks(profile *entities.DeviceProfile) error {
	if _, ok := profile.Networks[retiredNetwork]; ok {
		return ErrRetiredNetworkKey{Field: `networks["trusted"]`}
	}
	checks := []struct {
		field, value string
	}{
		{"enrollment_network", profile.EnrollmentNetwork},
		{"post_enrollment_network", profile.PostEnrollmentNetwork},
		{"failure_network", profile.FailureNetwork},
		{"zone", profile.Zone},
	}
	for _, c := range checks {
		if c.value == retiredNetwork {
			return ErrRetiredNetworkKey{Field: c.field}
		}
	}
	for name, cfg := range profile.Networks {
		if cfg != nil && cfg.Zone == retiredNetwork {
			return ErrRetiredNetworkKey{Field: "networks[" + strconv.Quote(name) + "].zone"}
		}
	}
	return nil
}

// validateNetworkPhases rejects a profile that uses the retired "trusted"
// network, or whose provisioning and admitted networks share a VLAN. It is
// reached only through saveValidated, which every profile-persisting method
// funnels into, so it is the one enforcement point behind every transport
// (REST, gRPC, QUIC, MCP, CLI).
func validateNetworkPhases(profile *entities.DeviceProfile) error {
	if err := validateRetiredNetworks(profile); err != nil {
		return err
	}
	provisioning := profile.GetEnrollmentNetworkConfig()
	trusted := profile.GetPostEnrollmentNetworkConfig()
	if provisioning == nil || trusted == nil {
		return nil
	}
	if provisioning.VLAN == trusted.VLAN {
		return ErrProfileVLANsNotDistinct{VLAN: provisioning.VLAN}
	}
	return nil
}

// ProfileService provides business logic for device profile management.
type ProfileService struct {
	profileDAO dao.DeviceProfileDAO

	// firstUse guards PinFirstUseEK across every process sharing the
	// store: a guarded create of the profile's first-use pin key, taken
	// before the save, which only one caller cluster-wide can win. Nil
	// when the store has no guarded create; PinFirstUseEK then refuses.
	firstUse quicbaas.GuardedCreator

	// saveMu makes Save's owner check and its write one step within this
	// process; the owner claim (claimOwner) does so across processes.
	saveMu sync.Mutex
}

// NewProfileService creates a new profile service using the provided Datastore.
// The Datastore should be initialized with QuicBaaS storage.
func NewProfileService(ds *Datastore) (*ProfileService, error) {
	profileDAO, err := ds.ProfileDAO()
	if err != nil {
		return nil, &WrappedError{Msg: "failed to get profile DAO", Err: err}
	}

	firstUse, _ := ds.storage.(quicbaas.GuardedCreator)
	return &ProfileService{
		profileDAO: profileDAO,
		firstUse:   firstUse,
	}, nil
}

// DAO returns the underlying DeviceProfileDAO. It is used by the SDN
// enrollment hook constructor which requires direct DAO access for
// profile matching during device enrollment.
func (s *ProfileService) DAO() dao.DeviceProfileDAO {
	return s.profileDAO
}

// Save persists a device profile. Saving over a stored profile replaces it
// only within its tenant: an ID another tenant's profile holds is refused with
// ErrProfileIDTaken. Update is the way to move a profile between tenants.
func (s *ProfileService) Save(ctx context.Context, profile *entities.DeviceProfile) error {

	if profile.ID == 0 {
		return ErrInvalidProfileID{}
	}

	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	claimed, err := s.claimOwner(ctx, profile)
	if err != nil {
		return err
	}
	if err := s.saveValidated(ctx, profile, "failed to save profile"); err != nil {
		if claimed {
			// Nothing was stored under the ID, so the claim goes too, even
			// when ctx ended the save.
			if rerr := s.firstUse.ReleaseGuarded(context.WithoutCancel(ctx), profileOwnerKey(profile.ID)); rerr != nil {
				return errors.Join(err, &WrappedError{Msg: "failed to release the profile ID claim", Err: rerr})
			}
		}
		return err
	}
	return nil
}

// ErrProfileIDTaken refuses a save under an ID that another tenant's profile
// holds, or that another writer is creating at the same time.
type ErrProfileIDTaken struct {
	ID uint64
}

func (e ErrProfileIDTaken) Error() string {
	return "profile ID " + strconv.FormatUint(e.ID, 10) + " already exists"
}

// profileOwnerKey is the guarded key the first save of a profile ID creates.
func profileOwnerKey(profileID uint64) string {
	return "device/profile-owner/" + strconv.FormatUint(profileID, 10)
}

// claimOwner refuses a save that would replace another tenant's profile. A
// stored profile decides by its tenant. With none stored, the guarded create
// of the ID's owner key lets one writer in the cluster create it; the loser
// decides by the profile the winner stored. It reports whether this call
// created the key. A store without the guarded create has only saveMu.
func (s *ProfileService) claimOwner(ctx context.Context, profile *entities.DeviceProfile) (bool, error) {
	stored, err := s.ownedByTenant(ctx, profile)
	if err != nil || stored || s.firstUse == nil {
		return false, err
	}
	created, err := s.firstUse.PutIfAbsent(ctx, profileOwnerKey(profile.ID), []byte("claimed"))
	if err != nil {
		return false, &WrappedError{Msg: "failed to save profile: the profile ID could not be claimed", Err: err}
	}
	if created {
		return true, nil
	}
	stored, err = s.ownedByTenant(ctx, profile)
	if err != nil {
		return false, err
	}
	if !stored {
		return false, ErrProfileIDTaken{ID: profile.ID}
	}
	return false, nil
}

// ownedByTenant reports whether a profile is stored under profile's ID, and
// refuses one of another tenant with ErrProfileIDTaken.
func (s *ProfileService) ownedByTenant(ctx context.Context, profile *entities.DeviceProfile) (bool, error) {
	existing, err := s.profileDAO.Get(ctx, profile.ID)
	if err != nil {
		if IsProfileNotFound(err) {
			return false, nil
		}
		return false, &WrappedError{Msg: "failed to read the owner of the profile ID", Err: err}
	}
	if existing == nil {
		return false, nil
	}
	if existing.TenantID != profile.TenantID {
		return false, ErrProfileIDTaken{ID: profile.ID}
	}
	return true, nil
}

// saveValidated is the seam through which every profile mutation that can
// INTRODUCE invalid network state reaches the DAO. It runs
// validateNetworkPhases first, so no such path can persist a profile whose
// provisioning and admitted networks share a VLAN — including the paths that
// do not themselves touch the network config and would otherwise write back
// an invalid profile they merely loaded.
func (s *ProfileService) saveValidated(ctx context.Context, profile *entities.DeviceProfile, msg string) error {
	if err := validateNetworkPhases(profile); err != nil {
		return err
	}
	if err := profile.ValidateDICEFields(); err != nil {
		return err
	}
	if err := profile.ValidateDeviceClass(); err != nil {
		return err
	}
	// A profile written armed for first use (a seed, a reseed, an admin
	// re-arm) gives back any earlier claim on its first-use pin key, so the
	// next EK to present itself can be pinned. The claim is released before
	// the save: a failed save leaves the stored profile as it was, and a
	// stored pinned profile refuses a pin on its own.
	if profile.EKFirstUse && profile.EKCert == "" {
		if err := s.releaseFirstUseClaim(ctx, profile.ID); err != nil {
			return err
		}
	}

	return s.save(ctx, profile, msg)
}

// releaseFirstUseClaim removes the profile's first-use pin key. A store
// without the guarded create holds no claim.
func (s *ProfileService) releaseFirstUseClaim(ctx context.Context, profileID uint64) error {
	if s.firstUse == nil {
		return nil
	}
	if err := s.firstUse.ReleaseGuarded(ctx, FirstUseEKPinKey(profileID)); err != nil {
		return &WrappedError{Msg: "failed to release the first-use EK claim", Err: err}
	}
	return nil
}

// save is the one call to profileDAO.Save in this file, which is what makes
// the enforcement claim above checkable rather than aspirational: to reach
// the DAO at all you go through save, and everything that can introduce
// invalid state goes through saveValidated first.
//
// Call save directly ONLY from a path that REMOVES state. See
// UnassignFromDevice for the one such caller and the reasoning.
func (s *ProfileService) save(ctx context.Context, profile *entities.DeviceProfile, msg string) error {
	if err := s.profileDAO.Save(ctx, profile); err != nil {
		return &WrappedError{Msg: msg, Err: err}
	}

	return nil
}

// Get retrieves a device profile by ID.
func (s *ProfileService) Get(ctx context.Context, id uint64) (*entities.DeviceProfile, error) {
	if id == 0 {
		return nil, ErrInvalidProfileID{}
	}

	profile, err := s.profileDAO.Get(ctx, id)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to get profile", Err: err}
	}

	return profile, nil
}

// Delete removes a device profile.
func (s *ProfileService) Delete(ctx context.Context, profile *entities.DeviceProfile) error {
	if profile == nil || profile.ID == 0 {
		return ErrInvalidProfileID{}
	}

	// A deleted profile leaves no claim behind, on its ID or on its first
	// use, for a profile created again under its ID. The ID claim goes first:
	// when its release fails, the profile is still there to delete again, and
	// while the profile is stored it keeps the ID by itself. A profile without
	// a claim is no error.
	if s.firstUse != nil {
		if err := s.firstUse.ReleaseGuarded(ctx, profileOwnerKey(profile.ID)); err != nil {
			return &WrappedError{Msg: "failed to release the profile ID claim", Err: err}
		}
	}
	if err := s.profileDAO.Delete(ctx, profile); err != nil {
		return &WrappedError{Msg: "failed to delete profile", Err: err}
	}
	return s.releaseFirstUseClaim(ctx, profile.ID)
}

// Update updates an existing device profile. An empty TLSServerName keeps
// the stored name unless opts carries ClearTLSServerName.
func (s *ProfileService) Update(ctx context.Context, profile *entities.DeviceProfile, opts ...ProfileUpdateOption) error {
	if profile == nil || profile.ID == 0 {
		return ErrInvalidProfileID{}
	}
	clearTLSServerName := slices.Contains(opts, ClearTLSServerName)
	if clearTLSServerName && profile.TLSServerName != "" {
		return ErrTLSServerNameClearConflict{}
	}

	// Validated up front, ahead of the existence check, so an invalid
	// profile reports the validation failure rather than a lookup failure.
	// saveValidated validates again; the repetition is deliberate and keeps
	// the seam the single enforcement point.
	if err := validateNetworkPhases(profile); err != nil {
		return err
	}

	// Verify profile exists before updating
	existing, err := s.profileDAO.Get(ctx, profile.ID)
	if err != nil {
		return &WrappedError{Msg: "failed to get profile for update", Err: err}
	}

	// Server-owned profile state survives a caller update, for the same
	// reason the device service restores its own (#252, #374): the REST
	// handler builds its entity from the request alone, and ProfileRequest
	// deliberately cannot carry these fields. Without this, an ordinary
	// profile edit erased the PCR baseline the verifier captured (#373) and
	// the next quote re-seeded one from whichever device attested first —
	// security state lost with no error and no audit trail (#446).
	//
	// Assigned is cleared only by UnassignFromDevice, which bypasses Update
	// on purpose, so a zero value here is an omission, never a request.
	if profile.PCRBaseline == nil {
		profile.PCRBaseline = existing.PCRBaseline
	}
	// TLSServerName is operator-set, but every write path that reaches this
	// service either merges onto the stored record or, on the live REST
	// PUT, rebuilds the entity from a request the console fills from its
	// form. A console edit that does not know the field must not erase the
	// name the attestation collector verifies node certificates against
	// (#430): without it the collector fails closed for every device on the
	// profile. Omission fills from the stored record; a supplied value wins,
	// and only the explicit ClearTLSServerName option blanks it (#462).
	if profile.TLSServerName == "" && !clearTLSServerName {
		profile.TLSServerName = existing.TLSServerName
	}
	// The DICE identity and golden firmware hash (#1699) follow the same
	// omission rule: a write path that does not know them keeps the stored
	// values, and a supplied value replaces them.
	if profile.DICEDeviceID == "" {
		profile.DICEDeviceID = existing.DICEDeviceID
	}
	// The device class (#1095) follows the same omission rule.
	if profile.DeviceClass == "" {
		profile.DeviceClass = existing.DeviceClass
	}
	if profile.GoldenFWHash == "" {
		profile.GoldenFWHash = existing.GoldenFWHash
	}
	if !profile.Assigned && existing.Assigned {
		profile.Assigned = existing.Assigned
		profile.AssignedAt = existing.AssignedAt
	}
	// TenantID, BMC and WorkloadPCR are not on the REST ProfileRequest, so
	// the console's rename (#1743) rebuilds the entity without them. An
	// omission keeps the stored value: an empty TenantID would make
	// verifyEABBinding skip its tenant comparison, and a nil BMC breaks the
	// next BMC enrollment. A supplied value still wins.
	if profile.TenantID == "" {
		profile.TenantID = existing.TenantID
	}
	if profile.BMC == nil {
		profile.BMC = existing.BMC
	} else {
		profile.BMC = keepBMCPassword(profile.BMC, existing.BMC)
	}
	if profile.WorkloadPCR == 0 {
		profile.WorkloadPCR = existing.WorkloadPCR
	}

	return s.saveValidated(ctx, profile, "failed to update profile")
}

// keepBMCPassword fills an omitted password from the stored settings: replies
// leave the password out, so a profile edited from one comes back without it.
// It is kept only for the same account on the same controller, so an update
// cannot send the stored password to another address. The whole settings are
// compared, so a change of any field added later clears the password too.
func keepBMCPassword(updated, stored *entities.BMCConfig) *entities.BMCConfig {
	if stored == nil || updated.Password != "" {
		return updated
	}
	kept := *updated
	kept.Password = stored.Password
	if kept != *stored {
		return updated
	}
	return &kept
}

// Count returns the total number of device profiles.
func (s *ProfileService) Count(ctx context.Context) (int, error) {
	count, err := s.profileDAO.Count(ctx)
	if err != nil {
		return 0, &WrappedError{Msg: "failed to count profiles", Err: err}
	}
	return count, nil
}

// Page returns a paginated list of device profiles.
func (s *ProfileService) Page(ctx context.Context, query datastore.PageQuery) (datastore.PageResult[*entities.DeviceProfile], error) {
	result, err := s.profileDAO.Page(ctx, query)
	if err != nil {
		return datastore.PageResult[*entities.DeviceProfile]{}, &WrappedError{Msg: "failed to page profiles", Err: err}
	}
	return result, nil
}

// FindByMACAddress finds a profile matching the given MAC address prefix.
func (s *ProfileService) FindByMACAddress(ctx context.Context, macAddr string) (*entities.DeviceProfile, error) {
	profile, err := s.profileDAO.FindByMACPrefix(ctx, macAddr)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to find profile by MAC address", Err: err}
	}
	return profile, nil
}

// FindBySerial finds a profile matching the given serial number prefix.
func (s *ProfileService) FindBySerial(ctx context.Context, serial string) (*entities.DeviceProfile, error) {
	profile, err := s.profileDAO.FindBySerialPrefix(ctx, serial)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to find profile by serial", Err: err}
	}
	return profile, nil
}

// FindMatchingProfile finds a profile that matches the given device characteristics.
func (s *ProfileService) FindMatchingProfile(ctx context.Context, macAddr, serial, model string) (*entities.DeviceProfile, error) {
	profile, err := s.profileDAO.FindMatchingProfile(ctx, macAddr, serial, model)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to find matching profile", Err: err}
	}
	return profile, nil
}

// FindProfileForDevice is the one device -> profile resolver every consumer
// that starts from a registered device uses (the attestation collector for
// the node's TLS server name, the quote verifier for the PCR baseline), so
// both always land on the same profile. Precedence:
//
//  1. a profile bound to this device — its EKSerial equals the serial of the
//     device's stored EK certificate (what AssignToDeviceWithEK records);
//  2. else a profile whose match rules cover the device's serial and model
//     (FindMatchingProfile; a device record carries no MAC);
//  3. else ErrNoProfileForDevice.
//
// Installer-created profiles carry no match rules, so without the bound
// branch nothing ever matched an enrolled device and the collector failed
// closed with "profile sets no tls-server-name" (#463). A stored EK
// certificate that does not parse yields no EK identity and falls through
// to the match rules; a storage failure is returned, never treated as a miss.
func (s *ProfileService) FindProfileForDevice(ctx context.Context, dev *entities.Device) (*entities.DeviceProfile, error) {
	if dev == nil {
		return nil, ErrDeviceRequired{}
	}

	ekSerial := ""
	if dev.EKCert != "" {
		if serial, err := entities.EKSerialFromCertPEM(dev.EKCert); err == nil {
			ekSerial = serial
		}
	}
	if ekSerial != "" {
		profile, err := s.profileDAO.FindByEKSerial(ctx, ekSerial)
		switch {
		case err == nil && profile != nil:
			return profile, nil
		case err != nil && !isNotFoundByIndex(err):
			return nil, &WrappedError{Msg: "failed to look up the profile bound to the device", Err: err}
		}
	}

	profile, err := s.profileDAO.FindMatchingProfile(ctx, "", dev.Serial, dev.Model)
	switch {
	case err == nil && profile != nil:
		return profile, nil
	case err != nil && !isNotFoundByIndex(err):
		return nil, &WrappedError{Msg: "failed to match a profile to the device", Err: err}
	}
	return nil, ErrNoProfileForDevice{DeviceID: dev.ID, Serial: dev.Serial, EKSerial: ekSerial}
}

// isNotFoundByIndex reports whether a DAO lookup error means "no such
// record" rather than a storage failure.
func isNotFoundByIndex(err error) bool {
	var notFound quicbaas.ErrNotFoundByIndex
	return errors.As(err, &notFound) || errors.Is(err, datastore.ErrRecordNotFound)
}

// IsProfileNotFound reports whether a ProfileService.Get error means the
// profile does not exist (or the ID can name none), as opposed to a storage
// fault. Callers map only these to "not found"; any other error is
// operational and must reach the caller as such.
func IsProfileNotFound(err error) bool {
	if err == nil {
		return false
	}
	var invalid ErrInvalidProfileID
	if errors.As(err, &invalid) {
		return true
	}
	var byID quicbaas.ErrNotFound
	return errors.As(err, &byID) || isNotFoundByIndex(err)
}

// FindConfigForDevice finds a profile for a device using resolution priority:
// EK serial -> exact MAC -> prefix match rules. ErrNoMatchingConfig means
// no profile matched; a storage failure is never reported as one, it is
// returned wrapped in a WrappedError.
func (s *ProfileService) FindConfigForDevice(ctx context.Context, ekSerial, mac string) (*entities.DeviceProfile, error) {
	if ekSerial == "" && mac == "" {
		return nil, ErrDeviceIdentityRequired{}
	}

	profile, err := s.profileDAO.FindConfigForDevice(ctx, ekSerial, mac)
	if err != nil {
		if isNotFoundByIndex(err) {
			return nil, ErrNoMatchingConfig{EKSerial: ekSerial, MAC: mac}
		}
		return nil, &WrappedError{Msg: "failed to find a profile for the device", Err: err}
	}

	return profile, nil
}

// AssignToDevice binds a profile to a specific device by setting its EK serial
// and/or MAC address and marking it as assigned. It is a back-compatible
// wrapper around AssignToDeviceWithEK that prestages no EK certificate.
func (s *ProfileService) AssignToDevice(ctx context.Context, profileID uint64, ekSerial, mac string) error {
	return s.AssignToDeviceWithEK(ctx, profileID, ekSerial, mac, "")
}

// AssignToDeviceWithEK binds a profile to a specific device by setting its EK
// serial and/or MAC address, optionally prestaging the device's PEM-encoded EK
// certificate for hardware-EK verification, and marking the profile assigned.
//
// When ekCertPEM is non-empty it is stored on the profile so pre-enrollment
// config delivery (paradigm B) can cryptographically bind the delivered config
// to the hardware EK. An empty ekCertPEM leaves any existing EKCert untouched,
// preserving back-compatibility for callers that only know the EK serial/MAC.
func (s *ProfileService) AssignToDeviceWithEK(ctx context.Context, profileID uint64, ekSerial, mac, ekCertPEM string) error {
	if ekSerial == "" && mac == "" {
		return ErrDeviceIdentityRequired{}
	}

	if profileID == 0 {
		return ErrInvalidProfileID{}
	}

	profile, err := s.profileDAO.Get(ctx, profileID)
	if err != nil {
		return &WrappedError{Msg: "failed to get profile for assignment", Err: err}
	}

	if ekSerial != "" {
		profile.EKSerial = ekSerial
	}
	if mac != "" {
		profile.MACAddress = mac
	}
	if ekCertPEM != "" {
		profile.EKCert = ekCertPEM
	}

	profile.Assigned = true
	profile.AssignedAt = time.Now().UTC()

	return s.saveValidated(ctx, profile, "failed to save profile assignment")
}

// FirstUseEKPinKey is the store key PinFirstUseEK creates, with a guarded
// create, to claim a profile's first use: whoever creates it pins the EK.
func FirstUseEKPinKey(profileID uint64) string {
	return "/gtp/device/profiles/" + strconv.FormatUint(profileID, 10) + "/ek-first-use"
}

// PinFirstUseEK stores the first EK certificate a bootstrapped node presents
// on its profile and clears EKFirstUse. It refuses with ErrEKFirstUseSpent
// when the stored profile already holds an EK or does not carry the flag,
// and when another caller has already claimed the profile's first use. The
// claim is a guarded create of FirstUseEKPinKey in the shared store, taken
// before the save: the store creates the key for one caller only, so of two
// racing requests, in one process or on two control-plane nodes, only one
// pins. A claim whose save fails is released, and a profile saved armed
// again (a reseed) or deleted releases its key, so the next EK to present
// itself can be pinned. A store without a
// guarded create refuses with ErrEKFirstUseUnguarded. It implements
// configdelivery.FirstUseEKPinner.
func (s *ProfileService) PinFirstUseEK(ctx context.Context, profileID uint64, ekCertPEM string) error {
	if profileID == 0 {
		return ErrInvalidProfileID{}
	}
	if ekCertPEM == "" {
		return ErrEKCertPEMRequired{}
	}
	if s.firstUse == nil {
		return ErrEKFirstUseUnguarded{ProfileID: profileID}
	}

	profile, err := s.profileDAO.Get(ctx, profileID)
	if err != nil {
		return &WrappedError{Msg: "failed to get profile for the first-use EK", Err: err}
	}
	if profile.EKCert != "" || !profile.EKFirstUse {
		return ErrEKFirstUseSpent{ProfileID: profileID}
	}
	claimed, err := s.firstUse.PutIfAbsent(ctx, FirstUseEKPinKey(profileID), []byte(ekCertPEM))
	if err != nil {
		return &WrappedError{Msg: "failed to claim the first-use EK", Err: err}
	}
	if !claimed {
		return ErrEKFirstUseSpent{ProfileID: profileID}
	}
	profile.EKCert = ekCertPEM
	profile.EKFirstUse = false
	if err := s.saveValidated(ctx, profile, "failed to save the first-use EK"); err != nil {
		// Nothing was pinned: give the claim back so the profile is not
		// left refusing every EK.
		if relErr := s.releaseFirstUseClaim(ctx, profileID); relErr != nil {
			return errors.Join(err, relErr)
		}
		return err
	}
	return nil
}

// UnassignFromDevice clears a profile's device binding: the EK serial, MAC
// address, prestaged EK certificate, and assignment state are all reset so
// the profile returns to the unassigned pool. It is the symmetric inverse
// of AssignToDeviceWithEK.
func (s *ProfileService) UnassignFromDevice(ctx context.Context, profileID uint64) error {
	if profileID == 0 {
		return ErrInvalidProfileID{}
	}

	profile, err := s.profileDAO.Get(ctx, profileID)
	if err != nil {
		return &WrappedError{Msg: "failed to get profile for unassignment", Err: err}
	}

	profile.EKSerial = ""
	profile.MACAddress = ""
	profile.EKCert = ""
	// The DICE device id binds the profile to one device like the EK serial
	// does; a detached profile must not resolve by it. The golden FWHash
	// describes the firmware build, not the device, so it stays, as does
	// the device class (the board family).
	profile.DICEDeviceID = ""
	profile.Assigned = false
	profile.AssignedAt = time.Time{}

	// Unassign deliberately does NOT run validateNetworkPhases.
	//
	// Validation guards the INTRODUCTION of invalid state; unassign is the
	// REMOVAL path. Refusing to unassign a profile whose VLANs are already
	// invalid strands the operator: the device cannot be detached from a
	// profile it is trying to stop using until someone repairs a profile
	// nobody wants any more — precisely the wrong constraint during an
	// incident. Delete does not validate either, so refusing here would
	// protect an inconsistency in which paths validate rather than an
	// invariant.
	//
	// The failure mode this permits (an invalid profile briefly stays
	// stored) is strictly less bad than the one it avoids (an operator
	// cannot detach a bad profile), and activation is independently
	// protected by the runtime guard in transitionSwitchPort. Do not
	// "restore consistency" by routing this through saveValidated.
	return s.save(ctx, profile, "failed to save profile unassignment")
}
