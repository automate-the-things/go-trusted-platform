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

package container

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/orchestration"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/verdict"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// FleetDeviceRegistry reads and saves device records in the platform
// registry. Save is how the attestor quarantines a drifted host itself.
// device.DeviceService satisfies it.
type FleetDeviceRegistry interface {
	Get(ctx context.Context, id uint64) (*entities.Device, error)
	Save(ctx context.Context, device *entities.Device) error
}

// FleetBaselineResolver resolves the profile that governs a device; the
// policy maps the profile to reference values. device.DeviceProfileService satisfies it.
type FleetBaselineResolver interface {
	FindProfileForDevice(ctx context.Context, dev *entities.Device) (*entities.DeviceProfile, error)
}

// FleetVerdictRecorder records a device attestation verdict. A
// cryptographic failure reaches the attestation observers, which isolate
// the device's port when SDN is wired. The attestation service satisfies it.
type FleetVerdictRecorder interface {
	RecordDeviceVerdict(ctx context.Context, v verdict.DeviceVerdict) error
}

// FleetReattestationRequester asks the reporting collector to re-attest a
// device now rather than at its next scheduled pass. The id is decimal.
// device.ReattestationRequester has the same shape.
type FleetReattestationRequester interface {
	Refresh(deviceID string) error
}

// FleetAttestorConfig is what NewFleetContainerAttestor composes. Reattest
// is optional: without it a drifted host is still quarantined, and the
// collector's next scheduled pass re-attests it.
type FleetAttestorConfig struct {
	// Attestor quotes the host TPM; the runtime attestor from
	// NewSDKContainerAttestor.
	Attestor service.ContainerAttestor
	// Devices is the device registry; it also records the quarantine.
	Devices FleetDeviceRegistry
	// Baselines resolves the device's profile.
	Baselines FleetBaselineResolver
	// Appraiser is go-quicbaas's Verifier: it appraises the host evidence
	// against the reference values stored under a name. The platform keeps
	// no PCR comparison of its own.
	Appraiser orchestration.HostAppraiser
	// ReferenceValuesFor is the platform policy: the name of the reference
	// values a device profile is appraised against.
	ReferenceValuesFor func(*entities.DeviceProfile) (string, error)
	// Verdicts records the drift verdict.
	Verdicts FleetVerdictRecorder
	// Reattest requests an immediate re-attestation after drift.
	Reattest FleetReattestationRequester
	// LocalDeviceID is this host's record in the registry. The host TPM
	// can only speak for this host, so it is the only device attested.
	LocalDeviceID uint64
	// Logger receives drift and re-attestation reports.
	Logger *slog.Logger
}

// FleetContainerAttestor is the platform's container attestor, registered
// into quicbaas WithContainerAttestor. It puts fleet policy around the
// upstream runtime attestor:
//
//   - the device must be this host's registry record and in a state that
//     may attest (activated or attested; never quarantined, suspended or
//     revoked);
//   - the request must ask for a host-TPM tier (attested or measured);
//   - the platform's policy (ReferenceValuesFor) names the reference values
//     the device's profile is appraised against;
//   - the host quote is appraised by go-quicbaas's Verifier (HostAppraiser);
//     the platform keeps no PCR comparison of its own;
//   - evidence the Verifier finds present and wrong (a cryptographic
//     failure) is drift: a cryptographic verdict is recorded, the device is
//     moved to quarantine in the registry, and re-attestation is requested;
//   - any other failed appraisal, or an appraisal that could not run, is a
//     refusal that leaves the device's standing alone.
//
// Every refusal is a typed error and every path that cannot prove the host
// matches its reference values fails closed. A pass is not recorded as a
// device verdict: a host's quote of itself must not readmit it from
// quarantine.
type FleetContainerAttestor struct {
	attestor           service.ContainerAttestor
	appraiser          orchestration.HostAppraiser
	referenceValuesFor func(*entities.DeviceProfile) (string, error)
	devices            FleetDeviceRegistry
	baselines          FleetBaselineResolver
	verdicts           FleetVerdictRecorder
	reattest           FleetReattestationRequester
	localID            uint64
	logger             *slog.Logger
	now                func() time.Time
}

var _ service.ContainerAttestor = (*FleetContainerAttestor)(nil)

// NewFleetContainerAttestor validates cfg and returns the attestor.
func NewFleetContainerAttestor(cfg FleetAttestorConfig) (*FleetContainerAttestor, error) {
	switch {
	case cfg.Attestor == nil:
		return nil, ErrFleetAttestorDependency{Name: "container attestor"}
	case cfg.Devices == nil:
		return nil, ErrFleetAttestorDependency{Name: "device registry"}
	case cfg.Baselines == nil:
		return nil, ErrFleetAttestorDependency{Name: "profile resolver"}
	case cfg.Appraiser == nil:
		return nil, ErrFleetAttestorDependency{Name: "host appraiser"}
	case cfg.ReferenceValuesFor == nil:
		return nil, ErrFleetAttestorDependency{Name: "reference values policy"}
	case cfg.Verdicts == nil:
		return nil, ErrFleetAttestorDependency{Name: "verdict recorder"}
	case cfg.LocalDeviceID == 0:
		return nil, ErrFleetAttestorDependency{Name: "local device id"}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &FleetContainerAttestor{
		attestor:           cfg.Attestor,
		appraiser:          cfg.Appraiser,
		referenceValuesFor: cfg.ReferenceValuesFor,
		devices:            cfg.Devices,
		baselines:          cfg.Baselines,
		verdicts:           cfg.Verdicts,
		reattest:           cfg.Reattest,
		localID:            cfg.LocalDeviceID,
		logger:             logger,
		now:                time.Now,
	}, nil
}

// AttestContainer attests a container on this host against the device
// profile's golden PCR baseline.
func (a *FleetContainerAttestor) AttestContainer(ctx context.Context, req *service.AttestContainerRequest) (*service.AttestContainerResponse, error) {
	if req == nil {
		return nil, ErrFleetAttestRequestRequired{}
	}
	if err := a.checkTrustLevel(req.TrustLevel); err != nil {
		return nil, err
	}
	dev, err := a.attestableDevice(ctx, req.DeviceID)
	if err != nil {
		return nil, err
	}
	profile, name, err := a.referenceValues(ctx, dev)
	if err != nil {
		return nil, err
	}

	scoped := *req
	scoped.DeviceID = strconv.FormatUint(dev.ID, 10)
	scoped.ReferenceValues = name
	resp, err := a.attestor.AttestContainer(ctx, &scoped)
	if err != nil {
		// The runtime attestor may appraise the quote itself; its verdict
		// is the Verifier's and gets the same answer as ours.
		var appraisalErr *orchestration.HostAppraisalError
		if errors.As(err, &appraisalErr) {
			return nil, a.respond(ctx, dev, profile, name, &orchestration.HostAppraisal{
				CryptographicFailure: appraisalErr.CryptographicFailure,
				Failures:             appraisalErr.Failures,
			})
		}
		return nil, ErrFleetAttestationFailed{DeviceID: dev.ID, Reason: "the host could not be attested", Cause: err}
	}
	if resp == nil || !resp.Attested {
		return nil, ErrFleetAttestationFailed{DeviceID: dev.ID, Reason: "the attestor returned no attested result"}
	}

	appraisal, err := a.appraiser.AppraiseHost(ctx, hostEvidence(name, resp))
	if err != nil {
		return nil, ErrFleetAttestationFailed{DeviceID: dev.ID, Reason: "the appraisal could not run", Cause: err}
	}
	if appraisal == nil {
		return nil, ErrFleetAttestationFailed{DeviceID: dev.ID, Reason: "the appraiser returned no verdict"}
	}
	if !appraisal.Verified {
		return nil, a.respond(ctx, dev, profile, name, appraisal)
	}
	resp.DeviceID = scoped.DeviceID
	return resp, nil
}

// hostEvidence binds the runtime's quote for the Verifier.
//
// SDK gap: the AttestContainerResponse carries no AK certificate, so
// AKCertificate is left for the Verifier to resolve from its own records.
func hostEvidence(name string, resp *service.AttestContainerResponse) *orchestration.HostEvidence {
	evidence := &orchestration.HostEvidence{
		ReferenceValues: name,
		Nonce:           resp.Nonce,
		Quoted:          resp.Quoted,
		Signature:       resp.Signature,
		PCRs:            resp.PCRs,
		EventLog:        resp.EventLog,
		PCRBank:         resp.PCRBank,
		LaunchLog:       resp.MeasurementLog,
	}
	if resp.Measured && resp.MeasurementPCR > 0 {
		evidence.LaunchPCRs = []uint32{uint32(resp.MeasurementPCR)}
	}
	return evidence
}

// ProfileReferenceValues is the default policy: a device profile is
// appraised against the reference values stored under
// "device-profile-<id>" (no "/": the SDK refuses a reference-values name
// with a path separator). Operators store them with PutReferenceValues.
func ProfileReferenceValues(profile *entities.DeviceProfile) (string, error) {
	if profile == nil || profile.ID == 0 {
		return "", ErrFleetAttestorDependency{Name: "a stored device profile"}
	}
	return "device-profile-" + strconv.FormatUint(profile.ID, 10), nil
}

// respond is the platform's answer to a failed appraisal. Evidence the
// Verifier found present and wrong is drift and quarantines the device;
// anything else is a refusal that leaves the device's standing alone,
// because absence of evidence is not failed attestation.
func (a *FleetContainerAttestor) respond(ctx context.Context, dev *entities.Device, profile *entities.DeviceProfile, name string, appraisal *orchestration.HostAppraisal) error {
	if appraisal.CryptographicFailure {
		return a.quarantine(ctx, dev, profile, name, appraisal)
	}
	return ErrFleetAppraisalRefused{DeviceID: dev.ID, ReferenceValues: name, Failures: appraisal.Failures}
}

// checkTrustLevel refuses a tier that does not quote the host TPM: without
// a quote there is nothing to hold against the baseline. The default tier
// is attested.
func (a *FleetContainerAttestor) checkTrustLevel(raw string) error {
	level, err := orchestration.ParseTrustLevel(raw)
	if err != nil {
		return ErrFleetTrustLevelRefused{TrustLevel: raw, Cause: err}
	}
	if level == orchestration.TrustLevelDefault || level.RequiresHostTPM() {
		return nil
	}
	return ErrFleetTrustLevelRefused{TrustLevel: raw}
}

// attestableDevice resolves the request's device: empty means this host,
// anything else must name this host's record.
func (a *FleetContainerAttestor) attestableDevice(ctx context.Context, raw string) (*entities.Device, error) {
	id := a.localID
	if raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return nil, ErrFleetDeviceIDInvalid{DeviceID: raw, Cause: err}
		}
		id = parsed
	}
	if id != a.localID {
		return nil, ErrFleetDeviceNotLocal{DeviceID: id, LocalDeviceID: a.localID}
	}
	dev, err := a.devices.Get(ctx, id)
	if err != nil {
		return nil, ErrFleetDeviceLookup{DeviceID: id, Cause: err}
	}
	if dev == nil {
		return nil, ErrFleetDeviceLookup{DeviceID: id}
	}
	if !dev.CanAttest() {
		return nil, ErrFleetDeviceCannotAttest{DeviceID: id, State: dev.State}
	}
	return dev, nil
}

// referenceValues resolves the device's profile and asks the platform
// policy which reference values govern it. A device with no profile, or a
// profile the policy maps to no reference values, cannot be attested here.
func (a *FleetContainerAttestor) referenceValues(ctx context.Context, dev *entities.Device) (*entities.DeviceProfile, string, error) {
	profile, err := a.baselines.FindProfileForDevice(ctx, dev)
	if err != nil {
		return nil, "", ErrFleetBaselineUnavailable{DeviceID: dev.ID, Reason: "no profile resolves for the device", Cause: err}
	}
	if profile == nil {
		return nil, "", ErrFleetBaselineUnavailable{DeviceID: dev.ID, Reason: "no profile resolves for the device"}
	}
	name, err := a.referenceValuesFor(profile)
	if err != nil {
		return nil, "", ErrFleetBaselineUnavailable{DeviceID: dev.ID, Reason: fmt.Sprintf("profile %d maps to no reference values", profile.ID), Cause: err}
	}
	if name == "" {
		return nil, "", ErrFleetBaselineUnavailable{DeviceID: dev.ID, Reason: fmt.Sprintf("profile %d maps to no reference values", profile.ID)}
	}
	return profile, name, nil
}

// quarantine records the drift as a cryptographic failure verdict, moves
// the device to quarantine, and asks the collector to re-attest it. A step
// that fails does not stop the next: each is reported on the drift error.
func (a *FleetContainerAttestor) quarantine(ctx context.Context, dev *entities.Device, profile *entities.DeviceProfile, name string, appraisal *orchestration.HostAppraisal) error {
	reason := fmt.Sprintf("container attestation: the Verifier found the host's evidence wrong against reference values %q", name)
	drift := ErrFleetHostDrift{
		DeviceID:        dev.ID,
		ReferenceValues: name,
		Failures:        appraisal.Failures,
		Mismatch: &orchestration.HostAppraisalError{
			ReferenceValues:      name,
			CryptographicFailure: true,
			Failures:             appraisal.Failures,
		},
	}
	baselineSource := ""
	if profile.PCRBaseline != nil {
		baselineSource = string(profile.PCRBaseline.Source)
	}
	drift.VerdictErr = a.verdicts.RecordDeviceVerdict(ctx, verdict.DeviceVerdict{
		DeviceID:       dev.ID,
		TenantID:       dev.TenantID,
		HostID:         dev.Hostname,
		Serial:         dev.Serial,
		Passed:         false,
		Cryptographic:  true,
		Reason:         reason,
		BaselineSource: baselineSource,
		ProfileID:      profile.ID,
		AttestedAt:     a.now().UTC(),
	})
	drift.QuarantineErr = a.enterQuarantine(ctx, dev.ID, reason)
	if a.reattest != nil {
		drift.ReattestErr = a.reattest.Refresh(strconv.FormatUint(dev.ID, 10))
	}
	a.logger.Error("container attestation found host drift",
		"device_id", dev.ID, "reference_values", name, "verdict_error", drift.VerdictErr,
		"quarantine_error", drift.QuarantineErr, "reattest_error", drift.ReattestErr)
	return drift
}

// enterQuarantine moves the device to quarantine in the registry. It runs
// after the verdict, so when SDN is wired its observer has already isolated
// the port and quarantined the device, and this finds it contained. Without
// SDN, or for a device with no SDN port, this transition is the quarantine.
// A suspended or revoked device is already held more strictly and is left
// alone.
func (a *FleetContainerAttestor) enterQuarantine(ctx context.Context, id uint64, reason string) error {
	dev, err := a.devices.Get(ctx, id)
	if err != nil {
		return ErrFleetQuarantineFailed{DeviceID: id, Cause: err}
	}
	if dev == nil {
		return ErrFleetQuarantineFailed{DeviceID: id, Cause: ErrFleetDeviceLookup{DeviceID: id}}
	}
	switch dev.State {
	case entities.DeviceStateQuarantined, entities.DeviceStateSuspended, entities.DeviceStateRevoked:
		return nil
	}
	prior := dev.State
	if err := dev.Transition(entities.DeviceStateQuarantined); err != nil {
		return ErrFleetQuarantineFailed{DeviceID: id, Cause: err}
	}
	dev.PriorState = prior
	dev.StateReason = reason
	if err := a.devices.Save(ctx, dev); err != nil {
		return ErrFleetQuarantineFailed{DeviceID: id, Cause: err}
	}
	return nil
}

// ErrFleetAttestorDependency is returned when the fleet attestor is built
// without a required dependency.
type ErrFleetAttestorDependency struct {
	Name string
}

// Error implements the error interface.
func (e ErrFleetAttestorDependency) Error() string {
	return "container fleet attestor: a " + e.Name + " is required"
}

// ErrFleetAttestRequestRequired is returned for a nil request.
type ErrFleetAttestRequestRequired struct{}

// Error implements the error interface.
func (ErrFleetAttestRequestRequired) Error() string {
	return "container fleet attestor: the attestation request is required"
}

// ErrFleetTrustLevelRefused is returned when the requested trust level does
// not parse or does not quote the host TPM.
type ErrFleetTrustLevelRefused struct {
	TrustLevel string
	Cause      error
}

// Error implements the error interface.
func (e ErrFleetTrustLevelRefused) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("container fleet attestor: trust level %q is invalid: %v", e.TrustLevel, e.Cause)
	}
	return fmt.Sprintf("container fleet attestor: trust level %q does not quote the host TPM; request attested or measured", e.TrustLevel)
}

// Unwrap returns the parse error.
func (e ErrFleetTrustLevelRefused) Unwrap() error {
	return e.Cause
}

// ErrFleetDeviceIDInvalid is returned when the request's device id is not a
// decimal registry id.
type ErrFleetDeviceIDInvalid struct {
	DeviceID string
	Cause    error
}

// Error implements the error interface.
func (e ErrFleetDeviceIDInvalid) Error() string {
	return fmt.Sprintf("container fleet attestor: device id %q is not a registry id: %v", e.DeviceID, e.Cause)
}

// Unwrap returns the parse error.
func (e ErrFleetDeviceIDInvalid) Unwrap() error {
	return e.Cause
}

// ErrFleetDeviceNotLocal is returned when the request names a device other
// than this host. The host TPM can only quote this host.
type ErrFleetDeviceNotLocal struct {
	DeviceID      uint64
	LocalDeviceID uint64
}

// Error implements the error interface.
func (e ErrFleetDeviceNotLocal) Error() string {
	return fmt.Sprintf("container fleet attestor: device %d is not this host (device %d); only this host's TPM can be quoted", e.DeviceID, e.LocalDeviceID)
}

// ErrFleetDeviceLookup is returned when the device record cannot be read.
type ErrFleetDeviceLookup struct {
	DeviceID uint64
	Cause    error
}

// Error implements the error interface.
func (e ErrFleetDeviceLookup) Error() string {
	if e.Cause == nil {
		return fmt.Sprintf("container fleet attestor: device %d is not in the registry", e.DeviceID)
	}
	return fmt.Sprintf("container fleet attestor: device %d could not be read: %v", e.DeviceID, e.Cause)
}

// Unwrap returns the registry error.
func (e ErrFleetDeviceLookup) Unwrap() error {
	return e.Cause
}

// ErrFleetDeviceCannotAttest is returned when the device's lifecycle state
// does not allow attestation, for example a quarantined or revoked host.
type ErrFleetDeviceCannotAttest struct {
	DeviceID uint64
	State    entities.DeviceState
}

// Error implements the error interface.
func (e ErrFleetDeviceCannotAttest) Error() string {
	return fmt.Sprintf("container fleet attestor: device %d is %s and may not attest containers", e.DeviceID, e.State)
}

// ErrFleetBaselineUnavailable is returned when no reference values govern
// the device: it has no profile, or the policy maps its profile to none.
type ErrFleetBaselineUnavailable struct {
	DeviceID uint64
	Reason   string
	Cause    error
}

// Error implements the error interface.
func (e ErrFleetBaselineUnavailable) Error() string {
	msg := fmt.Sprintf("container fleet attestor: no reference values for device %d: %s", e.DeviceID, e.Reason)
	if e.Cause != nil {
		msg += ": " + e.Cause.Error()
	}
	return msg
}

// Unwrap returns the profile lookup error.
func (e ErrFleetBaselineUnavailable) Unwrap() error {
	return e.Cause
}

// ErrFleetAppraisalRefused is returned when the Verifier did not verify the
// host's evidence but found nothing present and wrong. It is a refusal, not
// drift: the device is not quarantined.
type ErrFleetAppraisalRefused struct {
	DeviceID        uint64
	ReferenceValues string
	Failures        []orchestration.HostAppraisalFailure
}

// Error implements the error interface.
func (e ErrFleetAppraisalRefused) Error() string {
	msg := fmt.Sprintf("container fleet attestor: device %d was not verified against reference values %q", e.DeviceID, e.ReferenceValues)
	for _, f := range e.Failures {
		msg += fmt.Sprintf("; %s %s: %s", f.Check, f.Outcome, f.Reason)
	}
	return msg
}

// ErrFleetHostDrift is returned when the Verifier finds the host's evidence
// present and wrong against its reference values. The drift verdict was
// recorded unless VerdictErr says otherwise, the device was moved to
// quarantine unless QuarantineErr says otherwise, and re-attestation was
// requested unless ReattestErr says otherwise.
type ErrFleetHostDrift struct {
	DeviceID        uint64
	ReferenceValues string
	Failures        []orchestration.HostAppraisalFailure
	Mismatch        error
	VerdictErr      error
	QuarantineErr   error
	ReattestErr     error
}

// Error implements the error interface.
func (e ErrFleetHostDrift) Error() string {
	msg := fmt.Sprintf("container fleet attestor: device %d drifted from reference values %q", e.DeviceID, e.ReferenceValues)
	if e.VerdictErr != nil {
		msg += "; the drift verdict was not recorded: " + e.VerdictErr.Error()
	}
	if e.QuarantineErr != nil {
		msg += "; the device was not quarantined: " + e.QuarantineErr.Error()
	}
	if e.ReattestErr != nil {
		msg += "; re-attestation was not requested: " + e.ReattestErr.Error()
	}
	return msg
}

// Unwrap returns the PCR mismatch and any verdict, quarantine or
// re-attestation failure.
func (e ErrFleetHostDrift) Unwrap() []error {
	errs := make([]error, 0, 4)
	for _, err := range []error{e.Mismatch, e.VerdictErr, e.QuarantineErr, e.ReattestErr} {
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// ErrFleetQuarantineFailed is returned, inside ErrFleetHostDrift, when a
// drifted device could not be moved to quarantine in the registry.
type ErrFleetQuarantineFailed struct {
	DeviceID uint64
	Cause    error
}

// Error implements the error interface.
func (e ErrFleetQuarantineFailed) Error() string {
	return fmt.Sprintf("container fleet attestor: device %d could not be moved to quarantine: %v", e.DeviceID, e.Cause)
}

// Unwrap returns the registry or state-transition failure.
func (e ErrFleetQuarantineFailed) Unwrap() error {
	return e.Cause
}

// ErrFleetAttestationFailed is returned when the host produced no usable
// evidence. It is a refusal, not a verdict: the device is not quarantined.
type ErrFleetAttestationFailed struct {
	DeviceID uint64
	Reason   string
	Cause    error
}

// Error implements the error interface.
func (e ErrFleetAttestationFailed) Error() string {
	msg := fmt.Sprintf("container fleet attestor: device %d: %s", e.DeviceID, e.Reason)
	if e.Cause != nil {
		msg += ": " + e.Cause.Error()
	}
	return msg
}

// Unwrap returns the attestor error.
func (e ErrFleetAttestationFailed) Unwrap() error {
	return e.Cause
}
