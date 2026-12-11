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
	"crypto"
	"errors"
	"testing"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/orchestration"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/verdict"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

const fleetLocalID uint64 = 42

var (
	goldenPCR0 = []byte{0x00, 0x01}
	goldenPCR7 = []byte{0x07, 0x07}
)

// upstreamError stands in for the quicbaas QBError the runtime attestor
// wraps its failures in: the cause is reachable only through Unwrap.
type upstreamError struct{ cause error }

func (e upstreamError) Error() string { return "upstream: " + e.cause.Error() }
func (e upstreamError) Unwrap() error { return e.cause }

type fakeInnerAttestor struct {
	resp  *service.AttestContainerResponse
	err   error
	calls int
	got   *service.AttestContainerRequest
}

func (f *fakeInnerAttestor) AttestContainer(_ context.Context, req *service.AttestContainerRequest) (*service.AttestContainerResponse, error) {
	f.calls++
	f.got = req
	return f.resp, f.err
}

// fakeHostAppraiser stands in for go-quicbaas's Verifier.
type fakeHostAppraiser struct {
	appraisal *orchestration.HostAppraisal
	err       error
	got       []*orchestration.HostEvidence
}

func (f *fakeHostAppraiser) ReferencePCRs(context.Context, string, crypto.Hash) ([]uint32, error) {
	return []uint32{0, 7}, nil
}

func (f *fakeHostAppraiser) AppraiseHost(_ context.Context, evidence *orchestration.HostEvidence) (*orchestration.HostAppraisal, error) {
	f.got = append(f.got, evidence)
	return f.appraisal, f.err
}

// driftAppraisal is the Verifier finding a quoted register present and
// wrong.
func driftAppraisal() *orchestration.HostAppraisal {
	return &orchestration.HostAppraisal{
		CryptographicFailure: true,
		Failures: []orchestration.HostAppraisalFailure{
			{Check: "baseline", Outcome: "forged", Reason: "PCR 7 differs from the reference value"},
		},
	}
}

type fakeFleetRegistry struct {
	dev     *entities.Device
	err     error
	saveErr error
	saved   []entities.Device
}

func (f *fakeFleetRegistry) Save(_ context.Context, dev *entities.Device) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	f.saved = append(f.saved, *dev)
	f.dev = dev
	return nil
}

func (f *fakeFleetRegistry) Get(_ context.Context, id uint64) (*entities.Device, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.dev == nil || f.dev.ID != id {
		return nil, nil
	}
	return f.dev, nil
}

type fakeBaselineResolver struct {
	profile *entities.DeviceProfile
	err     error
}

func (f *fakeBaselineResolver) FindProfileForDevice(context.Context, *entities.Device) (*entities.DeviceProfile, error) {
	return f.profile, f.err
}

type fakeVerdictRecorder struct {
	verdicts []verdict.DeviceVerdict
	err      error
	// observe stands in for the attestation observers the verdict reaches.
	observe func()
}

// RecordDeviceVerdict validates like the attestation service does, so a
// verdict the service would reject fails the test.
func (f *fakeVerdictRecorder) RecordDeviceVerdict(_ context.Context, v verdict.DeviceVerdict) error {
	if err := v.Validate(); err != nil {
		return err
	}
	f.verdicts = append(f.verdicts, v)
	if f.observe != nil {
		f.observe()
	}
	return f.err
}

type fakeReattester struct {
	ids []string
	err error
}

func (f *fakeReattester) Refresh(deviceID string) error {
	f.ids = append(f.ids, deviceID)
	return f.err
}

type fleetFixture struct {
	inner     *fakeInnerAttestor
	appraiser *fakeHostAppraiser
	registry  *fakeFleetRegistry
	baselines *fakeBaselineResolver
	verdicts  *fakeVerdictRecorder
	reattest  *fakeReattester
	now       time.Time
}

func newFleetFixture() *fleetFixture {
	return &fleetFixture{
		inner: &fakeInnerAttestor{resp: &service.AttestContainerResponse{
			Attested:  true,
			Image:     "registry.example/app@sha256:aa",
			Nonce:     []byte("nonce"),
			Quoted:    []byte("quoted"),
			Signature: []byte("signature"),
			PCRs:      map[uint32][]byte{0: goldenPCR0, 7: goldenPCR7},
			PCRBank:   "sha256",
		}},
		appraiser: &fakeHostAppraiser{appraisal: &orchestration.HostAppraisal{Verified: true}},
		registry: &fakeFleetRegistry{dev: &entities.Device{
			ID: fleetLocalID, TenantID: "tenant-a", Serial: "SN-42", Hostname: "cp-01", State: entities.DeviceStateAttested,
		}},
		baselines: &fakeBaselineResolver{profile: &entities.DeviceProfile{ID: 9, PCRBaseline: &entities.PCRBaseline{
			Values: map[int][]byte{0: goldenPCR0, 7: goldenPCR7},
			Source: entities.BaselineSourceSigned,
		}}},
		verdicts: &fakeVerdictRecorder{},
		reattest: &fakeReattester{},
		now:      time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC),
	}
}

func (f *fleetFixture) config() FleetAttestorConfig {
	return FleetAttestorConfig{
		Attestor:           f.inner,
		Appraiser:          f.appraiser,
		ReferenceValuesFor: ProfileReferenceValues,
		Devices:            f.registry,
		Baselines:          f.baselines,
		Verdicts:           f.verdicts,
		Reattest:           f.reattest,
		LocalDeviceID:      fleetLocalID,
	}
}

func (f *fleetFixture) attestor(t *testing.T) *FleetContainerAttestor {
	t.Helper()
	a, err := NewFleetContainerAttestor(f.config())
	require.NoError(t, err)
	a.now = func() time.Time { return f.now }
	return a
}

func TestNewFleetContainerAttestor_RequiresEveryDependency(t *testing.T) {
	f := newFleetFixture()
	full := f.config()
	full.Reattest = nil
	cases := map[string]func(c *FleetAttestorConfig){
		"container attestor":      func(c *FleetAttestorConfig) { c.Attestor = nil },
		"device registry":         func(c *FleetAttestorConfig) { c.Devices = nil },
		"profile resolver":        func(c *FleetAttestorConfig) { c.Baselines = nil },
		"host appraiser":          func(c *FleetAttestorConfig) { c.Appraiser = nil },
		"reference values policy": func(c *FleetAttestorConfig) { c.ReferenceValuesFor = nil },
		"verdict recorder":        func(c *FleetAttestorConfig) { c.Verdicts = nil },
		"local device id":         func(c *FleetAttestorConfig) { c.LocalDeviceID = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := full
			mutate(&cfg)
			a, err := NewFleetContainerAttestor(cfg)
			assert.Nil(t, a)
			var dep ErrFleetAttestorDependency
			require.ErrorAs(t, err, &dep)
			assert.Equal(t, name, dep.Name)
		})
	}

	a, err := NewFleetContainerAttestor(full)
	require.NoError(t, err, "re-attestation is optional")
	assert.NotNil(t, a)
}

func TestFleetContainerAttestor_Admitted(t *testing.T) {
	f := newFleetFixture()
	resp, err := f.attestor(t).AttestContainer(context.Background(), &service.AttestContainerRequest{
		Image: "registry.example/app@sha256:aa",
	})
	require.NoError(t, err)
	assert.True(t, resp.Attested)
	assert.Equal(t, "42", resp.DeviceID, "an empty device id means this host")

	require.Equal(t, 1, f.inner.calls)
	assert.Equal(t, "42", f.inner.got.DeviceID)
	assert.Equal(t, "device-profile/9", f.inner.got.ReferenceValues, "the policy names the reference values")

	require.Len(t, f.appraiser.got, 1, "one appraisal by the Verifier")
	evidence := f.appraiser.got[0]
	assert.Equal(t, "device-profile/9", evidence.ReferenceValues)
	assert.Equal(t, []byte("nonce"), evidence.Nonce)
	assert.Equal(t, []byte("quoted"), evidence.Quoted)
	assert.Equal(t, []byte("signature"), evidence.Signature)
	assert.Equal(t, map[uint32][]byte{0: goldenPCR0, 7: goldenPCR7}, evidence.PCRs)
	assert.Equal(t, "sha256", evidence.PCRBank)
	assert.Empty(t, evidence.LaunchPCRs, "a launch that was not measured names no launch register")

	assert.Empty(t, f.verdicts.verdicts, "a host's quote of itself must not readmit it from quarantine")
	assert.Empty(t, f.reattest.ids)
	assert.Empty(t, f.registry.saved)
}

func TestFleetContainerAttestor_AdmittedMeasuredLaunchNamesTheLaunchRegister(t *testing.T) {
	f := newFleetFixture()
	f.inner.resp.Measured = true
	f.inner.resp.MeasurementPCR = 16
	_, err := f.attestor(t).AttestContainer(context.Background(), &service.AttestContainerRequest{Image: "img"})
	require.NoError(t, err)
	require.Len(t, f.appraiser.got, 1)
	assert.Equal(t, []uint32{16}, f.appraiser.got[0].LaunchPCRs)
}

func TestFleetContainerAttestor_DriftDetected(t *testing.T) {
	f := newFleetFixture()
	f.appraiser.appraisal = driftAppraisal()

	resp, err := f.attestor(t).AttestContainer(context.Background(), &service.AttestContainerRequest{Image: "img", DeviceID: "42"})
	assert.Nil(t, resp)
	var drift ErrFleetHostDrift
	require.ErrorAs(t, err, &drift)
	assert.Equal(t, "device-profile/9", drift.ReferenceValues)
	assert.Equal(t, driftAppraisal().Failures, drift.Failures)
	assert.NoError(t, drift.QuarantineErr)
	assert.NoError(t, drift.ReattestErr)
	var appraisal *orchestration.HostAppraisalError
	require.ErrorAs(t, err, &appraisal, "the Verifier's verdict stays reachable")
	assert.True(t, appraisal.CryptographicFailure)

	require.Len(t, f.verdicts.verdicts, 1)
	v := f.verdicts.verdicts[0]
	assert.Equal(t, verdict.DeviceVerdict{
		DeviceID: fleetLocalID, TenantID: "tenant-a", HostID: "cp-01", Serial: "SN-42",
		Passed: false, Cryptographic: true,
		Reason:         `container attestation: the Verifier found the host's evidence wrong against reference values "device-profile/9"`,
		BaselineSource: "signed", ProfileID: 9, AttestedAt: f.now,
	}, v, "a cryptographic failure is what the quarantine observer acts on")
	assert.Equal(t, []string{"42"}, f.reattest.ids)

	require.Len(t, f.registry.saved, 1, "no observer acted on the verdict, so the attestor quarantines the device itself")
	saved := f.registry.saved[0]
	assert.Equal(t, entities.DeviceStateQuarantined, saved.State)
	assert.Equal(t, entities.DeviceStateAttested, saved.PriorState)
	assert.Equal(t, v.Reason, saved.StateReason)
}

func TestFleetContainerAttestor_DriftDetectedByTheRuntimeAppraisal(t *testing.T) {
	f := newFleetFixture()
	drift := driftAppraisal()
	f.inner.resp, f.inner.err = nil, upstreamError{cause: &orchestration.HostAppraisalError{
		Image: "img", ReferenceValues: "device-profile/9", CryptographicFailure: true, Failures: drift.Failures,
	}}

	_, err := f.attestor(t).AttestContainer(context.Background(), &service.AttestContainerRequest{Image: "img"})
	require.ErrorAs(t, err, &ErrFleetHostDrift{}, "the runtime's appraisal gets the same answer")
	assert.Empty(t, f.appraiser.got, "no evidence came back to appraise")
	assert.Len(t, f.verdicts.verdicts, 1)
	require.Len(t, f.registry.saved, 1)
	assert.Equal(t, entities.DeviceStateQuarantined, f.registry.saved[0].State)
}

func TestFleetContainerAttestor_DriftLeavesAContainedDeviceAlone(t *testing.T) {
	for _, state := range []entities.DeviceState{
		entities.DeviceStateQuarantined, entities.DeviceStateSuspended, entities.DeviceStateRevoked,
	} {
		t.Run(string(state), func(t *testing.T) {
			f := newFleetFixture()
			f.appraiser.appraisal = driftAppraisal()
			// The SDN observer acted on the verdict first.
			f.verdicts.observe = func() { f.registry.dev.State = state }

			_, err := f.attestor(t).AttestContainer(context.Background(), &service.AttestContainerRequest{Image: "img"})
			var drift ErrFleetHostDrift
			require.ErrorAs(t, err, &drift)
			assert.NoError(t, drift.QuarantineErr)
			assert.Empty(t, f.registry.saved, "a device already held is not transitioned again")
			assert.Equal(t, state, f.registry.dev.State)
		})
	}
}

func TestFleetContainerAttestor_DriftReportsAQuarantineThatDidNotHappen(t *testing.T) {
	lookup := errors.New("registry offline")
	cases := map[string]func(f *fleetFixture){
		"save fails":   func(f *fleetFixture) { f.registry.saveErr = errors.New("registry read-only") },
		"lookup fails": func(f *fleetFixture) { f.verdicts.observe = func() { f.registry.err = lookup } },
		"device gone":  func(f *fleetFixture) { f.verdicts.observe = func() { f.registry.dev = nil } },
		"no transition": func(f *fleetFixture) {
			f.verdicts.observe = func() { f.registry.dev.State = entities.DeviceStateUnknown }
		},
	}
	for name, arrange := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFleetFixture()
			f.appraiser.appraisal = driftAppraisal()
			arrange(f)

			_, err := f.attestor(t).AttestContainer(context.Background(), &service.AttestContainerRequest{Image: "img"})
			var drift ErrFleetHostDrift
			require.ErrorAs(t, err, &drift)
			var failed ErrFleetQuarantineFailed
			require.ErrorAs(t, drift.QuarantineErr, &failed, "a quarantine that did not happen is never reported as done")
			assert.Equal(t, fleetLocalID, failed.DeviceID)
			assert.Contains(t, err.Error(), "the device was not quarantined")
			assert.Empty(t, f.registry.saved)
			assert.Equal(t, []string{"42"}, f.reattest.ids, "re-attestation is still requested")
		})
	}
}

func TestFleetContainerAttestor_DriftReportsQuarantineAndReattestFailures(t *testing.T) {
	f := newFleetFixture()
	f.appraiser.appraisal = driftAppraisal()
	storage := errors.New("verdict store offline")
	registry := errors.New("registry read-only")
	collector := errors.New("collector stopped")
	f.verdicts.err, f.registry.saveErr, f.reattest.err = storage, registry, collector

	_, err := f.attestor(t).AttestContainer(context.Background(), &service.AttestContainerRequest{Image: "img"})
	var drift ErrFleetHostDrift
	require.ErrorAs(t, err, &drift)
	assert.ErrorIs(t, err, storage)
	assert.ErrorIs(t, err, registry)
	assert.ErrorIs(t, err, collector)
	assert.Contains(t, err.Error(), "the drift verdict was not recorded")
	assert.Contains(t, err.Error(), "the device was not quarantined")
	assert.Contains(t, err.Error(), "re-attestation was not requested")
}

func TestFleetContainerAttestor_DriftWithoutReattesterStillQuarantines(t *testing.T) {
	f := newFleetFixture()
	f.appraiser.appraisal = driftAppraisal()
	cfg := f.config()
	cfg.Reattest = nil
	a, err := NewFleetContainerAttestor(cfg)
	require.NoError(t, err)

	_, err = a.AttestContainer(context.Background(), &service.AttestContainerRequest{Image: "img"})
	require.ErrorAs(t, err, &ErrFleetHostDrift{})
	assert.Len(t, f.verdicts.verdicts, 1)
}

func TestFleetContainerAttestor_Refused(t *testing.T) {
	f := newFleetFixture()
	f.appraiser.appraisal = &orchestration.HostAppraisal{
		Failures: []orchestration.HostAppraisalFailure{
			{Check: "event-log", Outcome: "absent", Reason: "the host exposes no event log"},
		},
	}

	resp, err := f.attestor(t).AttestContainer(context.Background(), &service.AttestContainerRequest{Image: "img"})
	assert.Nil(t, resp)
	var refused ErrFleetAppraisalRefused
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, fleetLocalID, refused.DeviceID)
	assert.Equal(t, "device-profile/9", refused.ReferenceValues)
	assert.False(t, errors.As(err, &ErrFleetHostDrift{}), "missing evidence is not drift")
	assert.Empty(t, f.verdicts.verdicts, "absence of evidence is not failed attestation")
	assert.Empty(t, f.reattest.ids)
	assert.Empty(t, f.registry.saved, "the device is not quarantined")
}

func TestFleetContainerAttestor_RefusedWhenTheAppraisalCannotRun(t *testing.T) {
	offline := errors.New("verifier offline")
	cases := map[string]func(f *fleetFixture){
		"appraiser error": func(f *fleetFixture) { f.appraiser.err = offline },
		"no verdict":      func(f *fleetFixture) { f.appraiser.appraisal = nil },
		"runtime refusal": func(f *fleetFixture) {
			f.inner.resp, f.inner.err = nil, &orchestration.HostAppraisalError{Image: "img", ReferenceValues: "device-profile/9"}
		},
	}
	for name, arrange := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFleetFixture()
			arrange(f)
			resp, err := f.attestor(t).AttestContainer(context.Background(), &service.AttestContainerRequest{Image: "img"})
			assert.Nil(t, resp)
			require.Error(t, err)
			assert.False(t, errors.As(err, &ErrFleetHostDrift{}))
			assert.Empty(t, f.verdicts.verdicts)
			assert.Empty(t, f.registry.saved, "the device is not quarantined")
		})
	}

	f := newFleetFixture()
	f.appraiser.err = offline
	_, err := f.attestor(t).AttestContainer(context.Background(), &service.AttestContainerRequest{Image: "img"})
	var failed ErrFleetAttestationFailed
	require.ErrorAs(t, err, &failed)
	assert.ErrorIs(t, err, offline)
}

func TestFleetContainerAttestor_MissingEvidenceIsARefusalNotAVerdict(t *testing.T) {
	cases := map[string]error{
		"quote failed":     &orchestration.ContainerQuoteError{Image: "img", Cause: errors.New("tpm busy")},
		"quote not bound":  &orchestration.QuoteBindingError{Image: "img", Reason: "nonce"},
		"tier unavailable": &orchestration.AttestationUnavailableError{Reason: "no tpm"},
	}
	for name, cause := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFleetFixture()
			f.inner.resp, f.inner.err = nil, upstreamError{cause: cause}
			_, err := f.attestor(t).AttestContainer(context.Background(), &service.AttestContainerRequest{Image: "img"})
			var failed ErrFleetAttestationFailed
			require.ErrorAs(t, err, &failed)
			assert.ErrorIs(t, err, cause)
			assert.Empty(t, f.verdicts.verdicts, "absence of evidence is not failed attestation")
		})
	}

	f := newFleetFixture()
	f.inner.resp = &service.AttestContainerResponse{Attested: false}
	_, err := f.attestor(t).AttestContainer(context.Background(), &service.AttestContainerRequest{Image: "img"})
	require.ErrorAs(t, err, &ErrFleetAttestationFailed{}, "a result that is not attested fails closed")

	f.inner.resp = nil
	_, err = f.attestor(t).AttestContainer(context.Background(), &service.AttestContainerRequest{Image: "img"})
	require.ErrorAs(t, err, &ErrFleetAttestationFailed{}, "no result fails closed")
}

func TestFleetContainerAttestor_RefusesBeforeQuoting(t *testing.T) {
	lookup := errors.New("registry offline")
	cases := map[string]struct {
		mutate func(f *fleetFixture, req *service.AttestContainerRequest)
		target any
	}{
		"device id not decimal": {
			mutate: func(_ *fleetFixture, req *service.AttestContainerRequest) { req.DeviceID = "node-7" },
			target: &ErrFleetDeviceIDInvalid{},
		},
		"another host": {
			mutate: func(_ *fleetFixture, req *service.AttestContainerRequest) { req.DeviceID = "7" },
			target: &ErrFleetDeviceNotLocal{},
		},
		"registry fails": {
			mutate: func(f *fleetFixture, _ *service.AttestContainerRequest) { f.registry.err = lookup },
			target: &ErrFleetDeviceLookup{},
		},
		"not registered": {
			mutate: func(f *fleetFixture, _ *service.AttestContainerRequest) { f.registry.dev = nil },
			target: &ErrFleetDeviceLookup{},
		},
		"quarantined": {
			mutate: func(f *fleetFixture, _ *service.AttestContainerRequest) {
				f.registry.dev.State = entities.DeviceStateQuarantined
			},
			target: &ErrFleetDeviceCannotAttest{},
		},
		"revoked": {
			mutate: func(f *fleetFixture, _ *service.AttestContainerRequest) {
				f.registry.dev.State = entities.DeviceStateRevoked
			},
			target: &ErrFleetDeviceCannotAttest{},
		},
		"pinned tier quotes nothing": {
			mutate: func(_ *fleetFixture, req *service.AttestContainerRequest) {
				req.TrustLevel = orchestration.TrustLevelPinned.String()
			},
			target: &ErrFleetTrustLevelRefused{},
		},
		"unknown tier": {
			mutate: func(_ *fleetFixture, req *service.AttestContainerRequest) { req.TrustLevel = "platinum" },
			target: &ErrFleetTrustLevelRefused{},
		},
		"no profile": {
			mutate: func(f *fleetFixture, _ *service.AttestContainerRequest) {
				f.baselines.profile, f.baselines.err = nil, errors.New("no profile")
			},
			target: &ErrFleetBaselineUnavailable{},
		},
		"no profile resolves": {
			mutate: func(f *fleetFixture, _ *service.AttestContainerRequest) { f.baselines.profile = nil },
			target: &ErrFleetBaselineUnavailable{},
		},
		"policy names no reference values": {
			mutate: func(f *fleetFixture, _ *service.AttestContainerRequest) { f.baselines.profile.ID = 0 },
			target: &ErrFleetBaselineUnavailable{},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFleetFixture()
			req := &service.AttestContainerRequest{Image: "img"}
			tc.mutate(f, req)
			resp, err := f.attestor(t).AttestContainer(context.Background(), req)
			assert.Nil(t, resp)
			require.ErrorAs(t, err, tc.target)
			assert.Zero(t, f.inner.calls, "a refused request never reaches the TPM")
			assert.Empty(t, f.verdicts.verdicts)
		})
	}

	f := newFleetFixture()
	_, err := f.attestor(t).AttestContainer(context.Background(), nil)
	require.ErrorAs(t, err, &ErrFleetAttestRequestRequired{})
}

func TestFleetContainerAttestor_AcceptsEveryHostTPMTier(t *testing.T) {
	for _, level := range []string{"", orchestration.TrustLevelAttested.String(), orchestration.TrustLevelMeasured.String()} {
		t.Run(level, func(t *testing.T) {
			f := newFleetFixture()
			f.registry.dev.State = entities.DeviceStateActivated
			_, err := f.attestor(t).AttestContainer(context.Background(), &service.AttestContainerRequest{Image: "img", TrustLevel: level})
			require.NoError(t, err)
			assert.Equal(t, level, f.inner.got.TrustLevel, "the tier is passed through unchanged")
		})
	}
}

func TestFleetErrors_MessagesAndCauses(t *testing.T) {
	cause := errors.New("underlying")
	cases := []struct {
		err  error
		want string
	}{
		{ErrFleetAttestorDependency{Name: "device registry"}, "container fleet attestor: a device registry is required"},
		{ErrFleetAttestRequestRequired{}, "container fleet attestor: the attestation request is required"},
		{ErrFleetTrustLevelRefused{TrustLevel: "pinned"}, `container fleet attestor: trust level "pinned" does not quote the host TPM; request attested or measured`},
		{ErrFleetTrustLevelRefused{TrustLevel: "x", Cause: cause}, `container fleet attestor: trust level "x" is invalid: underlying`},
		{ErrFleetDeviceIDInvalid{DeviceID: "x", Cause: cause}, `container fleet attestor: device id "x" is not a registry id: underlying`},
		{ErrFleetDeviceNotLocal{DeviceID: 7, LocalDeviceID: 42}, "container fleet attestor: device 7 is not this host (device 42); only this host's TPM can be quoted"},
		{ErrFleetDeviceLookup{DeviceID: 7}, "container fleet attestor: device 7 is not in the registry"},
		{ErrFleetDeviceLookup{DeviceID: 7, Cause: cause}, "container fleet attestor: device 7 could not be read: underlying"},
		{ErrFleetDeviceCannotAttest{DeviceID: 7, State: entities.DeviceStateQuarantined}, "container fleet attestor: device 7 is quarantined and may not attest containers"},
		{ErrFleetBaselineUnavailable{DeviceID: 7, Reason: "none"}, "container fleet attestor: no reference values for device 7: none"},
		{ErrFleetBaselineUnavailable{DeviceID: 7, Reason: "none", Cause: cause}, "container fleet attestor: no reference values for device 7: none: underlying"},
		{ErrFleetAppraisalRefused{DeviceID: 7, ReferenceValues: "rv"}, `container fleet attestor: device 7 was not verified against reference values "rv"`},
		{ErrFleetAppraisalRefused{DeviceID: 7, ReferenceValues: "rv", Failures: []orchestration.HostAppraisalFailure{{Check: "event-log", Outcome: "absent", Reason: "none"}}}, `container fleet attestor: device 7 was not verified against reference values "rv"; event-log absent: none`},
		{ErrFleetHostDrift{DeviceID: 7, ReferenceValues: "rv"}, `container fleet attestor: device 7 drifted from reference values "rv"`},
		{ErrFleetQuarantineFailed{DeviceID: 7, Cause: cause}, "container fleet attestor: device 7 could not be moved to quarantine: underlying"},
		{ErrFleetAttestationFailed{DeviceID: 7, Reason: "no quote"}, "container fleet attestor: device 7: no quote"},
		{ErrFleetAttestationFailed{DeviceID: 7, Reason: "no quote", Cause: cause}, "container fleet attestor: device 7: no quote: underlying"},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, tc.err.Error())
	}

	for _, wrapped := range []error{
		ErrFleetTrustLevelRefused{Cause: cause},
		ErrFleetDeviceIDInvalid{Cause: cause},
		ErrFleetDeviceLookup{Cause: cause},
		ErrFleetBaselineUnavailable{Cause: cause},
		ErrFleetHostDrift{Mismatch: cause},
		ErrFleetHostDrift{VerdictErr: cause},
		ErrFleetQuarantineFailed{Cause: cause},
		ErrFleetAttestationFailed{Cause: cause},
	} {
		assert.ErrorIs(t, wrapped, cause, "%T keeps its cause", wrapped)
	}
	assert.Empty(t, ErrFleetHostDrift{}.Unwrap(), "a drift with no causes unwraps to nothing")
}
