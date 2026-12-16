package configdelivery

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// pinningResolver is a ProfileResolver that also pins a first-use EK, the
// way *device.ProfileService does: it refuses once the profile holds an EK
// or no longer carries the first-use flag.
type pinningResolver struct {
	mockProfileResolver
	profile *entities.DeviceProfile
	pins    int
}

func (r *pinningResolver) PinFirstUseEK(_ context.Context, profileID uint64, ekCertPEM string) error {
	if profileID != r.profile.ID {
		return errors.New("unexpected profile")
	}
	if r.profile.EKCert != "" || !r.profile.EKFirstUse {
		return errors.New("first use spent")
	}
	r.pins++
	r.profile.EKCert = ekCertPEM
	r.profile.EKFirstUse = false
	return nil
}

func newFirstUseService(t *testing.T, profile *entities.DeviceProfile) (*Service, *pinningResolver) {
	t.Helper()
	resolver := &pinningResolver{profile: profile}
	resolver.findConfigFunc = func(context.Context, string, string) (*entities.DeviceProfile, error) {
		// A copy, as a store returns: the pin must reach the store, not
		// only the profile the service holds.
		p := *resolver.profile
		return &p, nil
	}
	svc := newEKService(t, profile, true)
	svc.profileService = resolver
	return svc, resolver
}

func firstUseProfile() *entities.DeviceProfile {
	return &entities.DeviceProfile{
		ID:         7,
		EKFirstUse: true,
		Config:     map[string]string{"platform": "config"},
	}
}

// TestVerifyEKBinding_FirstUse_PinsPresentedEK: a bootstrapped node's
// profile has no EK and carries EKFirstUse; the EK it presents first is
// accepted and pinned on the profile, and the flag clears.
func TestVerifyEKBinding_FirstUse_PinsPresentedEK(t *testing.T) {
	certPEM, certB64 := newSelfSignedEKCert(t)
	profile := firstUseProfile()
	svc, resolver := newFirstUseService(t, profile)

	configResp, _, err := svc.ResolveConfig(context.Background(), ekConfigRequest(t, svc, certB64))
	if err != nil {
		t.Fatalf("first use refused: %v", err)
	}
	if configResp == nil || configResp.Status != "ok" {
		t.Fatalf("expected config response with status ok, got %+v", configResp)
	}
	if resolver.pins != 1 {
		t.Fatalf("pins = %d, want 1", resolver.pins)
	}
	if profile.EKCert != certPEM {
		t.Fatalf("pinned EK = %q, want the presented certificate", profile.EKCert)
	}
	if profile.EKFirstUse {
		t.Fatal("EKFirstUse still set after the pin")
	}
}

// TestVerifyEKBinding_FirstUse_SecondDifferentEKRefused: once the first EK
// is pinned, a different EK is refused and the same one is accepted.
func TestVerifyEKBinding_FirstUse_SecondDifferentEKRefused(t *testing.T) {
	_, firstB64 := newSelfSignedEKCert(t)
	_, otherB64 := newSelfSignedEKCert(t)
	svc, resolver := newFirstUseService(t, firstUseProfile())

	if _, _, err := svc.ResolveConfig(context.Background(), ekConfigRequest(t, svc, firstB64)); err != nil {
		t.Fatalf("first use refused: %v", err)
	}
	_, _, err := svc.ResolveConfig(context.Background(), ekConfigRequest(t, svc, otherB64))
	var mismatch ErrEKCertMismatch
	if !errors.As(err, &mismatch) {
		t.Fatalf("second, different EK: err = %v, want ErrEKCertMismatch", err)
	}
	if _, _, err := svc.ResolveConfig(context.Background(), ekConfigRequest(t, svc, firstB64)); err != nil {
		t.Fatalf("the pinned EK presented again: %v", err)
	}
	if resolver.pins != 1 {
		t.Fatalf("pins = %d, want 1", resolver.pins)
	}
}

// TestVerifyEKBinding_FirstUse_NoCertPresentedRefused: first use needs an EK
// to pin; a request without one is refused and nothing is pinned.
func TestVerifyEKBinding_FirstUse_NoCertPresentedRefused(t *testing.T) {
	profile := firstUseProfile()
	svc, resolver := newFirstUseService(t, profile)

	_, _, err := svc.ResolveConfig(context.Background(), ekConfigRequest(t, svc, ""))
	var required ErrEKCertRequired
	if !errors.As(err, &required) {
		t.Fatalf("err = %v, want ErrEKCertRequired", err)
	}
	if resolver.pins != 0 || !profile.EKFirstUse {
		t.Fatalf("pins = %d, EKFirstUse = %v; want nothing pinned", resolver.pins, profile.EKFirstUse)
	}
}

// TestVerifyEKBinding_NoFlagNoCert_StillRequired: a profile the seeder did
// not mark is held to the default; presenting an EK does not pin it.
func TestVerifyEKBinding_NoFlagNoCert_StillRequired(t *testing.T) {
	_, certB64 := newSelfSignedEKCert(t)
	profile := firstUseProfile()
	profile.EKFirstUse = false
	svc, resolver := newFirstUseService(t, profile)

	_, _, err := svc.ResolveConfig(context.Background(), ekConfigRequest(t, svc, certB64))
	var required ErrEKCertRequired
	if !errors.As(err, &required) {
		t.Fatalf("err = %v, want ErrEKCertRequired", err)
	}
	if resolver.pins != 0 || profile.EKCert != "" {
		t.Fatal("a profile without EKFirstUse was pinned")
	}
}

// TestVerifyEKBinding_FirstUse_PinFailureRefuses: when the store refuses the
// pin (another request pinned first), the request is refused.
func TestVerifyEKBinding_FirstUse_PinFailureRefuses(t *testing.T) {
	_, certB64 := newSelfSignedEKCert(t)
	profile := firstUseProfile()
	svc, resolver := newFirstUseService(t, profile)
	// The service read the profile with the flag set; the store has since
	// been pinned by a racing request.
	resolver.findConfigFunc = func(context.Context, string, string) (*entities.DeviceProfile, error) {
		return firstUseProfile(), nil
	}
	profile.EKFirstUse = false

	_, _, err := svc.ResolveConfig(context.Background(), ekConfigRequest(t, svc, certB64))
	var pinFailed ErrEKFirstUsePinFailed
	if !errors.As(err, &pinFailed) {
		t.Fatalf("err = %v, want ErrEKFirstUsePinFailed", err)
	}
}

// TestVerifyEKBinding_FirstUse_ResolverCannotPinRefuses: a resolver that
// cannot pin leaves the default in force.
func TestVerifyEKBinding_FirstUse_ResolverCannotPinRefuses(t *testing.T) {
	_, certB64 := newSelfSignedEKCert(t)
	svc := newEKService(t, firstUseProfile(), true)

	_, _, err := svc.ResolveConfig(context.Background(), ekConfigRequest(t, svc, certB64))
	var required ErrEKCertRequired
	if !errors.As(err, &required) {
		t.Fatalf("err = %v, want ErrEKCertRequired", err)
	}
}
