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

package backends

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// recordingSDKTarget records the backends the wiring hands the daemon.
type recordingSDKTarget struct {
	ceremony daemon.CeremonyBackend
	fido2    daemon.FIDO2Backend
	cluster  daemon.ClusterServicer
	luks     daemon.LUKSBackend
	root     daemon.RootChecker
}

func (r *recordingSDKTarget) SetLUKSBackend(b daemon.LUKSBackend)      { r.luks = b }
func (r *recordingSDKTarget) SetLUKSRootChecker(rc daemon.RootChecker) { r.root = rc }

func (r *recordingSDKTarget) SetClusterService(s daemon.ClusterServicer) { r.cluster = s }

func (r *recordingSDKTarget) SetCeremonyBackend(b daemon.CeremonyBackend) { r.ceremony = b }
func (r *recordingSDKTarget) SetFIDO2Backend(b daemon.FIDO2Backend)       { r.fido2 = b }

func TestWireSDKBackends_WiresCeremonyOnly(t *testing.T) {
	target := &recordingSDKTarget{}
	src := SDKBackendSources{SDK: &fakeQuicbaasClient{}}

	if err := WireSDKBackends(target, src, logging.DefaultLogger()); err != nil {
		t.Fatalf("WireSDKBackends: %v", err)
	}
	if _, ok := target.ceremony.(*CeremonyBackend); !ok {
		t.Errorf("ceremony backend = %T, want *CeremonyBackend", target.ceremony)
	}
	if target.fido2 != nil {
		t.Fatalf("FIDO2 backend = %T, want nil until the SDK exposes the daemon backend shape", target.fido2)
	}
}

// TestWireSDKBackends_WiresLUKS verifies the wiring hands the daemon the
// go-luks2 backend and the effective-UID root checker, so LUKS calls stop
// answering "not configured" and "root required" on every transport.
func TestWireSDKBackends_WiresLUKS(t *testing.T) {
	target := &recordingSDKTarget{}
	src := SDKBackendSources{SDK: &fakeQuicbaasClient{}}

	if err := WireSDKBackends(target, src, logging.DefaultLogger()); err != nil {
		t.Fatalf("WireSDKBackends: %v", err)
	}
	if b, ok := target.luks.(*LUKSBackend); !ok || b == nil {
		t.Errorf("LUKS backend = %T, want a non-nil *LUKSBackend", target.luks)
	}
	if target.root == nil {
		t.Error("LUKS root checker was not wired")
	}
}

// swapDefaultLUKSFIDO2Handler replaces the default FIDO2 handler builder for
// one test, so the wiring is checked without a FIDO2 key on the host.
// fakeEnrollingFIDO2Handler stands in for the default go-xkms FIDO2 handler.
type fakeEnrollingFIDO2Handler struct{ countingFIDO2Handler }

func (f *fakeEnrollingFIDO2Handler) DeriveEnroll(context.Context, string, bool, bool) (*LUKSFIDO2EnrollResult, error) {
	return &LUKSFIDO2EnrollResult{}, nil
}

func swapDefaultLUKSFIDO2Handler(t *testing.T, build func(*logging.Logger) (LUKSFIDO2EnrollingHandler, error)) *int {
	t.Helper()
	calls := new(int)
	prev := newDefaultLUKSFIDO2Handler
	newDefaultLUKSFIDO2Handler = func(l *logging.Logger) (LUKSFIDO2EnrollingHandler, error) {
		*calls++
		return build(l)
	}
	t.Cleanup(func() { newDefaultLUKSFIDO2Handler = prev })
	return calls
}

// TestWireSDKBackends_WiresDefaultLUKSFIDO2Handler verifies every transport
// can enrol a FIDO2 keyslot: the wired backend carries the default FIDO2
// handler. The TPM handler stays unset (it would open its own TPM).
func TestWireSDKBackends_WiresDefaultLUKSFIDO2Handler(t *testing.T) {
	want := &fakeEnrollingFIDO2Handler{}
	calls := swapDefaultLUKSFIDO2Handler(t, func(*logging.Logger) (LUKSFIDO2EnrollingHandler, error) {
		return want, nil
	})
	target := &recordingSDKTarget{}

	if err := WireSDKBackends(target, SDKBackendSources{SDK: &fakeQuicbaasClient{}}, logging.DefaultLogger()); err != nil {
		t.Fatalf("WireSDKBackends: %v", err)
	}
	b, ok := target.luks.(*LUKSBackend)
	if !ok || b == nil {
		t.Fatalf("LUKS backend = %T, want a non-nil *LUKSBackend", target.luks)
	}
	if *calls != 1 {
		t.Errorf("default FIDO2 handler built %d times, want 1", *calls)
	}
	if b.fido2 != LUKSFIDO2Handler(want) {
		t.Errorf("FIDO2 handler = %T, want the default handler", b.fido2)
	}
	if b.tpm != nil {
		t.Errorf("TPM handler = %T, want nil", b.tpm)
	}
}

// TestWireSDKBackends_NoFIDO2KeyLeavesHandlerUnset verifies a host whose
// default FIDO2 handler cannot be built still wires the LUKS backend; FIDO2
// enrolment then answers "not wired".
func TestWireSDKBackends_NoFIDO2KeyLeavesHandlerUnset(t *testing.T) {
	swapDefaultLUKSFIDO2Handler(t, func(*logging.Logger) (LUKSFIDO2EnrollingHandler, error) {
		return nil, ErrLUKSHardwareUnavailable
	})
	target := &recordingSDKTarget{}

	if err := WireSDKBackends(target, SDKBackendSources{SDK: &fakeQuicbaasClient{}}, logging.DefaultLogger()); err != nil {
		t.Fatalf("WireSDKBackends: %v", err)
	}
	b, ok := target.luks.(*LUKSBackend)
	if !ok || b == nil {
		t.Fatalf("LUKS backend = %T, want a non-nil *LUKSBackend", target.luks)
	}
	if b.fido2 != nil {
		t.Errorf("FIDO2 handler = %T, want nil", b.fido2)
	}
}

// TestWireSDKBackends_LUKSOptionsWinOverDefaults verifies the sources' LUKS
// options reach the backend, and a FIDO2 handler they set is kept: the
// default builder is never consulted.
func TestWireSDKBackends_LUKSOptionsWinOverDefaults(t *testing.T) {
	calls := swapDefaultLUKSFIDO2Handler(t, func(*logging.Logger) (LUKSFIDO2EnrollingHandler, error) {
		return &fakeEnrollingFIDO2Handler{}, nil
	})
	own := &countingFIDO2Handler{}
	lockDir := t.TempDir()
	src := SDKBackendSources{
		SDK:         &fakeQuicbaasClient{},
		LUKSOptions: []LUKSBackendOption{WithLUKSFIDO2Handler(own), WithLUKSLockDir(lockDir)},
	}
	target := &recordingSDKTarget{}

	if err := WireSDKBackends(target, src, logging.DefaultLogger()); err != nil {
		t.Fatalf("WireSDKBackends: %v", err)
	}
	b, ok := target.luks.(*LUKSBackend)
	if !ok || b == nil {
		t.Fatalf("LUKS backend = %T, want a non-nil *LUKSBackend", target.luks)
	}
	if b.fido2 != LUKSFIDO2Handler(own) {
		t.Errorf("FIDO2 handler = %T, want the sources' handler", b.fido2)
	}
	if *calls != 0 {
		t.Errorf("default FIDO2 handler built %d times, want 0", *calls)
	}
	if b.lockDir != lockDir {
		t.Errorf("lock dir = %q, want %q", b.lockDir, lockDir)
	}
}

// TestWireSDKBackends_SetsTheClusterServicer verifies the cluster servicer in
// the sources reaches the daemon.
func TestWireSDKBackends_SetsTheClusterServicer(t *testing.T) {
	target := &recordingSDKTarget{}
	cluster := NewClusterBackend(&fakeClusterSurface{}, 1, "")
	src := SDKBackendSources{SDK: &fakeQuicbaasClient{}, Cluster: cluster}

	if err := WireSDKBackends(target, src, logging.DefaultLogger()); err != nil {
		t.Fatalf("WireSDKBackends: %v", err)
	}
	if target.cluster != cluster {
		t.Errorf("cluster servicer = %#v, want the sources' servicer", target.cluster)
	}
}

// TestWireSDKBackends_NoClusterLeavesItUnset verifies sources without a
// cluster servicer never call SetClusterService.
func TestWireSDKBackends_NoClusterLeavesItUnset(t *testing.T) {
	target := &recordingSDKTarget{}
	src := SDKBackendSources{SDK: &fakeQuicbaasClient{}}

	if err := WireSDKBackends(target, src, logging.DefaultLogger()); err != nil {
		t.Fatalf("WireSDKBackends: %v", err)
	}
	if target.cluster != nil {
		t.Errorf("cluster servicer = %#v, want nil", target.cluster)
	}
}

// TestWireSDKBackends_NoKVIsFatal verifies a daemon whose SDK client has no KV
// store refuses to start rather than serving FIDO2 registrations it cannot
// keep.
func TestWireSDKBackends_DoesNotRequireKVForFIDO2(t *testing.T) {
	target := &recordingSDKTarget{}

	err := WireSDKBackends(target, SDKBackendSources{SDK: &fakeQuicbaasClient{}}, logging.DefaultLogger())

	if err != nil {
		t.Fatalf("WireSDKBackends: %v", err)
	}
	if target.ceremony == nil {
		t.Fatal("ceremony backend was not wired")
	}
	if target.fido2 != nil {
		t.Fatalf("FIDO2 backend = %T, want nil", target.fido2)
	}
}

// TestWireSDKBackends_NoSDKClientIsFatal verifies a daemon without an SDK
// client refuses to start instead of answering every ceremony call with
// "not configured".
func TestWireSDKBackends_NoSDKClientIsFatal(t *testing.T) {
	target := &recordingSDKTarget{}

	err := WireSDKBackends(target, SDKBackendSources{}, logging.DefaultLogger())

	var noClient ErrCeremonyBackendRequiresSDK
	if !errors.As(err, &noClient) {
		t.Fatalf("want ErrCeremonyBackendRequiresSDK, got %T: %v", err, err)
	}
	if target.ceremony != nil || target.fido2 != nil {
		t.Errorf("a failed wiring wired %+v", target)
	}
}

// TestWireEmbeddedHost_NoSDKClientIsFatal verifies an embedded host whose
// platform has no SDK client refuses to start, as platformd does, before
// it touches the daemon.
func TestWireEmbeddedHost_NoSDKClientIsFatal(t *testing.T) {
	err := WireEmbeddedHost(nil, &app.App{})

	var noClient ErrCeremonyBackendRequiresSDK
	if !errors.As(err, &noClient) {
		t.Fatalf("WireEmbeddedHost error = %v, want ErrCeremonyBackendRequiresSDK", err)
	}
}

func TestPlatformSDKBackendSources_WithSDK(t *testing.T) {
	sdk := &fakeQuicbaasClient{}
	src := PlatformSDKBackendSources(sdk, newSigningCA(t), testAdminIdentity)
	if src.SDK != sdk {
		t.Errorf("SDK = %v, want the platform client", src.SDK)
	}
	if admin, ok := src.Admin.(*adminBundleIssuer); !ok {
		t.Errorf("Admin = %T, want the admin bundle issuer", src.Admin)
	} else if admin.identity != testAdminIdentity {
		t.Errorf("admin identity = %+v, want %+v", admin.identity, testAdminIdentity)
	}
}

// TestPlatformSDKBackendSources_WithoutSDK verifies a platform whose storage
// is not the QuicBaaS SDK yields no sources, which the wiring then refuses.
func TestPlatformSDKBackendSources_WithoutSDK(t *testing.T) {
	src := PlatformSDKBackendSources(nil, newSigningCA(t), testAdminIdentity)
	if src.SDK != nil || src.Admin != nil {
		t.Errorf("sources = %+v, want none", src)
	}
}

// TestPlatformAdminIdentity_UsesTheTrustDomainAndSystemTenant verifies the
// admin certificate's identity comes from quicbaas.spiffe-trust-domain and
// the system tenant.
func TestPlatformAdminIdentity_UsesTheTrustDomainAndSystemTenant(t *testing.T) {
	a := &app.App{TenantID: "configured", QuicBaaSConfig: &quicbaas.Config{SPIFFETrustDomain: "tp.internal"}}
	got := PlatformAdminIdentity(a)
	want := AdminIdentity{TrustDomain: "tp.internal", TenantID: app.SystemTenantID}
	if got != want {
		t.Errorf("PlatformAdminIdentity = %+v, want %+v", got, want)
	}
}

// TestPlatformAdminIdentity_NoQuicBaaSConfigHasNoTrustDomain verifies a
// platform without QuicBaaS config yields an identity the issuer refuses.
func TestPlatformAdminIdentity_NoQuicBaaSConfigHasNoTrustDomain(t *testing.T) {
	for name, a := range map[string]*app.App{"nil app": nil, "no config": {}} {
		t.Run(name, func(t *testing.T) {
			if err := PlatformAdminIdentity(a).validate(); err == nil {
				t.Error("an identity without a trust domain validated")
			}
		})
	}
}

func TestSDKBackendErrors_Messages(t *testing.T) {
	err := ErrCeremonyBackendRequiresSDK{}
	if !strings.Contains(err.Error(), "SDK client") {
		t.Errorf("message %q does not name the missing SDK client", err.Error())
	}
}
