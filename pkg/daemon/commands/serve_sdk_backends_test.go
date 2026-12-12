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

package commands

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2/transport"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	appbackends "github.com/jeremyhahn/go-trusted-platform/pkg/app/backends"
)

// TestPlatformSDKBackendSources_WithoutStorage verifies an app whose storage
// is not the QuicBaaS SDK yields no client, which the wiring then refuses.
func TestPlatformSDKBackendSources_WithoutStorage(t *testing.T) {
	for name, a := range map[string]*app.App{"nil app": nil, "no storage": {}} {
		t.Run(name, func(t *testing.T) {
			src := platformSDKBackendSources(a)
			if src.SDK != nil || src.Admin != nil || src.Cluster != nil {
				t.Errorf("sources = %+v, want none", src)
			}
		})
	}
}

func TestServeStartup_WrapsSDKBackendError(t *testing.T) {
	err := ErrServeStartup{Phase: "SDK backends", Cause: appbackends.ErrCeremonyBackendRequiresSDK{}}
	if !strings.Contains(err.Error(), "SDK backends: ceremony") {
		t.Errorf("message %q does not name the phase and the cause", err.Error())
	}
}

// TestPlatformLUKSOptions_WiresThePlatformTPMHandler verifies platformd's LUKS
// backend gets a TPM sealer on the platform's resolved TPM device, so
// `luks enroll-tpm` no longer answers "tpm handler not configured", and that
// a platform TPM that is not a device leaves it unwired.
func TestPlatformLUKSOptions_WiresThePlatformTPMHandler(t *testing.T) {
	if opts := platformLUKSOptions(nil); opts != nil {
		t.Errorf("platformLUKSOptions(nil) = %d options, want none", len(opts))
	}
	t.Run("platform TPM present", func(t *testing.T) {
		// The handler is wired on the platform TPM: EnrollTPM reaches it,
		// and the TPM's own refusal surfaces, not a missing transport.
		tpm := &refusingSealTPM{}
		a := &app.App{TPM: tpm}
		b := appbackends.NewLUKSBackend(nil, platformLUKSOptions(a)...)
		_, err := b.EnrollTPM(context.Background(), &daemon.LUKSEnrollTPMRequest{Device: "/dev/null"})
		if !errors.Is(err, errSealRefused) {
			t.Errorf("EnrollTPM error = %v, want the platform TPM's errSealRefused", err)
		}
		if errors.Is(err, appbackends.ErrLUKSTPMNoTransport) || errors.Is(err, appbackends.ErrLUKSTPMNotWired) {
			t.Errorf("EnrollTPM error = %v, want the TPM's refusal, not an unwired handler", err)
		}
		if tpm.reached == 0 {
			t.Error("EnrollTPM never reached the platform TPM")
		}
	})
	t.Run("platform TPM absent", func(t *testing.T) {
		b := appbackends.NewLUKSBackend(nil, platformLUKSOptions(&app.App{})...)
		_, err := b.EnrollTPM(context.Background(), &daemon.LUKSEnrollTPMRequest{Device: "/dev/null"})
		if !errors.Is(err, appbackends.ErrLUKSTPMNotWired) {
			t.Errorf("EnrollTPM error = %v, want ErrLUKSTPMNotWired", err)
		}
	})
}

var errSealRefused = errors.New("platform tpm refused to seal")

// refusingSealTPM is a platform TPM whose sealing operations all answer
// errSealRefused. The embedded interface is nil: any other call panics, so
// the test also proves the LUKS sealer uses only the sealing surface.
type refusingSealTPM struct {
	xkmssdk.TrustedPlatformModule
	reached int
}

func (f *refusingSealTPM) refuse() error {
	f.reached++
	return errSealRefused
}

func (f *refusingSealTPM) Seal(context.Context, []byte, *xkmssdk.SealOptions) (*xkmssdk.SealedData, error) {
	return nil, f.refuse()
}

func (f *refusingSealTPM) Unseal(context.Context, *xkmssdk.SealedData, *xkmssdk.UnsealOptions) ([]byte, error) {
	return nil, f.refuse()
}

func (f *refusingSealTPM) PlatformSRKAttributes() (*xkmssdk.KeyAttributes, error) {
	return nil, f.refuse()
}

func (f *refusingSealTPM) SSRKAttributes() (*xkmssdk.KeyAttributes, error) {
	return nil, f.refuse()
}

func (f *refusingSealTPM) Transport() transport.TPM { return nil }
