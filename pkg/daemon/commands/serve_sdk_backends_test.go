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
// backend gets a TPM sealer on the platform's TPM, so `luks enroll-tpm` no
// longer answers "tpm handler not configured", and that an app without a TPM
// leaves it unwired. Since go-xkms v0.49 the sealer drives the platform's
// TrustedPlatformModule, not a device path, so the cases are a TPM or none
// (they were device paths before #2735).
func TestPlatformLUKSOptions_WiresThePlatformTPMHandler(t *testing.T) {
	if opts := platformLUKSOptions(nil); opts != nil {
		t.Errorf("platformLUKSOptions(nil) = %d options, want none", len(opts))
	}
	cases := map[string]struct {
		tpm   xkmssdk.TrustedPlatformModule
		wired bool
	}{
		"platform TPM": {tpm: &refusingTPM{}, wired: true},
		"no TPM":       {tpm: nil, wired: false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			a := &app.App{TPM: tc.tpm}
			b := appbackends.NewLUKSBackend(nil, platformLUKSOptions(a)...)
			_, err := b.EnrollTPM(context.Background(), &daemon.LUKSEnrollTPMRequest{Device: "/dev/null"})
			if got := !errors.Is(err, appbackends.ErrLUKSTPMNotWired); got != tc.wired {
				t.Errorf("%s: EnrollTPM error = %v, want wired=%v", name, err, tc.wired)
			}
		})
	}
}

// refusingTPM is a platform TPM whose sealing operations fail; the methods
// the test never reaches panic through the nil embedded interface.
type refusingTPM struct {
	xkmssdk.TrustedPlatformModule
}

var errRefusingTPM = errors.New("refusing tpm")

func (*refusingTPM) Seal(context.Context, []byte, *xkmssdk.SealOptions) (*xkmssdk.SealedData, error) {
	return nil, errRefusingTPM
}

func (*refusingTPM) Unseal(context.Context, *xkmssdk.SealedData, *xkmssdk.UnsealOptions) ([]byte, error) {
	return nil, errRefusingTPM
}

func (*refusingTPM) PlatformSRKAttributes() (*xkmssdk.KeyAttributes, error) {
	return nil, errRefusingTPM
}

func (*refusingTPM) SSRKAttributes() (*xkmssdk.KeyAttributes, error) {
	return nil, errRefusingTPM
}
