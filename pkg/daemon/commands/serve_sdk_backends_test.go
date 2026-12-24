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
	// An absent device: the handler is wired, and sealing fails at open
	// without reaching a TPM the test host may have.
	cases := map[string]bool{"/dev/tpmrm-absent-for-test": true, "/run/swtpm/sock": false, "": false}
	for dev, wired := range cases {
		t.Run(dev, func(t *testing.T) {
			a := &app.App{}
			a.TPMConfig.Device = dev
			b := appbackends.NewLUKSBackend(nil, platformLUKSOptions(a)...)
			_, err := b.EnrollTPM(context.Background(), &daemon.LUKSEnrollTPMRequest{Device: "/dev/null"})
			if got := !errors.Is(err, appbackends.ErrLUKSTPMNotWired); got != wired {
				t.Errorf("device %q: EnrollTPM error = %v, want wired=%v", dev, err, wired)
			}
		})
	}
}
