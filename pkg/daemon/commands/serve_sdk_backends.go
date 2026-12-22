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
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	appbackends "github.com/jeremyhahn/go-trusted-platform/pkg/app/backends"
)

// platformSDKBackendSources returns the SDK backend sources for the running
// platform, or none when there is no platform, which
// appbackends.WireSDKBackends then refuses.
func platformSDKBackendSources(a *app.App) appbackends.SDKBackendSources {
	if a == nil {
		return appbackends.SDKBackendSources{}
	}
	src := appbackends.PlatformSDKBackendSources(a.QuicBaaSSDKClient(), a.CA, appbackends.PlatformAdminIdentity(a))
	src.Cluster = appbackends.PlatformClusterBackend(a)
	src.LUKSOptions = append(src.LUKSOptions, platformLUKSOptions(a)...)
	return src
}

// platformLUKSOptions hands the LUKS backend the TPM sealing handler on the
// platform's TPM (unattended unlock enrolment) and the staged
// kernel/UKI upgrade built from the `luks` section. An unreadable release signer is logged and
// leaves the staged upgrade off, so no staged image can be accepted.
func platformLUKSOptions(a *app.App) []appbackends.LUKSBackendOption {
	if a == nil {
		return nil
	}
	// The platform TPM (nil when platformd runs without one) is the go-xkms
	// sealer the LUKS handler seals under; a nil TPM leaves the handler
	// unwired, so enroll-tpm answers ErrLUKSTPMNotWired.
	opts := []appbackends.LUKSBackendOption{appbackends.WithPlatformLUKSTPMHandler(a.TPM)}
	up, err := appbackends.NewStagedUpgradeFromConfig(a.LUKSConfig, a.Logger)
	if err != nil {
		if a.Logger != nil {
			a.Logger.Errorf("luks: staged upgrade disabled: %v", err)
		}
		return opts
	}
	if up == nil {
		return opts
	}
	return append(opts, appbackends.WithLUKSStagedUpgrade(up))
}
