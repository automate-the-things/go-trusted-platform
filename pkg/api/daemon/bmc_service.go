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

package daemon

import (
	"log/slog"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

// newDaemonBMCService builds the daemon's BMC service. Its client factory
// dispatches on each profile's protocol: a Redfish profile is contacted over
// HTTPS, an IPMI profile over IPMI, and any other protocol is refused with
// bmc.ErrInvalidConfig. profiles and certTrust may be nil (see
// bmc.ServiceParams).
func newDaemonBMCService(profiles bmc.ProfileStore, certTrust bmc.CertTrustTransition, logger *slog.Logger) (*bmc.Service, error) {
	return bmc.NewService(bmc.ServiceParams{
		Factory:   bmc.NewDefaultClientFactory(logger),
		Profiles:  profiles,
		Logger:    logger,
		CertTrust: certTrust,
	})
}
