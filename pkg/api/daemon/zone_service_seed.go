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
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
)

// zoneServiceEnvironment returns the sdn.environment that numbers the zone
// service's zones on every transport. It is nil when SDN is absent or
// disabled; the zone service then serves the built-in zones without
// numbering. The configuration file declares no zone.
func zoneServiceEnvironment(a *app.App) *netplan.Environment {
	if a == nil || a.SDNConfig == nil || !a.SDNConfig.Enabled {
		return nil
	}
	return a.SDNConfig.Environment
}
