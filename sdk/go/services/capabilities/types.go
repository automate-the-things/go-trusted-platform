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

package capabilities

// Capability kinds. A newer server may send other kinds; the client returns
// them as they came.
const (
	// KindService marks an entry for a whole service.
	KindService = "service"
	// KindRoute marks an entry for one method and path.
	KindRoute = "route"
)

// Reasons a capability is disabled. A newer server may send other reasons;
// the client returns them as they came.
const (
	// ReasonNotConfigured is a prefix: the name of the service that is not
	// configured follows it.
	ReasonNotConfigured = "not-configured: "
	// ReasonUnimplemented means the backend does not serve the operation.
	ReasonUnimplemented = "unimplemented"
	// ReasonBlockedIntegration means the operation waits on an integration.
	ReasonBlockedIntegration = "blocked: integration"
)

// Capability is one operation the server offers, or declines to.
type Capability struct {
	// Op is a service name for KindService, and "METHOD /path/template" for
	// KindRoute (ANY for a route that accepts every method).
	Op   string `json:"op"`
	Kind string `json:"kind"`
	// Service is the service that owns the operation, empty when none does.
	Service string `json:"service,omitempty"`
	Enabled bool   `json:"enabled"`
	// Reason says why a disabled operation is off.
	Reason string `json:"reason,omitempty"`
}

// CapabilityList is what a server offers, in the order the server lists it.
type CapabilityList struct {
	Capabilities []Capability `json:"capabilities"`
	// Total is the number of entries and Enabled the number of enabled ones,
	// both as the server counted them.
	Total   int `json:"total"`
	Enabled int `json:"enabled"`
}
