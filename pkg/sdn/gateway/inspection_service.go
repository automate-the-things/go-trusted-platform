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

package gateway

import (
	"context"
	"errors"
)

// InspectionServiceConfig is the inspection: section, the switch of the
// traffic inspection service on this gateway. Absent or not enabled, the
// gateway starts none of it. Which tenants are inspected, and by what rules,
// is never gateway configuration: it is each tenant's own signed document.
type InspectionServiceConfig struct {
	// Enabled indicates if the inspection service is enabled.
	Enabled bool `yaml:"enabled" json:"enabled" mapstructure:"enabled"`
}

// InspectionBackend is the traffic inspection the section runs. The gateway
// drives its lifecycle and reports its verdicts; it inspects nothing itself.
type InspectionBackend interface {
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
	// Active reports a backend that is inspecting.
	Active() bool
	// Healthy is the backend's own health verdict.
	Healthy() bool
}

// InspectionBackendFactory builds the backend for one start of the section.
type InspectionBackendFactory func() (InspectionBackend, error)

// ErrInspectionBackendMissing reports a factory that returned neither a
// backend nor an error.
var ErrInspectionBackendMissing = errors.New("gateway: inspection: the factory returned no backend")

// buildInspection is the inspection section. It has no default backend: with
// none injected the section is a refused start, never a section that reports
// running and inspects nothing.
func buildInspection(g *Gateway) (backedService, error) {
	factory := g.config.hostRuntime().Inspection
	if factory == nil {
		return nil, &ErrRuntimeMissing{Service: ServiceInspection}
	}
	backend, err := factory()
	if err != nil {
		return nil, &ErrServiceStartFailed{Service: ServiceInspection, Cause: err}
	}
	if backend == nil {
		return nil, &ErrServiceStartFailed{Service: ServiceInspection, Cause: ErrInspectionBackendMissing}
	}
	return backend, nil
}
