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

package platform

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport"
)

// capabilitiesPath is the REST endpoint that lists what a server offers.
const capabilitiesPath = "/api/v1/capabilities"

// Kinds of Capability.
const (
	// CapabilityKindService is an entry for a whole service.
	CapabilityKindService = "service"
	// CapabilityKindRoute is an entry for one operation.
	CapabilityKindRoute = "route"
)

// ErrNoCapabilitiesList is returned when the server answers a capabilities
// request without a list. An empty list is an answer; a missing one is not.
var ErrNoCapabilitiesList = errors.New("the server returned no capabilities list")

// Capability is one entry of the list a server serves at
// GET /api/v1/capabilities: a service or an operation it offers, or
// declines to.
type Capability struct {
	// Op is the service name for CapabilityKindService, and
	// "METHOD /path/template" for CapabilityKindRoute.
	Op string `json:"op"`
	// Kind is CapabilityKindService or CapabilityKindRoute.
	Kind string `json:"kind"`
	// Service is the service the entry belongs to; empty when the server
	// names none.
	Service string `json:"service,omitempty"`
	// Enabled reports whether the server serves the entry.
	Enabled bool `json:"enabled"`
	// Reason says why the entry is not enabled; empty when it is.
	Reason string `json:"reason,omitempty"`
}

// ErrCapabilitiesUnsupported is returned by Client.Capabilities on a
// transport that does not carry the list. The server serves it over REST
// only.
type ErrCapabilitiesUnsupported struct {
	Protocol Protocol
}

// Error implements the error interface.
func (e ErrCapabilitiesUnsupported) Error() string {
	return fmt.Sprintf("%s transport does not carry the capabilities list: the server serves it over REST only", e.Protocol)
}

// Capabilities implements Client.
func (c *platformClient) Capabilities(ctx context.Context) ([]Capability, error) {
	if !c.IsConnected() {
		return nil, ErrNotConnected
	}
	rest, ok := c.adapter.(transport.RESTRequester)
	if !ok {
		return nil, ErrCapabilitiesUnsupported{Protocol: c.protocol}
	}
	var answer struct {
		Capabilities []Capability `json:"capabilities"`
	}
	if err := rest.DoRequest(ctx, http.MethodGet, capabilitiesPath, nil, &answer); err != nil {
		return nil, fmt.Errorf("read the server's capabilities: %w", err)
	}
	if answer.Capabilities == nil {
		return nil, ErrNoCapabilitiesList
	}
	return answer.Capabilities, nil
}
