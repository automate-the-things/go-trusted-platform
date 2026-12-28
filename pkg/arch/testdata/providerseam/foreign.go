// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

// Package providerseam is test data for the provider seam guard
// (providerseam_test.go). Its client names platform packages in its exported
// signatures, which an SDK client must not do. It is parsed, never built.
package providerseam

import (
	"context"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn"
	quota "github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
)

// Client breaks the seam in four places.
type Client struct {
	// Network is a field of a platform type.
	Network *sdn.Network

	hidden *sdn.Hidden
}

// Create takes a platform type.
func (c *Client) Create(ctx context.Context, spec *sdn.Spec) error { return nil }

// List returns a platform type inside a map.
func (c *Client) List(ctx context.Context) (map[string][]sdn.Port, error) { return nil, nil }

// Limit names a platform type through an import alias.
func (c *Client) Limit(ctx context.Context, limits quota.Quotas) error { return nil }

// apply is not exported, so its platform type is no problem.
func (c *Client) apply(hidden sdn.Hidden) { c.hidden = &hidden }
