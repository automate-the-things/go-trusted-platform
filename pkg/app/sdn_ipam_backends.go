//go:build !platform_p2p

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

package app

import (
	"context"
	"fmt"
	"log/slog"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
)

func init() {
	// memory: in-process bitmap-based allocator; default when backend is empty.
	ipamBackendFactory["memory"] = func(ctx context.Context, app *App) (ipam.Allocator, error) {
		return backends.NewMemoryBackend(
			ipam.WithLogger(app.Logger.Slog()),
		), nil
	}

	// quicbaas: strongly-consistent Raft-backed allocator via QuicBaaS KV.
	// Requires the platform QuicBaaS SDK client to be configured and started.
	ipamBackendFactory["quicbaas"] = func(ctx context.Context, app *App) (ipam.Allocator, error) {
		sdk := app.QuicBaaSSDKClient()
		if sdk == nil {
			return nil, sdn.ErrIPAMBackendUnconfigured{Backend: "quicbaas"}
		}
		return newQuicBaaSIPAMBackend(ctx, sdk, app.Logger.Slog())
	}
}

// newQuicBaaSIPAMBackend builds the quicbaas IPAM backend on the SDK's qrdb
// data store: pools and allocations are entities whose Name, CIDR, PoolID
// and Address indexes the store keeps (#2418). The legacy raw records are
// migrated once, before the backend serves requests; the raw KV adapter is
// kept only for that migration and for the readiness check.
func newQuicBaaSIPAMBackend(ctx context.Context, sdk quicbaassdk.Client, logger *slog.Logger) (ipam.Allocator, error) {
	store, err := sdk.DataStore()
	if err != nil {
		return nil, fmt.Errorf("ipam quicbaas: data store: %w", err)
	}
	backend, err := backends.NewQuicBaaSBackend(
		&sdkIPAMClient{sdk: sdk},
		&backends.QuicBaaSBackendConfig{Logger: logger, Store: store},
	)
	if err != nil {
		return nil, err
	}
	if err := backend.MigrateLegacy(ctx); err != nil {
		return nil, fmt.Errorf("ipam quicbaas: legacy migration: %w", err)
	}
	return backend, nil
}
