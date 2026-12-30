//go:build integration

// Copyright (c) 2025 Automate The Things, LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package tenant

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// isolationClassTimeout bounds the whole suite over six protocols.
const isolationClassTimeout = 5 * time.Minute

// TestTenantIsolationClass_CreateRefused_MultiProtocol asks every protocol for
// each isolation class and for a word that names none. The deployment gives no
// class, so each creation is refused with the reason, and nothing is left
// behind: the same name is free for a creation that asks for no class.
func TestTenantIsolationClass_CreateRefused_MultiProtocol(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), isolationClassTimeout)
	defer cancel()

	adapters := []TenantCommands{
		NewCLIAdapter(),
		NewRESTAdapter(),
		NewGRPCAdapter(),
		NewQUICAdapter(),
		NewMCPAdapter(),
		NewUnixAdapter(),
	}
	refusals := []struct {
		class  string
		reason string
	}{
		{"shared-network", "tenant isolation class not available in this deployment: shared-network"},
		{"dedicated-cluster", "tenant isolation class not available in this deployment: dedicated-cluster"},
		{"shared", "invalid tenant isolation class"},
	}

	gate := helpers.NewAdapterGate(t, "tenant-isolation-class", helpers.AdapterNames(adapters)...)
	for _, adapter := range adapters {
		t.Run(adapter.Name(), func(t *testing.T) {
			gate.RequireSetup(t, adapter.Name(), adapter.Setup(ctx))
			t.Cleanup(func() { _ = adapter.Teardown(context.Background()) })

			for _, refusal := range refusals {
				t.Run(refusal.class, func(t *testing.T) {
					name := GenerateTestTenantName("class")
					_, err := adapter.CreateTenant(ctx, CreateTenantOptions{Name: name, IsolationClass: refusal.class})
					require.ErrorContains(t, err, refusal.reason)

					created, err := adapter.CreateTenant(ctx, CreateTenantOptions{Name: name})
					require.NoError(t, err, "the refused creation left the name taken")
					_, err = adapter.DeleteTenant(ctx, DeleteTenantOptions{TenantID: created.Tenant.ID})
					require.NoError(t, err, "delete the tenant")
				})
			}
		})
	}
}
