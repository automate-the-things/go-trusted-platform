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

package admission

import (
	"testing"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
)

// smallLimits returns limits that differ from largeLimits in every field the
// tests compare. Each call builds a new value.
func smallLimits() Limits {
	return Limits{
		EngineQuotas: iam.EngineQuotas{MaxDatabases: 1, MaxKeys: 1000, MaxUsers: 5},
		EngineEntitlements: iam.EngineEntitlements{
			AllowedIsolationModes: []string{"prefix"},
			AllowedBarrierModes:   []string{"none"},
		},
		PlatformQuotas: tenant.TenantQuotas{
			Compute: tenant.ComputeQuota{MaxVMs: 1, MaxContainers: 2, MaxVCPUs: 3, MaxMemoryMB: 4, MaxDiskGB: 5},
			Network: tenant.NetworkQuota{MaxBridges: 6, MaxPorts: 7, MaxBandwidthMbps: 8},
			Storage: tenant.StorageQuota{MaxVolumesGB: 9, MaxSnapshots: 10},
		},
	}
}

func largeLimits() Limits {
	return Limits{
		EngineQuotas: iam.EngineQuotas{MaxDatabases: 50, MaxKeys: -1, MaxUsers: 500, SystemBarrierQuota: -1},
		EngineEntitlements: iam.EngineEntitlements{
			AllowedIsolationModes: []string{"prefix", "barrier", "raft"},
			AllowDedicatedRaft:    true,
			AllowVolumeStorage:    true,
			AllowedBarrierModes:   []string{"none", "tpm2"},
		},
		PlatformQuotas: tenant.TenantQuotas{
			Compute: tenant.ComputeQuota{MaxVMs: 100, MaxContainers: 200, MaxVCPUs: 300, MaxMemoryMB: 400, MaxDiskGB: 500},
			Network: tenant.NetworkQuota{MaxBridges: 600, MaxPorts: 700, MaxBandwidthMbps: 800},
			Storage: tenant.StorageQuota{MaxVolumesGB: 900, MaxSnapshots: 1000},
		},
	}
}

func testCatalogue() Catalogue {
	return Catalogue{
		"small": {Limits: smallLimits(), GraceTime: 7 * 24 * time.Hour},
		"large": {Limits: largeLimits(), GraceTime: 14 * 24 * time.Hour, KeepingTime: 90 * 24 * time.Hour},
	}
}

func TestCatalogue_Limits_KnownPlan(t *testing.T) {
	catalogue := testCatalogue()
	require.NoError(t, catalogue.Validate())

	for planID, want := range map[string]Limits{"small": smallLimits(), "large": largeLimits()} {
		t.Run(planID, func(t *testing.T) {
			got, err := catalogue.Limits(planID)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}

	t.Run("a value handed out shares no memory with the catalogue", func(t *testing.T) {
		limits, err := catalogue.Limits("large")
		require.NoError(t, err)
		limits.EngineQuotas.MaxDatabases = 999
		limits.EngineEntitlements.AllowedIsolationModes[0] = "changed"
		limits.PlatformQuotas.Compute.MaxVMs = 999

		plan, err := catalogue.Plan("large")
		require.NoError(t, err)
		plan.Limits.EngineEntitlements.AllowedBarrierModes[0] = "changed"

		assert.Equal(t, testCatalogue(), catalogue)
	})

	t.Run("usage counters are not limits", func(t *testing.T) {
		plan := Plan{Limits: smallLimits(), GraceTime: time.Hour}
		plan.Limits.PlatformQuotas.Compute.UsedVMs = 1
		plan.Limits.PlatformQuotas.Network.UsedPorts = 1
		plan.Limits.PlatformQuotas.Storage.UsedSnapshots = 1

		got, err := Catalogue{"small": plan}.Limits("small")
		require.NoError(t, err)
		assert.Equal(t, smallLimits(), got)
	})
}

func TestCatalogue_Limits_UnknownPlanRefused(t *testing.T) {
	tests := []struct {
		name      string
		catalogue Catalogue
		planID    string
	}{
		{"not in the catalogue", testCatalogue(), "medium"},
		{"no plan named", testCatalogue(), ""},
		{"other letter case", testCatalogue(), "Small"},
		{"only one plan to choose", Catalogue{"small": {Limits: smallLimits(), GraceTime: time.Hour}}, "large"},
		{"empty catalogue", Catalogue{}, "small"},
		{"nil catalogue", nil, "small"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			limits, err := tt.catalogue.Limits(tt.planID)
			assert.Equal(t, ErrUnknownPlan{PlanID: tt.planID}, err)
			assert.Zero(t, limits)
			assert.ErrorContains(t, err, "unknown plan")

			plan, err := tt.catalogue.Plan(tt.planID)
			assert.Equal(t, ErrUnknownPlan{PlanID: tt.planID}, err)
			assert.Zero(t, plan)
		})
	}
}

func TestCatalogue_Validate_GraceTimeRequired(t *testing.T) {
	for name, graceTime := range map[string]time.Duration{"unset": 0, "negative": -time.Hour} {
		t.Run(name, func(t *testing.T) {
			catalogue := testCatalogue()
			catalogue["free"] = Plan{Limits: smallLimits(), GraceTime: graceTime}

			err := catalogue.Validate()
			var missing ErrPlanWithoutGraceTime
			require.ErrorAs(t, err, &missing)
			assert.Equal(t, "free", missing.PlanID)
			assert.ErrorContains(t, err, `"free"`)
		})
	}

	t.Run("every refused plan is named", func(t *testing.T) {
		err := Catalogue{"b": {}, "a": {}}.Validate()
		assert.ErrorIs(t, err, ErrPlanWithoutGraceTime{PlanID: "a"})
		assert.ErrorIs(t, err, ErrPlanWithoutGraceTime{PlanID: "b"})
	})

	t.Run("a catalogue that sells nothing is valid", func(t *testing.T) {
		assert.NoError(t, Catalogue(nil).Validate())
	})
}

func TestCatalogue_Validate_KeepingTimeOptional(t *testing.T) {
	catalogue := testCatalogue()
	require.NoError(t, catalogue.Validate())

	small, err := catalogue.Plan("small")
	require.NoError(t, err)
	assert.Equal(t, 7*24*time.Hour, small.GraceTime)
	assert.Zero(t, small.KeepingTime)

	large, err := catalogue.Plan("large")
	require.NoError(t, err)
	assert.Equal(t, 14*24*time.Hour, large.GraceTime)
	assert.Equal(t, 90*24*time.Hour, large.KeepingTime)

	negative := Catalogue{"small": {GraceTime: time.Hour, KeepingTime: -time.Hour}}
	err = negative.Validate()
	assert.ErrorIs(t, err, ErrInvalidKeepingTime{PlanID: "small", KeepingTime: -time.Hour})
	assert.ErrorContains(t, err, "-1h0m0s")
}

func TestCatalogue_Validate_PlanIDRequired(t *testing.T) {
	err := Catalogue{"": {GraceTime: time.Hour}}.Validate()
	assert.ErrorIs(t, err, ErrPlanWithoutID{})
	assert.ErrorContains(t, err, "without an ID")
}
