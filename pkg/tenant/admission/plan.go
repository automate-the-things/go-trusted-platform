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
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
)

// Limits is what a plan allows a tenant, in the stack and in the platform.
type Limits struct {
	// EngineQuotas are the stack's numeric limits: -1 is unlimited, and 0
	// takes the stack's own default.
	EngineQuotas iam.EngineQuotas

	// EngineEntitlements are the stack's feature grants.
	EngineEntitlements iam.EngineEntitlements

	// PlatformQuotas are the platform's limits. Only the limits count: the
	// usage counters of the type are not part of a plan.
	PlatformQuotas tenant.TenantQuotas
}

// clone returns the limits without usage counters and without memory shared
// with l.
func (l Limits) clone() Limits {
	c := Limits{
		EngineQuotas:       l.EngineQuotas,
		EngineEntitlements: l.EngineEntitlements,
	}
	c.EngineEntitlements.AllowedIsolationModes = slices.Clone(l.EngineEntitlements.AllowedIsolationModes)
	c.EngineEntitlements.AllowedBarrierModes = slices.Clone(l.EngineEntitlements.AllowedBarrierModes)
	c.PlatformQuotas.Compute.SetLimits(l.PlatformQuotas.Compute)
	c.PlatformQuotas.Network.SetLimits(l.PlatformQuotas.Network)
	c.PlatformQuotas.Storage.SetLimits(l.PlatformQuotas.Storage)
	return c
}

// Plan is one sign-up plan of the deployment.
type Plan struct {
	// Limits is what a tenant of the plan may use.
	Limits Limits

	// GraceTime is the time between a lapse of payment and the suspension of
	// the tenant. Every plan sets one.
	GraceTime time.Duration

	// KeepingTime is the time a suspended tenant is kept before its deletion
	// is requested. Zero is unset: nothing is deleted.
	KeepingTime time.Duration
}

// Catalogue holds the plans of the deployment by plan ID. There is no default
// plan. Read a plan through Plan or Limits, which return copies.
type Catalogue map[string]Plan

// Validate returns an error that names every plan of the catalogue that cannot
// be used. An empty catalogue is valid: the deployment then offers no plan.
func (c Catalogue) Validate() error {
	var errs []error
	for _, planID := range slices.Sorted(maps.Keys(c)) {
		plan := c[planID]
		if planID == "" {
			errs = append(errs, ErrPlanWithoutID{})
		}
		if plan.GraceTime <= 0 {
			errs = append(errs, ErrPlanWithoutGraceTime{PlanID: planID})
		}
		if plan.KeepingTime < 0 {
			errs = append(errs, ErrInvalidKeepingTime{PlanID: planID, KeepingTime: plan.KeepingTime})
		}
	}
	return errors.Join(errs...)
}

// Plan returns a copy of the plan with the given ID, or ErrUnknownPlan.
func (c Catalogue) Plan(planID string) (Plan, error) {
	plan, ok := c[planID]
	if !ok {
		return Plan{}, ErrUnknownPlan{PlanID: planID}
	}
	plan.Limits = plan.Limits.clone()
	return plan, nil
}

// Limits returns a copy of the limits of the plan with the given ID, or
// ErrUnknownPlan.
func (c Catalogue) Limits(planID string) (Limits, error) {
	plan, err := c.Plan(planID)
	return plan.Limits, err
}
