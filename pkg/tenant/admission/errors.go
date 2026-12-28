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

// Package admission holds the sign-up plans of the platform and what each plan
// allows a tenant.
package admission

import (
	"fmt"
	"time"
)

// ErrUnknownPlan is returned when a plan ID names no plan of the catalogue.
type ErrUnknownPlan struct {
	PlanID string
}

func (e ErrUnknownPlan) Error() string {
	return fmt.Sprintf("unknown plan: %q", e.PlanID)
}

// ErrPlanWithoutID is returned when a catalogue holds a plan under an empty ID.
type ErrPlanWithoutID struct{}

func (e ErrPlanWithoutID) Error() string {
	return "plan without an ID"
}

// ErrPlanWithoutGraceTime is returned when a plan sets no grace time above zero.
type ErrPlanWithoutGraceTime struct {
	PlanID string
}

func (e ErrPlanWithoutGraceTime) Error() string {
	return fmt.Sprintf("plan without a grace time: %q", e.PlanID)
}

// ErrInvalidKeepingTime is returned when a plan sets a keeping time below zero.
type ErrInvalidKeepingTime struct {
	PlanID      string
	KeepingTime time.Duration
}

func (e ErrInvalidKeepingTime) Error() string {
	return fmt.Sprintf("invalid keeping time of plan %q: %s", e.PlanID, e.KeepingTime)
}
