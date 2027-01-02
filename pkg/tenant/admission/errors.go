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

// Package admission decides which sign-ups become tenants of the platform. It
// holds the sign-up plans and what each allows a tenant, and what a payment
// changes for them.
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

// ErrNoPaymentProvider is returned when an Asker is built without a provider.
type ErrNoPaymentProvider struct{}

func (e ErrNoPaymentProvider) Error() string {
	return "admission: no payment provider"
}

// ErrInvalidPayment is returned for a payment that does not name both its
// tenant and its plan. The provider is not asked for it.
type ErrInvalidPayment struct {
	TenantID string
	PlanID   string
}

func (e ErrInvalidPayment) Error() string {
	return fmt.Sprintf("admission: payment names no tenant or no plan: tenant=%q, plan=%q", e.TenantID, e.PlanID)
}

// ErrPaymentStateUnread is returned when the provider gave no usable answer.
// The state of the payment is then not known: it is neither paid nor lapsed.
type ErrPaymentStateUnread struct {
	TenantID string
	PlanID   string
	Err      error
}

func (e ErrPaymentStateUnread) Error() string {
	return fmt.Sprintf("admission: payment state not read: tenant=%s, plan=%s: %v", e.TenantID, e.PlanID, e.Err)
}

func (e ErrPaymentStateUnread) Unwrap() error {
	return e.Err
}

// ErrUnknownPaymentState is the cause of an ErrPaymentStateUnread when the
// provider answered with a value that is no PaymentState.
type ErrUnknownPaymentState struct {
	State PaymentState
}

func (e ErrUnknownPaymentState) Error() string {
	return fmt.Sprintf("admission: unknown payment state %q", string(e.State))
}
