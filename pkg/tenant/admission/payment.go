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
	"context"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

const (
	// heldInterval is how often the payment of a held sign-up is asked for.
	heldInterval = 30 * time.Second
	// scheduleInterval is how often the payment of a released tenant is
	// asked for.
	scheduleInterval = time.Hour
	// askTimeout bounds one question, so a provider that does not answer
	// cannot stop the questions for the other tenants.
	askTimeout = 10 * time.Second
)

// PaymentState is what the provider says about a payment.
type PaymentState string

const (
	// PaymentUnpaid is a payment that was never made.
	PaymentUnpaid PaymentState = "unpaid"
	// PaymentPaid is a payment that covers the present time.
	PaymentPaid PaymentState = "paid"
	// PaymentLapsed is a payment that was made and covers the present time
	// no more.
	PaymentLapsed PaymentState = "lapsed"
)

// Payment names what is paid for: one plan of one tenant. It names the plan so
// that a payment for one plan is never read as a payment for another.
type Payment struct {
	TenantID string
	PlanID   string
}

// PaymentProvider is the one way payment reaches the platform. The customer
// pays on the provider's own page; the platform only asks for the state.
type PaymentProvider interface {
	// State returns the state of payment. A provider that cannot tell returns
	// an error, which carries neither its credential nor card data: the error
	// is logged.
	State(ctx context.Context, payment Payment) (PaymentState, error)
}

// SignUp is a tenant that came through sign-up.
type SignUp struct {
	Payment Payment
	// Held is set until the sign-up is released.
	Held bool
}

// ListFunc returns every sign-up whose payment is to be asked for.
type ListFunc func(ctx context.Context) ([]SignUp, error)

// StateFunc acts on the state of a sign-up's payment. When it fails, the
// payment is asked for again within 30 seconds.
type StateFunc func(ctx context.Context, signUp SignUp, state PaymentState) error

// Asker asks the provider for payment states: at once when a customer returns
// from the provider's page (Ask), and for every sign-up while it is held and
// on a schedule after (Run). It is safe for concurrent use.
type Asker struct {
	provider PaymentProvider
	logger   *logging.Logger
}

// NewAsker returns an Asker of provider.
func NewAsker(provider PaymentProvider, logger *logging.Logger) (*Asker, error) {
	if provider == nil {
		return nil, ErrNoPaymentProvider{}
	}
	return &Asker{provider: provider, logger: logger}, nil
}

// Ask asks the provider now. With an error the returned state is empty: a
// provider that fails, does not answer within 10 seconds or answers with an
// unknown value has given no state.
func (a *Asker) Ask(ctx context.Context, payment Payment) (PaymentState, error) {
	if payment.TenantID == "" || payment.PlanID == "" {
		return "", ErrInvalidPayment{TenantID: payment.TenantID, PlanID: payment.PlanID}
	}
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()

	state, err := a.provider.State(ctx, payment)
	if err == nil {
		switch state {
		case PaymentUnpaid, PaymentPaid, PaymentLapsed:
			return state, nil
		}
		err = ErrUnknownPaymentState{State: state}
	}
	return "", ErrPaymentStateUnread{TenantID: payment.TenantID, PlanID: payment.PlanID, Err: err}
}

// Run asks for the payments of the sign-ups list returns until ctx ends: every
// 30 seconds for a held one, every hour for a released one. It gives each
// state to act; an error is logged and never given to act.
func (a *Asker) Run(ctx context.Context, list ListFunc, act StateFunc) {
	ticker := time.NewTicker(heldInterval)
	defer ticker.Stop()

	var asked map[Payment]question
	for ctx.Err() == nil {
		asked = a.round(ctx, list, act, asked)
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

// question is the last time a payment was asked for.
type question struct {
	// settled is when a state was last read and acted on, zero before.
	settled time.Time
	// failing is set while the last try failed, so an outage is one warning
	// for each payment.
	failing bool
}

// round asks for each payment that is due and returns asked brought up to
// date, without the sign-ups that are listed no more.
func (a *Asker) round(ctx context.Context, list ListFunc, act StateFunc, asked map[Payment]question) map[Payment]question {
	signUps, err := list(ctx)
	if err != nil {
		if ctx.Err() == nil {
			a.logger.Warn("Sign-ups not listed, no payment asked for", "error", err)
		}
		return asked
	}

	next := make(map[Payment]question, len(signUps))
	// Someone waits for a held sign-up, so those go first.
	for _, held := range []bool{true, false} {
		for _, signUp := range signUps {
			if signUp.Held != held {
				continue
			}
			last := asked[signUp.Payment]
			if held || time.Since(last.settled) >= scheduleInterval {
				last = a.settle(ctx, signUp, act, last)
			}
			if ctx.Err() != nil {
				return asked // the asker is stopping
			}
			next[signUp.Payment] = last
		}
	}
	return next
}

// settle asks for the payment of signUp and acts on its state. After a failure
// the time of last stands, so the next round tries again.
func (a *Asker) settle(ctx context.Context, signUp SignUp, act StateFunc, last question) question {
	state, err := a.Ask(ctx, signUp.Payment)
	if err == nil {
		err = act(ctx, signUp, state)
	}
	if err == nil {
		return question{settled: time.Now()}
	}
	if ctx.Err() != nil {
		return last
	}
	log := a.logger.Warn
	if last.failing {
		log = a.logger.Debug
	}
	log("Payment of a sign-up not settled",
		"tenant", signUp.Payment.TenantID, "plan", signUp.Payment.PlanID, "error", err)
	last.failing = true
	return last
}
