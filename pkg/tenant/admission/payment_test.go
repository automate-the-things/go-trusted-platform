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
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

var (
	errProviderDown = errors.New("provider down")

	heldPayment     = Payment{TenantID: "tenant-held", PlanID: "small"}
	releasedPayment = Payment{TenantID: "tenant-released", PlanID: "large"}
)

// paymentWorld is a provider, the sign-ups it is asked for and what was done
// with its answers.
type paymentWorld struct {
	mu      sync.Mutex
	states  map[Payment]PaymentState
	errs    map[Payment]error
	hang    map[Payment]bool
	signUps []SignUp
	listErr error
	actErr  error
	asked   []Payment
	acted   map[Payment][]PaymentState
}

func newPaymentWorld(signUps ...SignUp) *paymentWorld {
	w := &paymentWorld{
		states:  map[Payment]PaymentState{},
		errs:    map[Payment]error{},
		hang:    map[Payment]bool{},
		signUps: signUps,
		acted:   map[Payment][]PaymentState{},
	}
	for _, signUp := range signUps {
		w.states[signUp.Payment] = PaymentPaid
	}
	return w
}

func (w *paymentWorld) State(ctx context.Context, payment Payment) (PaymentState, error) {
	w.mu.Lock()
	w.asked = append(w.asked, payment)
	state, err, hang := w.states[payment], w.errs[payment], w.hang[payment]
	w.mu.Unlock()
	if hang {
		<-ctx.Done()
		return "", ctx.Err()
	}
	return state, err
}

func (w *paymentWorld) list(context.Context) ([]SignUp, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.signUps), w.listErr
}

func (w *paymentWorld) act(_ context.Context, signUp SignUp, state PaymentState) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.actErr != nil {
		return w.actErr
	}
	w.acted[signUp.Payment] = append(w.acted[signUp.Payment], state)
	return nil
}

func (w *paymentWorld) change(f func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f()
}

// count is how often the provider was asked for payment.
func (w *paymentWorld) count(payment Payment) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, p := range w.asked {
		if p == payment {
			n++
		}
	}
	return n
}

// actedOn is every state of payment that was acted on, in order.
func (w *paymentWorld) actedOn(payment Payment) []PaymentState {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.acted[payment])
}

func (w *paymentWorld) asker(t *testing.T) *Asker {
	t.Helper()
	asker, err := NewAsker(w, logging.DefaultLogger())
	require.NoError(t, err)
	return asker
}

// run starts Run and stops it with the test.
func (w *paymentWorld) run(t *testing.T) *Asker {
	t.Helper()
	asker := w.asker(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		asker.Run(ctx, w.list, w.act)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	synctest.Wait()
	return asker
}

// pass lets d go by and everything due in it finish.
func pass(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func TestAsker_OnReturnWhileHeldAndOnSchedule(t *testing.T) {
	t.Run("on return the provider is asked at once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := newPaymentWorld(SignUp{Payment: heldPayment, Held: true})
			w.states[heldPayment] = PaymentUnpaid
			asker := w.run(t)
			require.Equal(t, 1, w.count(heldPayment))

			pass(time.Second)
			w.change(func() { w.states[heldPayment] = PaymentPaid })
			state, err := asker.Ask(t.Context(), heldPayment)
			require.NoError(t, err)
			assert.Equal(t, PaymentPaid, state)
			assert.Equal(t, 2, w.count(heldPayment))
		})
	})

	t.Run("a held sign-up is asked for every 30 seconds", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := newPaymentWorld(SignUp{Payment: heldPayment, Held: true})
			w.states[heldPayment] = PaymentUnpaid
			w.run(t)

			pass(29 * time.Second)
			assert.Equal(t, 1, w.count(heldPayment))
			w.change(func() { w.states[heldPayment] = PaymentPaid })
			pass(time.Second)
			assert.Equal(t, []PaymentState{PaymentUnpaid, PaymentPaid}, w.actedOn(heldPayment))
		})
	})

	t.Run("a released tenant is asked for every hour", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := newPaymentWorld(SignUp{Payment: heldPayment, Held: true})
			w.run(t)
			w.change(func() { w.signUps[0].Held = false })

			pass(time.Hour - time.Second)
			assert.Equal(t, 1, w.count(heldPayment))
			w.change(func() { w.states[heldPayment] = PaymentLapsed })
			pass(time.Second)
			assert.Equal(t, []PaymentState{PaymentPaid, PaymentLapsed}, w.actedOn(heldPayment))
		})
	})

	t.Run("held sign-ups go first and a new one is seen", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := newPaymentWorld(SignUp{Payment: releasedPayment}, SignUp{Payment: heldPayment, Held: true})
			w.run(t)
			assert.Equal(t, []Payment{heldPayment, releasedPayment}, w.asked)

			added := Payment{TenantID: "tenant-new", PlanID: "small"}
			w.change(func() { w.signUps = append(w.signUps, SignUp{Payment: added}) })
			pass(heldInterval)
			assert.Equal(t, 1, w.count(added))
			assert.Equal(t, 1, w.count(releasedPayment))
		})
	})

	t.Run("it stops with its context", func(t *testing.T) {
		w := newPaymentWorld(SignUp{Payment: heldPayment, Held: true})
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		w.asker(t).Run(ctx, w.list, w.act)
		assert.Empty(t, w.asked)
	})
}

func TestAsker_ErrorIsNoState(t *testing.T) {
	t.Run("a provider error drops the state that came with it", func(t *testing.T) {
		w := newPaymentWorld(SignUp{Payment: heldPayment})
		w.errs[heldPayment] = errProviderDown

		state, err := w.asker(t).Ask(t.Context(), heldPayment)
		assert.Empty(t, state)
		require.ErrorIs(t, err, errProviderDown)
		var unread ErrPaymentStateUnread
		require.ErrorAs(t, err, &unread)
		assert.Equal(t, heldPayment, Payment{TenantID: unread.TenantID, PlanID: unread.PlanID})
	})

	t.Run("an unknown state is an error", func(t *testing.T) {
		for _, unknown := range []PaymentState{"", "PAID", "refunded"} {
			w := newPaymentWorld()
			w.states[heldPayment] = unknown

			state, err := w.asker(t).Ask(t.Context(), heldPayment)
			assert.Empty(t, state)
			require.ErrorIs(t, err, ErrUnknownPaymentState{State: unknown})
			assert.ErrorContains(t, err, "unknown payment state")
		}
	})

	t.Run("a provider that does not answer is an error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := newPaymentWorld()
			w.hang[heldPayment] = true
			start := time.Now()

			state, err := w.asker(t).Ask(t.Context(), heldPayment)
			assert.Empty(t, state)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Equal(t, askTimeout, time.Since(start))
		})
	})

	t.Run("a payment without tenant or plan is not asked for", func(t *testing.T) {
		for _, payment := range []Payment{{}, {TenantID: "tenant"}, {PlanID: "small"}} {
			w := newPaymentWorld(SignUp{Payment: payment})

			state, err := w.asker(t).Ask(t.Context(), payment)
			assert.Empty(t, state)
			require.ErrorIs(t, err, ErrInvalidPayment(payment))
			assert.ErrorContains(t, err, "no tenant or no plan")
			assert.Empty(t, w.asked)
		}
	})

	t.Run("no provider is refused", func(t *testing.T) {
		asker, err := NewAsker(nil, logging.DefaultLogger())
		assert.Nil(t, asker)
		require.ErrorIs(t, err, ErrNoPaymentProvider{})
		assert.EqualError(t, err, "admission: no payment provider")
	})

	t.Run("Run acts on no error, serves the others and tries again", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := newPaymentWorld(SignUp{Payment: heldPayment, Held: true}, SignUp{Payment: releasedPayment})
			w.hang[heldPayment] = true
			w.errs[releasedPayment] = errProviderDown
			other := Payment{TenantID: "tenant-other", PlanID: "small"}
			w.signUps = append(w.signUps, SignUp{Payment: other})
			w.states[other] = PaymentPaid
			w.run(t)

			pass(askTimeout)
			assert.Empty(t, w.actedOn(heldPayment))
			assert.Empty(t, w.actedOn(releasedPayment))
			assert.Equal(t, []PaymentState{PaymentPaid}, w.actedOn(other))

			w.change(func() { w.hang[heldPayment], w.errs[releasedPayment] = false, nil })
			pass(heldInterval)
			assert.Equal(t, []PaymentState{PaymentPaid}, w.actedOn(heldPayment))
			assert.Equal(t, []PaymentState{PaymentPaid}, w.actedOn(releasedPayment))
		})
	})

	t.Run("a state that was not acted on is asked for again", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := newPaymentWorld(SignUp{Payment: releasedPayment})
			w.actErr = errors.New("store down")
			w.run(t)
			pass(heldInterval)
			assert.Equal(t, 2, w.count(releasedPayment))

			w.change(func() { w.actErr = nil })
			pass(heldInterval)
			assert.Equal(t, []PaymentState{PaymentPaid}, w.actedOn(releasedPayment))
			pass(heldInterval)
			assert.Equal(t, 3, w.count(releasedPayment))
		})
	})

	t.Run("a failed list asks for nothing and keeps the schedule", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := newPaymentWorld(SignUp{Payment: releasedPayment})
			w.run(t)
			w.change(func() { w.listErr = errors.New("store down") })
			pass(heldInterval)
			w.change(func() { w.listErr = nil })
			pass(heldInterval)
			assert.Equal(t, 1, w.count(releasedPayment))
		})
	})

	t.Run("an outage is one warning until the payment is settled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := newPaymentWorld(SignUp{Payment: heldPayment, Held: true})
			w.errs[heldPayment] = errProviderDown
			var log bytes.Buffer
			asker, err := NewAsker(w, logging.NewLogger(slog.LevelWarn, &log))
			require.NoError(t, err)

			asked := asker.round(t.Context(), w.list, w.act, nil)
			asked = asker.round(t.Context(), w.list, w.act, asked)
			assert.Equal(t, 1, strings.Count(log.String(), "Payment of a sign-up not settled"))
			assert.Contains(t, log.String(), errProviderDown.Error())

			w.errs[heldPayment] = nil
			asked = asker.round(t.Context(), w.list, w.act, asked)
			w.errs[heldPayment] = errProviderDown
			asker.round(t.Context(), w.list, w.act, asked)
			assert.Equal(t, 2, strings.Count(log.String(), "Payment of a sign-up not settled"))
		})
	})

	t.Run("a question cut short by the stop is not acted on", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := newPaymentWorld(SignUp{Payment: heldPayment, Held: true}, SignUp{Payment: releasedPayment})
			w.hang[heldPayment] = true
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() {
				defer close(done)
				w.asker(t).Run(ctx, w.list, w.act)
			}()
			synctest.Wait()
			cancel()
			<-done
			assert.Empty(t, w.acted)
			assert.Equal(t, []Payment{heldPayment}, w.asked)
		})
	})
}
