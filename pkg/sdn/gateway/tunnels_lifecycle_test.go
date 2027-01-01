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

package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/tunnel"
)

// sessionOwner is a route owner whose sessions the test opens. It accepts
// every route.
type sessionOwner struct {
	mu      sync.Mutex
	session uint64
	changed chan struct{}
	calls   int
	endErr  error
}

func newSessionOwner() *sessionOwner {
	return &sessionOwner{session: 1, changed: make(chan struct{})}
}

// restart opens a new session, as a route owner that was replaced does.
func (o *sessionOwner) restart() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.session++
	close(o.changed)
	o.changed = make(chan struct{})
}

func (o *sessionOwner) call(err error) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.calls++
	return err
}

func (o *sessionOwner) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.calls
}

func (o *sessionOwner) WaitSession(ctx context.Context, after uint64) (uint64, error) {
	for {
		o.mu.Lock()
		session, changed := o.session, o.changed
		o.mu.Unlock()
		if session > after {
			return session, nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-changed:
		}
	}
}

func (o *sessionOwner) Register(context.Context) error { return o.call(nil) }

func (o *sessionOwner) SyncRoutes(context.Context, int, []rib.Route, []rib.Rule) ([]rib.RouteStatus, error) {
	return nil, o.call(nil)
}

func (o *sessionOwner) AddRoutes(context.Context, []rib.Route, []rib.Rule) ([]rib.RouteStatus, error) {
	return nil, o.call(nil)
}

func (o *sessionOwner) WithdrawRoutes(context.Context, []rib.RouteKey, []rib.Rule) error {
	return o.call(nil)
}

func (o *sessionOwner) EndOfSync(context.Context) error { return o.call(o.endErr) }

// A failed start drops the backend. No goroutine of its uplinks is left, so a
// route owner that comes back later gets nothing from it. The bubble fails the
// test when one of its goroutines is still there at the end.
func TestTunnelsBackend_FailedStartLeavesNoFollower(t *testing.T) {
	refused := errors.New("refused")
	tests := []struct {
		name             string
		endErr, sweepErr error
	}{
		{name: "the end of the synchronization", endErr: refused},
		{name: "the sweep", sweepErr: refused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				owner := newSessionOwner()
				owner.endErr = tt.endErr
				backend := &tunnelsBackend{
					manager: &fakeTunnelManager{sweepErr: tt.sweepErr},
					uplinks: tunnel.NewUplinkManagerWithRoutes(slog.New(slog.DiscardHandler), owner),
					configs: []tunnel.TunnelConfig{{Name: "gre1"}},
					uplinkConfigs: []tunnel.UplinkConfig{{
						Name: "isp-a", Interface: "lo", Table: 101, GatewayV4: "192.0.2.1", Addresses: []string{"192.0.2.4/29"},
					}},
					logger: slog.New(slog.DiscardHandler),
				}
				require.ErrorIs(t, backend.Start(t.Context()), refused)

				sent := owner.count()
				owner.restart()
				time.Sleep(time.Minute)
				assert.Equal(t, sent, owner.count(), "calls after the failed start")
			})
		})
	}
}

// slowTunnels and slowUplinks need a route owner that is away: every call
// waits until its context ends and fails with an error of its own.
type slowTunnels struct{ fakeTunnelManager }

func (*slowTunnels) RemoveTunnel(ctx context.Context, name string) error {
	<-ctx.Done()
	return fmt.Errorf("remove %s: %w", name, ctx.Err())
}

func (*slowTunnels) Close(ctx context.Context) error {
	<-ctx.Done()
	return fmt.Errorf("close the tunnels: %w", ctx.Err())
}

type slowUplinks struct{ fakeUplinkManager }

func (*slowUplinks) Close(ctx context.Context) error {
	<-ctx.Done()
	return fmt.Errorf("close the uplinks: %w", ctx.Err())
}

// One deadline holds for the whole stop, below the time the supervisor gives
// the child. Every step runs and every error comes back.
func TestTunnelsBackend_StopHasOneDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backend := &tunnelsBackend{
			manager: &slowTunnels{}, uplinks: &slowUplinks{},
			configs: []tunnel.TunnelConfig{{Name: "gre1"}, {Name: "gre2"}, {Name: "gre3"}},
			logger:  slog.New(slog.DiscardHandler),
		}
		start := time.Now()
		err := backend.Stop(t.Context())
		assert.Equal(t, tunnelsStopPatience, time.Since(start))
		for _, step := range []string{"remove gre1", "remove gre2", "remove gre3", "close the tunnels", "close the uplinks"} {
			assert.ErrorContains(t, err, step)
		}
	})
}

// A start whose context ended still removes what it made, under a deadline.
func TestTunnelsBackend_CancelledStartStillUndoes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		refused := errors.New("refused")
		backend := &tunnelsBackend{
			manager: &fakeTunnelManager{ensureErr: map[string]error{"gre1": refused}}, uplinks: &slowUplinks{},
			configs: []tunnel.TunnelConfig{{Name: "gre1"}},
			logger:  slog.New(slog.DiscardHandler),
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		start := time.Now()
		err := backend.Start(ctx)
		require.ErrorIs(t, err, refused)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, tunnelsStopPatience, time.Since(start))
	})
}
