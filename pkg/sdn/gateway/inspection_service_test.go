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
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeInspectionBackend records its lifecycle.
type fakeInspectionBackend struct {
	startErr error
	active   atomic.Bool
	healthy  atomic.Bool
	stops    atomic.Int32
}

func (b *fakeInspectionBackend) Start(context.Context) error {
	if b.startErr != nil {
		return b.startErr
	}
	b.active.Store(true)
	b.healthy.Store(true)
	return nil
}

func (b *fakeInspectionBackend) Stop(context.Context) error {
	b.stops.Add(1)
	b.active.Store(false)
	b.healthy.Store(false)
	return nil
}

func (b *fakeInspectionBackend) Active() bool  { return b.active.Load() }
func (b *fakeInspectionBackend) Healthy() bool { return b.healthy.Load() }

// newInspectionGateway builds a gateway with the inspection section as given
// and factory injected.
func newInspectionGateway(t *testing.T, section *InspectionServiceConfig, factory InspectionBackendFactory) *Gateway {
	t.Helper()
	cfg := baseGatewayConfig("gw-inspection")
	cfg.Inspection = section
	cfg.Host = &HostRuntime{Inspection: factory}
	gw, err := NewGateway(cfg)
	require.NoError(t, err)
	return gw
}

func TestInspection_OffStartsNoneOfIt(t *testing.T) {
	for name, section := range map[string]*InspectionServiceConfig{
		"no section":       nil,
		"empty section":    {},
		"disabled section": {Enabled: false},
	} {
		t.Run(name, func(t *testing.T) {
			var built atomic.Int32
			gw := newInspectionGateway(t, section, func() (InspectionBackend, error) {
				built.Add(1)
				return &fakeInspectionBackend{}, nil
			})
			require.NoError(t, gw.Start(t.Context()))
			t.Cleanup(func() { _ = gw.Stop(context.Background()) })

			assert.Zero(t, built.Load(), "the backend is never built")
			assert.False(t, gw.HasService(ServiceInspection))
			assert.NotContains(t, gw.ActiveServices(), ServiceInspection)
			assert.Empty(t, gw.ServiceReports())
		})
	}
}

func TestInspection_RunsTheInjectedBackend(t *testing.T) {
	backend := &fakeInspectionBackend{}
	gw := newInspectionGateway(t, &InspectionServiceConfig{Enabled: true}, func() (InspectionBackend, error) {
		return backend, nil
	})
	require.NoError(t, gw.Start(t.Context()))
	assert.Contains(t, gw.ActiveServices(), ServiceInspection)

	reports := gw.ServiceReports()
	require.Len(t, reports, 1)
	assert.Equal(t, ServiceInspection, reports[0].Name)
	assert.True(t, reports[0].Active)
	assert.NoError(t, reports[0].Health)

	// The verdict is the backend's, not a flag the section keeps.
	backend.active.Store(false)
	backend.healthy.Store(false)
	reports = gw.ServiceReports()
	require.Len(t, reports, 1)
	assert.False(t, reports[0].Active)
	assert.Error(t, reports[0].Health)

	require.NoError(t, gw.Stop(t.Context()))
	assert.Equal(t, int32(1), backend.stops.Load())
}

func TestInspection_ABackendThatCannotStartRefusesTheStart(t *testing.T) {
	errBackend := errors.New("no authority")
	for name, tc := range map[string]struct {
		factory InspectionBackendFactory
		want    error
	}{
		"build fails": {
			factory: func() (InspectionBackend, error) { return nil, errBackend },
			want:    errBackend,
		},
		"no backend returned": {
			factory: func() (InspectionBackend, error) { return nil, nil },
			want:    ErrInspectionBackendMissing,
		},
		"start fails": {
			factory: func() (InspectionBackend, error) { return &fakeInspectionBackend{startErr: errBackend}, nil },
			want:    errBackend,
		},
	} {
		t.Run(name, func(t *testing.T) {
			gw := newInspectionGateway(t, &InspectionServiceConfig{Enabled: true}, tc.factory)
			err := gw.Start(t.Context())
			require.ErrorIs(t, err, tc.want)
			var failed *ErrServiceStartFailed
			require.ErrorAs(t, err, &failed)
			assert.Equal(t, ServiceInspection, failed.Service)
			assert.False(t, gw.IsOperational())
			assert.NotContains(t, gw.ActiveServices(), ServiceInspection)
		})
	}
}

func TestInspection_WithoutABackendIsARefusedStart(t *testing.T) {
	gw := newInspectionGateway(t, &InspectionServiceConfig{Enabled: true}, nil)
	err := gw.Start(t.Context())
	var missing *ErrRuntimeMissing
	require.ErrorAs(t, err, &missing)
	assert.Equal(t, ServiceInspection, missing.Service)
	assert.False(t, gw.IsOperational())
}
