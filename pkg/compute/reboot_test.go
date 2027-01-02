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

package compute

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeStartStopper records the order of Stop and Start calls. onStop and
// onStart, when set, run inside the call they are named for.
type fakeStartStopper struct {
	calls    []string
	stopErr  error
	startErr error
	onStop   func()
	onStart  func()
}

func (f *fakeStartStopper) Start(ctx context.Context, instanceID string) error {
	f.calls = append(f.calls, "start "+instanceID)
	if f.onStart != nil {
		f.onStart()
	}
	return f.startErr
}

func (f *fakeStartStopper) Stop(ctx context.Context, instanceID string) error {
	f.calls = append(f.calls, "stop "+instanceID)
	if f.onStop != nil {
		f.onStop()
	}
	return f.stopErr
}

func TestReboot_StopsThenStarts(t *testing.T) {
	o := &fakeStartStopper{}

	require.NoError(t, Reboot(context.Background(), o, "vm1"))
	assert.Equal(t, []string{"stop vm1", "start vm1"}, o.calls)
}

func TestReboot_StopFailureSkipsStart(t *testing.T) {
	o := &fakeStartStopper{stopErr: ErrInstanceNotRunning}

	err := Reboot(context.Background(), o, "vm1")
	require.ErrorIs(t, err, ErrInstanceNotRunning)
	assert.Equal(t, []string{"stop vm1"}, o.calls)
}

func TestReboot_StartFailureKeepsSentinel(t *testing.T) {
	o := &fakeStartStopper{startErr: ErrInstanceNotFound}

	err := Reboot(context.Background(), o, "vm1")
	require.ErrorIs(t, err, ErrInstanceNotFound)
	assert.Equal(t, []string{"stop vm1", "start vm1"}, o.calls)
}

// A caller that gives up while the guest powers down gets its instance back
// stopped: nothing is started on the spent context, and the error says so.
func TestReboot_CallerGoneDuringStopSkipsStart(t *testing.T) {
	tests := []struct {
		name string
		// giveUp returns the caller's context and what ends it.
		giveUp func(t *testing.T) (context.Context, func())
		want   error
	}{
		{
			name: "canceled",
			giveUp: func(t *testing.T) (context.Context, func()) {
				ctx, cancel := context.WithCancel(context.Background())
				t.Cleanup(cancel)
				return ctx, cancel
			},
			want: context.Canceled,
		},
		{
			name: "deadline",
			giveUp: func(t *testing.T) (context.Context, func()) {
				ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
				t.Cleanup(cancel)
				return ctx, func() { <-ctx.Done() }
			},
			want: context.DeadlineExceeded,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, end := tt.giveUp(t)
			o := &fakeStartStopper{onStop: end}

			err := Reboot(ctx, o, "vm1")
			require.ErrorIs(t, err, tt.want)
			assert.ErrorContains(t, err, "the instance is stopped and was not started again")
			assert.Equal(t, []string{"stop vm1"}, o.calls)
		})
	}
}

// A stop that failed is reported as a failed stop, also when the caller is
// gone by then: the instance is not known to be stopped.
func TestReboot_StopFailureWithCallerGoneReportsTheStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := &fakeStartStopper{stopErr: ErrInstanceNotRunning, onStop: cancel}

	err := Reboot(ctx, o, "vm1")
	require.ErrorIs(t, err, ErrInstanceNotRunning)
	assert.NotErrorIs(t, err, context.Canceled)
	assert.Equal(t, []string{"stop vm1"}, o.calls)
}

// Each half is timed on its own, and a half that did not run took no time.
func TestRebootWithOptions_TimesEachHalf(t *testing.T) {
	const stopTook, startTook = 2 * time.Millisecond, 4 * time.Millisecond
	newFake := func() *fakeStartStopper {
		return &fakeStartStopper{
			onStop:  func() { time.Sleep(stopTook) },
			onStart: func() { time.Sleep(startTook) },
		}
	}

	t.Run("both halves", func(t *testing.T) {
		times, err := RebootWithOptions(context.Background(), newFake(), "vm1", StopOptions{})
		require.NoError(t, err)
		assert.GreaterOrEqual(t, times.Stop, stopTook)
		assert.GreaterOrEqual(t, times.Start, startTook)
	})
	t.Run("stop failed", func(t *testing.T) {
		o := newFake()
		o.stopErr = ErrInstanceNotRunning

		times, err := RebootWithOptions(context.Background(), o, "vm1", StopOptions{})
		require.Error(t, err)
		assert.GreaterOrEqual(t, times.Stop, stopTook)
		assert.Zero(t, times.Start)
	})
	t.Run("start failed", func(t *testing.T) {
		o := newFake()
		o.startErr = ErrInstanceNotFound

		times, err := RebootWithOptions(context.Background(), o, "vm1", StopOptions{})
		require.Error(t, err)
		assert.GreaterOrEqual(t, times.Stop, stopTook)
		assert.GreaterOrEqual(t, times.Start, startTook)
	})
}
