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

package pxe

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failAfterKV is a device store whose record writes, or whose reads and
// index writes after a record write, can be made to fail.
type failAfterKV struct {
	*memDeviceKV
	// swapsLeft is how many record swaps still succeed; negative is no limit.
	swapsLeft atomic.Int64
	// failAfterWrite fails every step that follows a successful record write.
	failAfterWrite atomic.Bool
	wrote          atomic.Bool
}

func newFailAfterKV() *failAfterKV {
	kv := &failAfterKV{memDeviceKV: newMemDeviceKV()}
	kv.swapsLeft.Store(-1)
	return kv
}

func (f *failAfterKV) down() bool { return f.failAfterWrite.Load() && f.wrote.Load() }

func (f *failAfterKV) recover() {
	f.failAfterWrite.Store(false)
	f.wrote.Store(false)
}

func (f *failAfterKV) Get(ctx context.Context, key string) ([]byte, error) {
	if f.down() {
		return nil, errStoreDown
	}
	return f.memDeviceKV.Get(ctx, key)
}

func (f *failAfterKV) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if f.down() {
		return false, errStoreDown
	}
	ok, err := f.memDeviceKV.PutIfAbsent(ctx, key, value)
	if ok && strings.HasPrefix(key, pxeDeviceKeyPrefix) {
		f.wrote.Store(true)
	}
	return ok, err
}

func (f *failAfterKV) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if f.down() {
		return false, errStoreDown
	}
	return f.memDeviceKV.CompareAndDelete(ctx, key, expected)
}

func (f *failAfterKV) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	switch left := f.swapsLeft.Load(); {
	case left == 0:
		return false, errStoreDown
	case left > 0:
		f.swapsLeft.Store(left - 1)
	}
	ok, err := f.memDeviceKV.CompareAndSwap(ctx, key, expected, next)
	if ok {
		f.wrote.Store(true)
	}
	return ok, err
}

// TestService_StoreReadFailureIsNotDeviceNotFound checks that every device
// operation reports a store that cannot be read as a failure carrying the
// store's error, and only a missing record as ErrDeviceNotFound.
func TestService_StoreReadFailureIsNotDeviceNotFound(t *testing.T) {
	ctx := context.Background()
	const mac = "02:00:00:00:38:61"
	fingerprint := strings.Repeat("ab", 32)
	ops := map[string]func(svc Service, id, mac string) error{
		"GetDevice":      func(svc Service, id, _ string) error { _, err := svc.GetDevice(ctx, id); return err },
		"GetDeviceByMAC": func(svc Service, _, mac string) error { _, err := svc.GetDeviceByMAC(ctx, mac); return err },
		"GetEvents":      func(svc Service, id, _ string) error { _, err := svc.GetEvents(ctx, id); return err },
		"RemoveDevice":   func(svc Service, id, _ string) error { return svc.RemoveDevice(ctx, id) },
		"UpdateDeviceState": func(svc Service, id, _ string) error {
			return svc.UpdateDeviceState(ctx, id, StateBooting, "boot")
		},
		"UpdateDeviceStateForIDevID": func(svc Service, id, _ string) error {
			return svc.UpdateDeviceStateForIDevID(ctx, id, fingerprint, StateBooting, "boot")
		},
		"SetDeviceEnrolled": func(svc Service, id, _ string) error { return svc.SetDeviceEnrolled(ctx, id, "serial") },
		"RecordIDevIDFingerprint": func(svc Service, id, _ string) error {
			return svc.RecordIDevIDFingerprint(ctx, id, fingerprint)
		},
		"AuthorizeDevice":  func(svc Service, id, _ string) error { return svc.AuthorizeDevice(ctx, id, 100) },
		"QuarantineDevice": func(svc Service, id, _ string) error { return svc.QuarantineDevice(ctx, id, "test") },
		"RetryDevice":      func(svc Service, id, _ string) error { return svc.RetryDevice(ctx, id) },
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			kv := &failingReadKV{memDeviceKV: newMemDeviceKV()}
			svc := newStoreBackedTestService(t, kv)
			dev, err := svc.RegisterDevice(ctx, mac, "port-1")
			require.NoError(t, err)

			var notFound ErrDeviceNotFound
			require.ErrorAs(t, op(svc, "device-missing", "02:00:00:00:38:62"), &notFound)

			kv.failing.Store(true)
			err = op(svc, dev.ID, mac)
			require.ErrorIs(t, err, errStoreDown)
			assert.False(t, errors.As(err, &notFound), "a store failure is reported as a missing device: %v", err)
			var failed ErrProvisioningFailed
			assert.ErrorAs(t, err, &failed)
		})
	}
}

// TestService_RetryDevice_FailedWriteKeepsRetryCount checks that a retry
// whose store write fails uses up no attempt, whichever write fails.
func TestService_RetryDevice_FailedWriteKeepsRetryCount(t *testing.T) {
	for _, writes := range []int64{0, 1} {
		ctx := context.Background()
		kv := newFailAfterKV()
		svc := newStoreBackedTestService(t, kv)
		dev, err := svc.RegisterDevice(ctx, "02:00:00:00:38:61", "port-1")
		require.NoError(t, err)
		require.NoError(t, svc.QuarantineDevice(ctx, dev.ID, "test"))

		kv.swapsLeft.Store(writes)
		retryErr := svc.RetryDevice(ctx, dev.ID)
		got, err := svc.GetDevice(ctx, dev.ID)
		require.NoError(t, err)
		if retryErr != nil {
			assert.Equal(t, StateQuarantined, got.State)
			assert.Zero(t, got.RetryCount, "a retry that did not start is counted")
		} else {
			assert.Equal(t, StateDiscovered, got.State)
			assert.Equal(t, 1, got.RetryCount)
		}
		assert.Equal(t, writes == 0, retryErr != nil, "a retry is one write: %v", retryErr)
	}
}

// TestService_SetDeviceEnrolled_FailedWriteKeepsNoSerial checks that the
// certificate serial and the enrolled state are recorded in one write.
func TestService_SetDeviceEnrolled_FailedWriteKeepsNoSerial(t *testing.T) {
	for _, writes := range []int64{0, 1} {
		ctx := context.Background()
		kv := newFailAfterKV()
		svc := newStoreBackedTestService(t, kv)
		dev, err := svc.RegisterDevice(ctx, "02:00:00:00:38:61", "port-1")
		require.NoError(t, err)
		for _, state := range []ProvisioningState{StateBooting, StateInstalling, StateInstallComplete, StateEnrolling} {
			require.NoError(t, svc.UpdateDeviceState(ctx, dev.ID, state, "test"))
		}

		kv.swapsLeft.Store(writes)
		enrolErr := svc.SetDeviceEnrolled(ctx, dev.ID, "serial-1")
		got, err := svc.GetDevice(ctx, dev.ID)
		require.NoError(t, err)
		if enrolErr != nil {
			assert.Equal(t, StateEnrolling, got.State)
			assert.Empty(t, got.CertificateSerial, "a device that is not enrolled keeps the serial")
		} else {
			assert.Equal(t, StateEnrolled, got.State)
			assert.Equal(t, "serial-1", got.CertificateSerial)
		}
		assert.Equal(t, writes == 0, enrolErr != nil, "an enrolment is one write: %v", enrolErr)
	}
}

// blockingStopper is an iPXE server whose Stop returns only on release.
type blockingStopper struct{ release chan struct{} }

func (b blockingStopper) Stop() error {
	<-b.release
	return nil
}

// TestService_Stop_ContextBoundsServerStop checks that Stop returns when its
// context ends although the stop of the iPXE server still runs.
func TestService_Stop_ContextBoundsServerStop(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	svc := &service{logger: logging.DefaultLogger(), stateManager: NewStateManager()}
	svc.ipxeRun = &ipxeRun{
		server: blockingStopper{release: release},
		cancel: func() {},
		exited: make(chan struct{}),
	}
	svc.running.Store(true)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- svc.Stop(ctx) }()
	select {
	case err := <-stopped:
		require.ErrorIs(t, err, context.Canceled)
		assert.True(t, svc.IsRunning(), "a server that has not exited is reported stopped")
	case <-time.After(30 * time.Second):
		t.Fatal("Stop ignores its ended context while the iPXE server stops")
	}
}

// TestDeviceStore_StoredRecordIsTold checks that a create and an update
// whose record is stored but whose later step fails say so, with the
// record's new version.
func TestDeviceStore_StoredRecordIsTold(t *testing.T) {
	ctx := context.Background()
	kv := newFailAfterKV()
	store, err := newDeviceStore(kv)
	require.NoError(t, err)

	kv.failAfterWrite.Store(true)
	dev := &PXEDevice{ID: "dev-1", MAC: "02:00:00:00:38:61", State: StateDiscovered}
	var stored errDeviceStored
	require.ErrorAs(t, store.Create(ctx, dev), &stored)
	assert.Equal(t, int64(1), stored.Version)
	assert.False(t, stored.MACUnverified, "a claim younger than its lease cannot have been reclaimed")
	require.ErrorIs(t, stored, errStoreDown)
	assert.Equal(t, int64(1), dev.Version)

	kv.recover()
	kv.failAfterWrite.Store(true)
	dev.State = StateBooting
	require.ErrorAs(t, store.CompareAndSwap(ctx, dev, dev.Version), &stored)
	assert.Equal(t, int64(2), stored.Version)
	require.ErrorIs(t, stored, errStoreDown)
	assert.Equal(t, int64(2), dev.Version)

	// The version handed back is the stored one: the next write succeeds.
	kv.recover()
	dev.State = StateInstalling
	require.NoError(t, store.CompareAndSwap(ctx, dev, dev.Version))

	// A create slower than its claim's lease cannot vouch for the MAC.
	start := time.Unix(1_700_000_000, 0)
	var calls atomic.Int64
	store.now = func() time.Time { return start.Add(time.Duration(calls.Add(1)-1) * store.macClaimLease) }
	kv.recover()
	kv.failAfterWrite.Store(true)
	require.ErrorAs(t, store.Create(ctx, &PXEDevice{ID: "dev-2", MAC: "02:00:00:00:38:62", State: StateDiscovered}), &stored)
	assert.True(t, stored.MACUnverified)
}

// TestService_StoredChangeIsReportedDone checks that a registration and a
// state change whose record is stored succeed although a later step failed.
func TestService_StoredChangeIsReportedDone(t *testing.T) {
	ctx := context.Background()
	kv := newFailAfterKV()
	svc := newStoreBackedTestService(t, kv)

	kv.failAfterWrite.Store(true)
	dev, err := svc.RegisterDevice(ctx, "02:00:00:00:38:61", "port-1")
	require.NoError(t, err)

	kv.recover()
	kv.failAfterWrite.Store(true)
	require.NoError(t, svc.UpdateDeviceState(ctx, dev.ID, StateBooting, "boot"))

	kv.recover()
	got, err := svc.GetDevice(ctx, dev.ID)
	require.NoError(t, err)
	assert.Equal(t, StateBooting, got.State)
	assert.Len(t, got.Events, 2)
}
