package device

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

func newFirstUseProfileService(t *testing.T, profile *entities.DeviceProfile) *ProfileService {
	t.Helper()
	service, err := NewProfileService(testProfileServiceDatastore(t))
	require.NoError(t, err)
	require.NoError(t, service.Save(context.Background(), profile))
	return service
}

// TestProfileService_PinFirstUseEK_PinsAndClearsFlag: the first EK is stored
// and the flag clears in one save.
func TestProfileService_PinFirstUseEK_PinsAndClearsFlag(t *testing.T) {
	ctx := context.Background()
	service := newFirstUseProfileService(t, &entities.DeviceProfile{ID: 7101, Name: "first-use", EKFirstUse: true})

	require.NoError(t, service.PinFirstUseEK(ctx, 7101, testEKCertPEM))

	got, err := service.Get(ctx, 7101)
	require.NoError(t, err)
	assert.Equal(t, testEKCertPEM, got.EKCert)
	assert.False(t, got.EKFirstUse)
}

// TestProfileService_PinFirstUseEK_RefusesSpent: a profile that already holds
// an EK, or never carried the flag, is not pinned.
func TestProfileService_PinFirstUseEK_RefusesSpent(t *testing.T) {
	ctx := context.Background()
	service := newFirstUseProfileService(t, &entities.DeviceProfile{ID: 7102, Name: "no-flag"})

	err := service.PinFirstUseEK(ctx, 7102, testEKCertPEM)
	var spent ErrEKFirstUseSpent
	require.True(t, errors.As(err, &spent), "err = %v, want ErrEKFirstUseSpent", err)

	got, err := service.Get(ctx, 7102)
	require.NoError(t, err)
	assert.Empty(t, got.EKCert)
}

// TestProfileService_PinFirstUseEK_RaceOnePins: of two concurrent pins, one
// succeeds and the other is refused.
func TestProfileService_PinFirstUseEK_RaceOnePins(t *testing.T) {
	ctx := context.Background()
	service := newFirstUseProfileService(t, &entities.DeviceProfile{ID: 7103, Name: "race", EKFirstUse: true})

	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = service.PinFirstUseEK(ctx, 7103, testEKCertPEM)
		}(i)
	}
	wg.Wait()

	pinned := 0
	for _, err := range errs {
		if err == nil {
			pinned++
		}
	}
	assert.Equal(t, 1, pinned)
}

// TestProfileService_PinFirstUseEK_TwoServicesOneStoreOnePins: two
// control-plane processes are two ProfileServices, each with its own DAO, on
// one shared store. Racing pins of the same first-use profile, each with its
// own EK, pin exactly once between them, and the stored EK is the winner's.
func TestProfileService_PinFirstUseEK_TwoServicesOneStoreOnePins(t *testing.T) {
	ctx := context.Background()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(ctx))

	services := make([]*ProfileService, 2)
	for i := range services {
		service, err := NewProfileService(NewDatastore(storage, logging.DefaultLogger()))
		require.NoError(t, err)
		services[i] = service
	}
	require.NoError(t, services[0].Save(ctx, &entities.DeviceProfile{ID: 7105, Name: "two-nodes", EKFirstUse: true}))

	const perService = 8
	eks := make([]string, 2*perService)
	errs := make([]error, len(eks))
	var wg sync.WaitGroup
	for i := range eks {
		eks[i] = fmt.Sprintf("ek-presented-%d", i)
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = services[i%2].PinFirstUseEK(ctx, 7105, eks[i])
		}(i)
	}
	wg.Wait()

	winner := -1
	for i, err := range errs {
		if err == nil {
			require.Equal(t, -1, winner, "requests %d and %d both pinned", winner, i)
			winner = i
		}
	}
	require.NotEqual(t, -1, winner, "no request pinned: %v", errs)

	for _, service := range services {
		got, err := service.Get(ctx, 7105)
		require.NoError(t, err)
		assert.Equal(t, eks[winner], got.EKCert, "the stored EK is the one whose pin succeeded")
		assert.False(t, got.EKFirstUse)
	}
}

// TestProfileService_PinFirstUseEK_RefusesWithoutConditionalSave: on a store
// with no compare-and-set the pin is refused and nothing is written, rather
// than a read-check-save that a second process could race.
func TestProfileService_PinFirstUseEK_RefusesWithoutConditionalSave(t *testing.T) {
	ctx := context.Background()
	mock := quicbaas.NewMockStorage()
	require.NoError(t, mock.Start(ctx))
	// Embedding the interface hides PutIfUnchanged: a store with put and get only.
	plain := struct{ quicbaas.Storage }{mock}

	service, err := NewProfileService(NewDatastore(plain, logging.DefaultLogger()))
	require.NoError(t, err)
	require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 7106, Name: "plain-store", EKFirstUse: true}))

	err = service.PinFirstUseEK(ctx, 7106, testEKCertPEM)
	var unsupported quicbaas.ErrConditionalSaveUnsupported
	require.ErrorAs(t, err, &unsupported)

	got, err := service.Get(ctx, 7106)
	require.NoError(t, err)
	assert.Empty(t, got.EKCert)
	assert.True(t, got.EKFirstUse, "the profile keeps its first use")
}

// TestProfileService_PinFirstUseEK_RefusesBadInput: an invalid profile ID or
// an empty certificate is refused before the store is read.
func TestProfileService_PinFirstUseEK_RefusesBadInput(t *testing.T) {
	ctx := context.Background()
	service := newFirstUseProfileService(t, &entities.DeviceProfile{ID: 7104, Name: "bad", EKFirstUse: true})

	assert.ErrorAs(t, service.PinFirstUseEK(ctx, 0, testEKCertPEM), &ErrInvalidProfileID{})
	assert.Error(t, service.PinFirstUseEK(ctx, 7104, ""))
}
