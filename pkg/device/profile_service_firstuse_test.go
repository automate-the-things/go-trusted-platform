package device

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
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

// TestProfileService_PinFirstUseEK_RefusesBadInput: an invalid profile ID or
// an empty certificate is refused before the store is read.
func TestProfileService_PinFirstUseEK_RefusesBadInput(t *testing.T) {
	ctx := context.Background()
	service := newFirstUseProfileService(t, &entities.DeviceProfile{ID: 7104, Name: "bad", EKFirstUse: true})

	assert.ErrorAs(t, service.PinFirstUseEK(ctx, 0, testEKCertPEM), &ErrInvalidProfileID{})
	assert.Error(t, service.PinFirstUseEK(ctx, 7104, ""))
}
