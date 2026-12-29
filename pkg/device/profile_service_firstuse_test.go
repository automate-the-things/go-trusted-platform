package device

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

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

// barrierStorage is one store shared by two control-plane processes. Once
// armed, it holds the first two reads until both have been made, so both
// callers see the profile before either saves: the interleaving an
// in-process lock cannot prevent across processes.
type barrierStorage struct {
	*quicbaas.MockStorage
	armed   chan struct{}
	release chan struct{}
	mu      sync.Mutex
	held    int
}

func newBarrierStorage(t *testing.T) *barrierStorage {
	t.Helper()
	mock := quicbaas.NewMockStorage()
	require.NoError(t, mock.Start(context.Background()))
	return &barrierStorage{MockStorage: mock, armed: make(chan struct{}), release: make(chan struct{})}
}

func (b *barrierStorage) arm() { close(b.armed) }

func (b *barrierStorage) Get(ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error) {
	data, found, err := b.MockStorage.Get(ctx, entityType, id, shardID)
	select {
	case <-b.armed:
	default:
		return data, found, err
	}
	b.mu.Lock()
	b.held++
	held := b.held
	b.mu.Unlock()
	switch {
	case held == 2:
		close(b.release)
	case held < 2:
		select {
		case <-b.release:
		case <-time.After(5 * time.Second):
		}
	}
	return data, found, err
}

const otherEKCertPEM = "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n"

func TestProfileService_PinFirstUseEK_OnePinAcrossProcesses(t *testing.T) {
	ctx := context.Background()
	store := newBarrierStorage(t)
	ds := NewDatastore(store, logging.DefaultLogger())

	nodeA, err := NewProfileService(ds)
	require.NoError(t, err)
	nodeB, err := NewProfileService(ds)
	require.NoError(t, err)
	require.NoError(t, nodeA.Save(ctx, &entities.DeviceProfile{ID: 7105, Name: "two-nodes", EKFirstUse: true}))

	store.arm()
	certs := []string{testEKCertPEM, otherEKCertPEM}
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i, service := range []*ProfileService{nodeA, nodeB} {
		wg.Add(1)
		go func(i int, service *ProfileService) {
			defer wg.Done()
			errs[i] = service.PinFirstUseEK(ctx, 7105, certs[i])
		}(i, service)
	}
	wg.Wait()

	winner := -1
	for i, err := range errs {
		if err == nil {
			require.Equal(t, -1, winner, "both control-plane nodes pinned the first-use EK")
			winner = i
			continue
		}
		var spent ErrEKFirstUseSpent
		assert.True(t, errors.As(err, &spent), "the loser is told the first use is spent: %v", err)
	}
	require.NotEqual(t, -1, winner, "neither node pinned the first-use EK: %v", errs)

	got, err := nodeA.Get(ctx, 7105)
	require.NoError(t, err)
	assert.Equal(t, certs[winner], got.EKCert, "the stored EK is the winner's")
	assert.False(t, got.EKFirstUse)
}

// TestProfileService_PinFirstUseEK_RefusesBadInput: an invalid profile ID or
// an empty certificate is refused before the store is read.
func TestProfileService_PinFirstUseEK_RefusesBadInput(t *testing.T) {
	ctx := context.Background()
	service := newFirstUseProfileService(t, &entities.DeviceProfile{ID: 7104, Name: "bad", EKFirstUse: true})

	assert.ErrorAs(t, service.PinFirstUseEK(ctx, 0, testEKCertPEM), &ErrInvalidProfileID{})
	assert.Error(t, service.PinFirstUseEK(ctx, 7104, ""))
}

// TestProfileService_FirstUseGuard_WiredForAppClient: the service built the
// way pkg/app builds it, over the *quicbaas.Client from the database factory,
// has the guarded create, so a first-use pin is not refused as unguarded.
func TestProfileService_FirstUseGuard_WiredForAppClient(t *testing.T) {
	client, err := quicbaas.NewClient(quicbaas.MemoryTestConfig(t), logging.DefaultLogger())
	require.NoError(t, err)

	service, err := NewProfileService(NewDatastore(client, logging.DefaultLogger()))
	require.NoError(t, err)
	assert.NotNil(t, service.firstUse, "the app's store must carry the first-use guard")
}

// TestProfileService_PinFirstUseEK_AppClient builds the datastore the way
// pkg/app does (device.NewDatastore over the factory's *quicbaas.Client,
// started on an embedded service) and pins a first-use EK through it: the
// guard is the client's own PutIfAbsent, so the pin is taken instead of
// ErrEKFirstUseUnguarded, and a second EK is refused once the first is pinned.
func TestProfileService_PinFirstUseEK_AppClient(t *testing.T) {
	ctx := context.Background()
	logger := logging.DefaultLogger()
	cfg := quicbaas.TestConfig(t)

	server, err := quicbaas.NewEmbeddedServer(cfg, logger)
	require.NoError(t, err)
	require.NoError(t, server.Start(context.Background()))
	client, err := quicbaas.NewClient(cfg, logger)
	require.NoError(t, err)
	require.NoError(t, client.StartWithService(context.Background(), server.Service()))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = client.Stop(stopCtx)
		_ = server.Stop(stopCtx)
	})

	service, err := NewProfileService(NewDatastore(client, logger))
	require.NoError(t, err)
	require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 7110, Name: "app-client", EKFirstUse: true}))

	err = service.PinFirstUseEK(ctx, 7110, testEKCertPEM)
	var unguarded ErrEKFirstUseUnguarded
	require.False(t, errors.As(err, &unguarded), "the app's client must guard the first-use pin: %v", err)
	require.NoError(t, err)

	got, err := service.Get(ctx, 7110)
	require.NoError(t, err)
	assert.Equal(t, testEKCertPEM, got.EKCert)
	assert.False(t, got.EKFirstUse)

	assert.Error(t, service.PinFirstUseEK(ctx, 7110, otherEKCertPEM), "a spent first-use profile refuses a second EK")
}

// TestProfileService_PinFirstUseEK_ReseedReopens: a reseed rewrites the
// profile armed for first use; the next EK to present itself is pinned.
func TestProfileService_PinFirstUseEK_ReseedReopens(t *testing.T) {
	ctx := context.Background()
	service := newFirstUseProfileService(t, &entities.DeviceProfile{ID: 7106, Name: "reseed", EKFirstUse: true})
	require.NoError(t, service.PinFirstUseEK(ctx, 7106, testEKCertPEM))

	require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 7106, Name: "reseed", EKFirstUse: true}))
	require.NoError(t, service.PinFirstUseEK(ctx, 7106, otherEKCertPEM), "the reseeded profile pins the next EK")

	got, err := service.Get(ctx, 7106)
	require.NoError(t, err)
	assert.Equal(t, otherEKCertPEM, got.EKCert)
	assert.False(t, got.EKFirstUse)
}

// TestProfileService_ExplicitEKCertSpendsFirstUse proves that a certificate an
// operator records ends the first use of an armed profile, and that no way to
// clear the certificate opens it again. A record written with both the
// certificate and the flag behaves the same. Arming the profile anew works.
func TestProfileService_ExplicitEKCertSpendsFirstUse(t *testing.T) {
	ctx := context.Background()
	const id = 7120
	edit := func(change func(p *entities.DeviceProfile), opts ...ProfileUpdateOption) func(*testing.T, *ProfileService) {
		return func(t *testing.T, service *ProfileService) {
			t.Helper()
			profile, err := service.Get(ctx, id)
			require.NoError(t, err)
			change(profile)
			require.NoError(t, service.Update(ctx, profile, opts...))
		}
	}
	assign := func(certPEM string) func(*testing.T, *ProfileService) {
		return func(t *testing.T, service *ProfileService) {
			t.Helper()
			require.NoError(t, service.AssignToDeviceWithEK(ctx, id, "another", "", certPEM))
		}
	}
	prestage := map[string]func(*testing.T, *ProfileService){
		"by an assignment": assign(testEKCertPEM),
		"by an edit":       edit(func(p *entities.DeviceProfile) { p.EKCert = testEKCertPEM }),
		"in a record that kept the flag": func(t *testing.T, service *ProfileService) {
			t.Helper()
			require.NoError(t, service.profileDAO.Save(ctx, &entities.DeviceProfile{ID: id, Name: "armed", EKFirstUse: true, EKCert: testEKCertPEM}))
		},
	}
	clearing := map[string]func(*testing.T, *ProfileService){
		"an assignment to another device": assign(""),
		"an edit of the serial":           edit(func(p *entities.DeviceProfile) { p.EKSerial = "moved" }),
		"an edit that clears it":          edit(func(p *entities.DeviceProfile) { p.EKCert = "" }, ClearEKCert),
		"an unassignment": func(t *testing.T, service *ProfileService) {
			t.Helper()
			require.NoError(t, service.UnassignFromDevice(ctx, id))
		},
	}
	for prestaged, prestageCert := range prestage {
		for cleared, clearCert := range clearing {
			t.Run(prestaged+", cleared by "+cleared, func(t *testing.T) {
				service := newFirstUseProfileService(t, &entities.DeviceProfile{ID: id, Name: "armed", EKFirstUse: true})
				prestageCert(t, service)
				clearCert(t, service)
				got, err := service.Get(ctx, id)
				require.NoError(t, err)
				assert.Empty(t, got.EKCert)
				assert.False(t, got.EKFirstUse, "the first use is spent")
				require.ErrorAs(t, service.PinFirstUseEK(ctx, id, otherEKCertPEM), new(ErrEKFirstUseSpent))

				edit(func(p *entities.DeviceProfile) { p.EKFirstUse = true })(t, service)
				require.NoError(t, service.PinFirstUseEK(ctx, id, otherEKCertPEM), "an operator armed the profile again")
			})
		}
	}

	t.Run("an edit disarms the profile only on request", func(t *testing.T) {
		service := newFirstUseProfileService(t, &entities.DeviceProfile{ID: id, Name: "armed", EKFirstUse: true})
		disarm := func(p *entities.DeviceProfile) { p.EKFirstUse = false }
		edit(disarm)(t, service)
		got, err := service.Get(ctx, id)
		require.NoError(t, err)
		assert.True(t, got.EKFirstUse, "an omitted flag keeps the stored one")
		edit(disarm, ClearEKFirstUse)(t, service)
		require.ErrorAs(t, service.PinFirstUseEK(ctx, id, testEKCertPEM), new(ErrEKFirstUseSpent))
	})

	t.Run("an armed profile without a certificate stays armed", func(t *testing.T) {
		service := newFirstUseProfileService(t, &entities.DeviceProfile{ID: id, Name: "armed", EKFirstUse: true})
		assign("")(t, service)
		require.NoError(t, service.UnassignFromDevice(ctx, id))
		require.NoError(t, service.PinFirstUseEK(ctx, id, testEKCertPEM))
	})
}

// TestProfileService_PinFirstUseEK_DeleteReleases: a deleted profile leaves
// no claim behind, so a first-use profile created again under its ID pins.
func TestProfileService_PinFirstUseEK_DeleteReleases(t *testing.T) {
	ctx := context.Background()
	service := newFirstUseProfileService(t, &entities.DeviceProfile{ID: 7107, Name: "deleted", EKFirstUse: true})
	require.NoError(t, service.PinFirstUseEK(ctx, 7107, testEKCertPEM))

	pinned, err := service.Get(ctx, 7107)
	require.NoError(t, err)
	require.NoError(t, service.Delete(ctx, pinned))
	mock := service.firstUse.(*quicbaas.MockStorage)
	assert.False(t, mock.HasGuarded(FirstUseEKPinKey(7107)), "the delete released the claim")

	require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 7107, Name: "deleted", EKFirstUse: true}))
	require.NoError(t, service.PinFirstUseEK(ctx, 7107, otherEKCertPEM))
}

// failingSaveStorage fails every KV write while failPut is set; the guarded
// create still succeeds, so a pin claims and then fails its save.
type failingSaveStorage struct {
	*quicbaas.MockStorage
	mu      sync.Mutex
	failPut bool
}

func (f *failingSaveStorage) setFailPut(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failPut = v
}

func (f *failingSaveStorage) Put(ctx context.Context, entityType string, id uint64, data []byte, shardID uint64) error {
	f.mu.Lock()
	fail := f.failPut
	f.mu.Unlock()
	if fail {
		return errors.New("injected save failure")
	}
	return f.MockStorage.Put(ctx, entityType, id, data, shardID)
}

// TestProfileService_PinFirstUseEK_FailedSaveReleases: a pin whose save fails
// gives its claim back, so the profile is not left refusing every EK.
func TestProfileService_PinFirstUseEK_FailedSaveReleases(t *testing.T) {
	ctx := context.Background()
	mock := quicbaas.NewMockStorage()
	require.NoError(t, mock.Start(ctx))
	store := &failingSaveStorage{MockStorage: mock}
	service, err := NewProfileService(NewDatastore(store, logging.DefaultLogger()))
	require.NoError(t, err)
	require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 7108, Name: "failed-save", EKFirstUse: true}))

	store.setFailPut(true)
	require.Error(t, service.PinFirstUseEK(ctx, 7108, testEKCertPEM))
	assert.False(t, mock.HasGuarded(FirstUseEKPinKey(7108)), "the failed pin released its claim")

	store.setFailPut(false)
	require.NoError(t, service.PinFirstUseEK(ctx, 7108, otherEKCertPEM))
	got, err := service.Get(ctx, 7108)
	require.NoError(t, err)
	assert.Equal(t, otherEKCertPEM, got.EKCert)
}
