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

package vtpm

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// gatedVTPMService gives every bundle its own ID and holds the creation for
// the profiles in gates until their channel is closed.
type gatedVTPMService struct {
	*mockVTPMService
	entered chan uint64
	gates   map[uint64]chan struct{}

	createMu sync.Mutex
	creates  int
}

func newGatedVTPMService(gates map[uint64]chan struct{}) *gatedVTPMService {
	return &gatedVTPMService{
		mockVTPMService: newMockVTPMService(),
		entered:         make(chan uint64, 64),
		gates:           gates,
	}
}

func (s *gatedVTPMService) CreateBundle(ctx context.Context, opts *CreateBundleOptions) (*Bundle, error) {
	s.createMu.Lock()
	s.creates++
	unique := *opts
	unique.Hostname = fmt.Sprintf("%s-%d", opts.Hostname, s.creates)
	s.createMu.Unlock()

	s.entered <- opts.DeviceProfileID
	if gate, held := s.gates[opts.DeviceProfileID]; held {
		<-gate
	}
	return s.mockVTPMService.CreateBundle(ctx, &unique)
}

// DeleteBundle refuses a context that has ended, as a store that honours its
// context does.
func (s *gatedVTPMService) DeleteBundle(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.mockVTPMService.DeleteBundle(ctx, id)
}

func (s *gatedVTPMService) bundleCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.bundles)
}

// waitSignalContext reports the first time a caller asks for its Done
// channel, which is when that caller starts to wait.
type waitSignalContext struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func newWaitSignalContext(parent context.Context) *waitSignalContext {
	return &waitSignalContext{Context: parent, waiting: make(chan struct{})}
}

func (c *waitSignalContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

type generateResult struct {
	instance *VTPMInstance
	err      error
}

func generateAsync(ctx context.Context, gen *GeneratorService, profile *entities.DeviceProfile) <-chan generateResult {
	result := make(chan generateResult, 1)
	go func() {
		instance, err := gen.GenerateForProfile(ctx, profile, &GenerateOptions{Hostname: "vm"})
		result <- generateResult{instance: instance, err: err}
	}()
	return result
}

// assignFunc adapts a function to ProfileAssigner.
type assignFunc func(ctx context.Context) error

func (f assignFunc) AssignToDeviceWithEK(ctx context.Context, _ uint64, _, _, _ string) error {
	return f(ctx)
}

func newGatedGenerator(t *testing.T, service *gatedVTPMService) *GeneratorService {
	t.Helper()
	gen, err := NewGenerator(&VTPMConfig{StoragePath: t.TempDir()}, service, nil)
	require.NoError(t, err)
	return gen
}

func TestGenerateForProfile_FailedAssignmentRemovesBundle(t *testing.T) {
	service := newGatedVTPMService(nil)
	gen := newGatedGenerator(t, service)
	assignErr := errors.New("profile store unavailable")
	gen.SetProfileAssigner(assignFunc(func(context.Context) error { return assignErr }))
	profile := &entities.DeviceProfile{ID: 7}

	_, err := gen.GenerateForProfile(tenantCtx(), profile, nil)

	require.ErrorIs(t, err, assignErr)
	assert.Zero(t, service.bundleCount(), "the bundle of a failed creation stays in the store")

	gen.SetProfileAssigner(assignFunc(func(context.Context) error { return nil }))
	instance, err := gen.GenerateForProfile(tenantCtx(), profile, nil)
	require.NoError(t, err, "a failed creation does not block the next one")
	found, err := gen.GetByProfile(tenantCtx(), profile.ID)
	require.NoError(t, err)
	assert.Equal(t, instance.ID, found.ID)
	assert.Equal(t, 1, service.bundleCount())
}

// The manifest a service writes names no device profile. A profile whose
// bundle is deleted is free all the same, and the other profiles keep theirs.
func TestGeneratorService_DeleteFreesTheProfileItWasGeneratedFor(t *testing.T) {
	service, err := NewService(createTestConfig(t), nil, nil)
	require.NoError(t, err)
	useSeededSWTPM(t, service)
	gen, err := NewGenerator(&VTPMConfig{StoragePath: t.TempDir()}, service, nil)
	require.NoError(t, err)

	profile := &entities.DeviceProfile{ID: 7}
	first, err := gen.GenerateForProfile(tenantCtx(), profile, &GenerateOptions{Hostname: "vm-7"})
	require.NoError(t, err)
	other, err := gen.GenerateForProfile(tenantCtx(), &entities.DeviceProfile{ID: 8}, &GenerateOptions{Hostname: "vm-8"})
	require.NoError(t, err)

	require.NoError(t, gen.Delete(tenantCtx(), first.ID))
	_, err = gen.GetByProfile(tenantCtx(), 7)
	assert.Equal(t, ErrProfileNotAssociated{ProfileID: 7}, err)
	found, err := gen.GetByProfile(tenantCtx(), 8)
	require.NoError(t, err)
	assert.Equal(t, other.ID, found.ID)

	second, err := gen.GenerateForProfile(tenantCtx(), profile, &GenerateOptions{Hostname: "vm-7"})
	require.NoError(t, err)
	assert.NotEqual(t, first.ID, second.ID)
}

func TestGenerateForProfile_CancelledAssignmentRemovesBundle(t *testing.T) {
	service := newGatedVTPMService(nil)
	gen := newGatedGenerator(t, service)
	ctx, cancel := context.WithCancel(tenantCtx())
	gen.SetProfileAssigner(assignFunc(func(ctx context.Context) error {
		cancel()
		return ctx.Err()
	}))

	_, err := gen.GenerateForProfile(ctx, &entities.DeviceProfile{ID: 7}, nil)

	require.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, service.bundleCount(), "the removal must not end with the caller's context")
}

func TestGenerateForProfile_FailedRemovalReturnsBothErrors(t *testing.T) {
	service := newGatedVTPMService(nil)
	gen := newGatedGenerator(t, service)
	assignErr := errors.New("profile store unavailable")
	removeErr := errors.New("store is read-only")
	service.deleteErr = removeErr
	gen.SetProfileAssigner(assignFunc(func(context.Context) error { return assignErr }))

	_, err := gen.GenerateForProfile(tenantCtx(), &entities.DeviceProfile{ID: 7}, nil)

	require.ErrorIs(t, err, assignErr)
	require.ErrorIs(t, err, removeErr)
	var assignment ErrProfileAssignmentFailed
	require.ErrorAs(t, err, &assignment)
	assert.Equal(t, uint64(7), assignment.ProfileID)
}

func TestGenerateForProfile_SecondCallWaitsForFirst(t *testing.T) {
	gate := make(chan struct{})
	service := newGatedVTPMService(map[uint64]chan struct{}{7: gate})
	gen := newGatedGenerator(t, service)

	first := generateAsync(tenantCtx(), gen, &entities.DeviceProfile{ID: 7})
	<-service.entered

	secondProfile := &entities.DeviceProfile{ID: 7, Name: "second"}
	waitCtx := newWaitSignalContext(tenantCtx())
	second := generateAsync(waitCtx, gen, secondProfile)
	select {
	case <-waitCtx.waiting:
	case <-service.entered:
		t.Error("the second call creates a bundle of its own")
	}
	close(gate)

	one, two := <-first, <-second
	require.NoError(t, one.err)
	require.NoError(t, two.err)
	assert.Equal(t, one.instance.ID, two.instance.ID)
	assert.NotSame(t, one.instance, two.instance, "each caller owns its instance")
	assert.Same(t, secondProfile, two.instance.DeviceProfile)
	assert.Equal(t, 1, service.bundleCount())
}

func TestGenerateForProfile_WaitingCallCreatesAfterFailedFirst(t *testing.T) {
	gate := make(chan struct{})
	service := newGatedVTPMService(map[uint64]chan struct{}{7: gate})
	gen := newGatedGenerator(t, service)
	firstErr := errors.New("profile store unavailable")
	var assignMu sync.Mutex
	assigned := 0
	gen.SetProfileAssigner(assignFunc(func(context.Context) error {
		assignMu.Lock()
		defer assignMu.Unlock()
		assigned++
		if assigned == 1 {
			return firstErr
		}
		return nil
	}))
	profile := &entities.DeviceProfile{ID: 7}

	first := generateAsync(tenantCtx(), gen, profile)
	<-service.entered
	waitCtx := newWaitSignalContext(tenantCtx())
	second := generateAsync(waitCtx, gen, profile)
	select {
	case <-waitCtx.waiting:
	case <-service.entered:
		t.Error("the second call does not wait for the first")
	}
	close(gate)

	require.ErrorIs(t, (<-first).err, firstErr)
	two := <-second
	require.NoError(t, two.err)
	found, err := gen.GetByProfile(tenantCtx(), profile.ID)
	require.NoError(t, err)
	assert.Equal(t, two.instance.ID, found.ID)
	assert.Equal(t, 1, service.bundleCount())
}

func TestGenerateForProfile_WaitingCallEndsWithItsContext(t *testing.T) {
	gate := make(chan struct{})
	service := newGatedVTPMService(map[uint64]chan struct{}{7: gate})
	gen := newGatedGenerator(t, service)
	profile := &entities.DeviceProfile{ID: 7}

	first := generateAsync(tenantCtx(), gen, profile)
	<-service.entered
	ctx, cancel := context.WithCancel(tenantCtx())
	waitCtx := newWaitSignalContext(ctx)
	second := generateAsync(waitCtx, gen, profile)
	select {
	case <-waitCtx.waiting:
		cancel()
		require.ErrorIs(t, (<-second).err, context.Canceled)
	case <-service.entered:
		cancel()
		t.Error("the second call does not wait for the first")
	}
	close(gate)

	require.NoError(t, (<-first).err, "the first call goes on")
	assert.Equal(t, 1, service.bundleCount())
}

func TestGenerateForProfile_OtherProfileDoesNotWait(t *testing.T) {
	gate := make(chan struct{})
	service := newGatedVTPMService(map[uint64]chan struct{}{7: gate})
	gen := newGatedGenerator(t, service)

	first := generateAsync(tenantCtx(), gen, &entities.DeviceProfile{ID: 7})
	<-service.entered

	other, err := gen.GenerateForProfile(tenantCtx(), &entities.DeviceProfile{ID: 8}, nil)
	require.NoError(t, err)
	close(gate)

	one := <-first
	require.NoError(t, one.err)
	assert.NotEqual(t, one.instance.ID, other.ID)
	assert.Equal(t, 2, service.bundleCount())
}

// TestGenerateForProfile_ManyCallsOneBundle runs under -race: each call gets
// the one bundle, or the refusal that names it when it comes after the end of
// the creation.
func TestGenerateForProfile_ManyCallsOneBundle(t *testing.T) {
	service := newGatedVTPMService(nil)
	gen := newGatedGenerator(t, service)
	profile := &entities.DeviceProfile{ID: 7}

	results := make([]<-chan generateResult, 32)
	for i := range results {
		results[i] = generateAsync(tenantCtx(), gen, profile)
	}

	ids := make(map[string]struct{})
	for _, result := range results {
		got := <-result
		var exists ErrVTPMAlreadyExists
		if errors.As(got.err, &exists) {
			ids[exists.ID] = struct{}{}
			continue
		}
		require.NoError(t, got.err)
		ids[got.instance.ID] = struct{}{}
	}
	assert.Len(t, ids, 1)
	assert.Equal(t, 1, service.bundleCount())
}
