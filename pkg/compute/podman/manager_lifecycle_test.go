// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package podman

import (
	"context"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countingAttestor records how often the manager reports lifecycle events.
type countingAttestor struct {
	testAttestor
	starts atomic.Int32
	stops  atomic.Int32
	err    error
}

func (a *countingAttestor) OnContainerStart(ctx context.Context, container *Container) error {
	a.starts.Add(1)
	return a.err
}

func (a *countingAttestor) OnContainerStop(ctx context.Context, container *Container) error {
	a.stops.Add(1)
	return a.err
}

// newFakeOCIManager returns an initialized manager over the fake OCI runtime.
func newFakeOCIManager(t *testing.T, f fakeOCI, opts ...ManagerOption) *podmanManager {
	t.Helper()

	config := &ManagerConfig{
		Runtime:       testRuntimeConfig(t, writeFakeOCI(t, f)),
		MaxContainers: 10,
	}
	manager, err := NewPodmanManager(config, opts...)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })

	require.NoError(t, manager.Initialize(context.Background()))
	pm := manager.(*podmanManager)
	require.True(t, pm.IsInitialized())
	return pm
}

func TestPodmanManager_LifecycleOverFakeOCI(t *testing.T) {
	for _, attestErr := range []error{nil, ErrContainerNotRunning} {
		t.Run(fmt.Sprintf("attestor error %v", attestErr), func(t *testing.T) {
			fakeContainerRunning(t, 1) // for the inspect, and ended for the stop
			fakeCgroupFS(t, 4242, map[string]string{"memory.current": "2048\n"})
			attestor := &countingAttestor{err: attestErr}
			m := newFakeOCIManager(t, fakeOCI{stateOut: stateRunning}, WithAttestor(attestor))
			ctx := context.Background()

			// Initialize is idempotent once the runtime is up.
			require.NoError(t, m.Initialize(ctx))

			created, err := m.CreateContainer(ctx, &ContainerConfig{Name: "web", Image: "alpine"})
			require.NoError(t, err)
			assert.Equal(t, int64(1), m.containerCount.Load())

			// An attestor failure is logged and never fails the start or stop.
			require.NoError(t, m.StartContainer(ctx, created.ID))
			assert.Equal(t, int32(1), attestor.starts.Load())

			inspected, err := m.InspectContainer(ctx, "web")
			require.NoError(t, err)
			assert.Equal(t, ContainerStateRunning, inspected.State)
			assert.Equal(t, 4242, inspected.PID)

			running, err := m.ListContainers(ctx, false)
			require.NoError(t, err)
			require.Len(t, running, 1)
			assert.Equal(t, created.ID, running[0].ID)

			stats, err := m.ResourceStats(ctx, created.ID)
			require.NoError(t, err)
			assert.Equal(t, uint64(2048), stats.MemoryUsedBytes)

			zero := 0
			require.NoError(t, m.StopContainer(ctx, inspected.ID, &zero))
			assert.Equal(t, int32(1), attestor.stops.Load())
			cached, ok := m.containers.Load(inspected.ID)
			require.True(t, ok)
			assert.Equal(t, ContainerStateStopped, cached.(*Container).State)
			assert.NotNil(t, cached.(*Container).FinishedAt)

			exitCode, err := m.WaitContainer(ctx, created.ID)
			require.NoError(t, err)
			assert.Equal(t, 0, exitCode)

			require.NoError(t, m.RemoveContainer(ctx, created.ID, false))
			assert.Equal(t, int64(0), m.containerCount.Load())
			_, ok = m.containers.Load("web")
			assert.False(t, ok)
		})
	}
}

func TestPodmanManager_RuntimeErrorsPropagate(t *testing.T) {
	m := newFakeOCIManager(t, fakeOCI{createRC: 1})
	ctx := context.Background()
	zero := 0

	created, err := m.CreateContainer(ctx, &ContainerConfig{Name: "bad", Image: "alpine"})
	require.NoError(t, err)

	requireContainerOp(t, m.StartContainer(ctx, created.ID), "create")
	require.ErrorIs(t, m.StopContainer(ctx, "missing", &zero), ErrContainerNotFound)
	require.ErrorIs(t, m.RemoveContainer(ctx, "missing", false), ErrContainerNotFound)
	_, err = m.InspectContainer(ctx, "missing")
	require.ErrorIs(t, err, ErrContainerNotFound)
	_, err = m.WaitContainer(ctx, "missing")
	require.ErrorIs(t, err, ErrContainerNotFound)
	_, err = m.ResourceStats(ctx, "missing")
	require.ErrorIs(t, err, ErrContainerNotFound)
	_, err = m.CreateContainer(ctx, &ContainerConfig{Name: "no-image"})
	require.Error(t, err)

	all, err := m.ListContainers(ctx, true)
	require.NoError(t, err)
	require.Len(t, all, 1)
	assert.Equal(t, ContainerStateCreated, all[0].State)
}

func TestPodmanManager_InitializeMissingOCIRuntime(t *testing.T) {
	config := &ManagerConfig{
		Runtime:       testRuntimeConfig(t, filepath.Join(t.TempDir(), "absent-runc")),
		MaxContainers: 1,
	}
	manager, err := NewPodmanManager(config)
	require.NoError(t, err)

	err = manager.Initialize(context.Background())
	var notFound *OCIRuntimeNotFoundError
	require.ErrorAs(t, err, &notFound)
	assert.False(t, manager.(*podmanManager).IsInitialized())
	require.ErrorIs(t, manager.StartContainer(context.Background(), "x"), ErrClientNotConnected)
}

func TestPodmanManager_CloseShutsDownRuntime(t *testing.T) {
	m := newFakeOCIManager(t, fakeOCI{})
	rt := m.runtime

	require.NoError(t, m.Close())

	assert.False(t, rt.IsInitialized())
	assert.False(t, m.IsInitialized())
}

func TestPodmanManager_PullImageDelegatesToRuntime(t *testing.T) {
	m := newFakeOCIManager(t, fakeOCI{})
	binDir := t.TempDir()
	t.Setenv("PATH", binDir)
	ctx := context.Background()

	require.ErrorIs(t, m.PullImage(ctx, "alpine:3.20"), ErrImagePullFailed)

	podmanLog := fakeImageTool(t, binDir, "podman", 0)
	require.NoError(t, m.PullImage(ctx, "alpine:3.20"))
	assert.Equal(t, "pull alpine:3.20", readToolLog(t, podmanLog))
}
