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

package podman

import (
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file check that a manager refuses a call before it is
// initialized, and a call with an empty container ID or image reference.

// TestPodmanManager_RemoveImage_NotInitialized verifies error when not initialized.
func TestPodmanManager_RemoveImage_NotInitialized(t *testing.T) {
	mgr, err := NewPodmanManager(nil)
	require.NoError(t, err)

	err = mgr.RemoveImage(context.Background(), "test:latest", false)
	assert.ErrorIs(t, err, ErrClientNotConnected)
}

// TestPodmanManager_PullImage_NotInitialized verifies error when not initialized.
func TestPodmanManager_PullImage_NotInitialized(t *testing.T) {
	mgr, err := NewPodmanManager(nil)
	require.NoError(t, err)

	err = mgr.PullImage(context.Background(), "test:latest")
	assert.ErrorIs(t, err, ErrClientNotConnected)
}

// TestPodmanManager_PullImage_EmptyRef verifies error for empty image ref.
func TestPodmanManager_PullImage_EmptyRef(t *testing.T) {
	mgr := createInitializedTestManager(t)

	err := mgr.PullImage(context.Background(), "")
	require.Error(t, err)
}

// TestPodmanManager_InspectImage_EmptyRef verifies error for empty image ref.
func TestPodmanManager_InspectImage_EmptyRef(t *testing.T) {
	mgr := createInitializedTestManager(t)

	_, err := mgr.InspectImage(context.Background(), "")
	require.Error(t, err)
}

// TestPodmanManager_StartContainer_NotInitialized verifies error when not initialized.
func TestPodmanManager_StartContainer_NotInitialized(t *testing.T) {
	mgr, err := NewPodmanManager(nil)
	require.NoError(t, err)

	err = mgr.StartContainer(context.Background(), "test-id")
	assert.ErrorIs(t, err, ErrClientNotConnected)
}

// TestPodmanManager_StartContainer_EmptyID verifies error for empty container ID.
func TestPodmanManager_StartContainer_EmptyID(t *testing.T) {
	mgr := createInitializedTestManager(t)

	err := mgr.StartContainer(context.Background(), "")
	require.Error(t, err)
}

// TestPodmanManager_StopContainer_NotInitialized verifies error when not initialized.
func TestPodmanManager_StopContainer_NotInitialized(t *testing.T) {
	mgr, err := NewPodmanManager(nil)
	require.NoError(t, err)

	err = mgr.StopContainer(context.Background(), "test-id", nil)
	assert.ErrorIs(t, err, ErrClientNotConnected)
}

// TestPodmanManager_StopContainer_EmptyID verifies error for empty container ID.
func TestPodmanManager_StopContainer_EmptyID(t *testing.T) {
	mgr := createInitializedTestManager(t)

	err := mgr.StopContainer(context.Background(), "", nil)
	require.Error(t, err)
}

// TestPodmanManager_RemoveContainer_NotInitialized verifies error when not initialized.
func TestPodmanManager_RemoveContainer_NotInitialized(t *testing.T) {
	mgr, err := NewPodmanManager(nil)
	require.NoError(t, err)

	err = mgr.RemoveContainer(context.Background(), "test-id", false)
	assert.ErrorIs(t, err, ErrClientNotConnected)
}

// TestPodmanManager_RemoveContainer_EmptyID verifies error for empty container ID.
func TestPodmanManager_RemoveContainer_EmptyID(t *testing.T) {
	mgr := createInitializedTestManager(t)

	err := mgr.RemoveContainer(context.Background(), "", false)
	require.Error(t, err)
}

// TestPodmanManager_InspectContainer_NotInitialized verifies error when not initialized.
func TestPodmanManager_InspectContainer_NotInitialized(t *testing.T) {
	mgr, err := NewPodmanManager(nil)
	require.NoError(t, err)

	_, err = mgr.InspectContainer(context.Background(), "test-id")
	assert.ErrorIs(t, err, ErrClientNotConnected)
}

// TestPodmanManager_InspectContainer_EmptyID verifies error for empty container ID.
func TestPodmanManager_InspectContainer_EmptyID(t *testing.T) {
	mgr := createInitializedTestManager(t)

	_, err := mgr.InspectContainer(context.Background(), "")
	require.Error(t, err)
}

// TestPodmanManager_ListContainers_NotInitialized verifies error when not initialized.
func TestPodmanManager_ListContainers_NotInitialized(t *testing.T) {
	mgr, err := NewPodmanManager(nil)
	require.NoError(t, err)

	_, err = mgr.ListContainers(context.Background(), true)
	assert.ErrorIs(t, err, ErrClientNotConnected)
}

// TestPodmanManager_WaitContainer_NotInitialized verifies error when not initialized.
func TestPodmanManager_WaitContainer_NotInitialized(t *testing.T) {
	mgr, err := NewPodmanManager(nil)
	require.NoError(t, err)

	_, err = mgr.WaitContainer(context.Background(), "test-id")
	assert.ErrorIs(t, err, ErrClientNotConnected)
}

// TestPodmanManager_WaitContainer_EmptyID verifies error for empty container ID.
func TestPodmanManager_WaitContainer_EmptyID(t *testing.T) {
	mgr := createInitializedTestManager(t)

	_, err := mgr.WaitContainer(context.Background(), "")
	require.Error(t, err)
}

// TestPodmanManager_GetContainerLogs_NotInitialized verifies error when not initialized.
func TestPodmanManager_GetContainerLogs_NotInitialized(t *testing.T) {
	mgr, err := NewPodmanManager(nil)
	require.NoError(t, err)

	_, err = mgr.GetContainerLogs(context.Background(), "test-id", false, nil)
	assert.ErrorIs(t, err, ErrClientNotConnected)
}

// TestPodmanManager_GetContainerLogs_EmptyID verifies error for empty container ID.
func TestPodmanManager_GetContainerLogs_EmptyID(t *testing.T) {
	mgr := createInitializedTestManager(t)

	_, err := mgr.GetContainerLogs(context.Background(), "", false, nil)
	require.Error(t, err)
}

// TestPodmanManager_RemoveImage_EmptyRef verifies error for empty image ref.
func TestPodmanManager_RemoveImage_EmptyRef(t *testing.T) {
	mgr := createInitializedTestManager(t)

	err := mgr.RemoveImage(context.Background(), "", false)
	require.Error(t, err)
}

// TestPodmanManager_CreateContainer_NotInitialized verifies error when not initialized.
func TestPodmanManager_CreateContainer_NotInitialized(t *testing.T) {
	mgr, err := NewPodmanManager(nil)
	require.NoError(t, err)

	_, err = mgr.CreateContainer(context.Background(), &ContainerConfig{
		Name:  "test",
		Image: "alpine:latest",
	})
	assert.ErrorIs(t, err, ErrClientNotConnected)
}

// createInitializedTestManager creates a podman manager with initialized flag set
// but no actual runtime, for testing validation paths.
func createInitializedTestManager(t *testing.T) PodmanManager {
	t.Helper()
	mgr, err := NewPodmanManager(nil)
	require.NoError(t, err)

	// Set initialized via the internal type to simulate initialization
	// without needing a real OCI runtime
	impl := mgr.(*podmanManager)
	impl.initialized.Store(true)
	impl.runtime = &Runtime{
		config: DefaultRuntimeConfig(),
		logger: slog.Default(),
	}

	return mgr
}
