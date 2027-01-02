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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newLogManager gives a manager whose OCI runtime runs create as a shell
// script, and a container of it that is not started.
func newLogManager(t *testing.T, create string) (*podmanManager, string) {
	t.Helper()
	m := newFakeOCIManager(t, fakeOCI{stateOut: stateRunning})
	setCreateScript(t, m, create)
	c, err := m.CreateContainer(t.Context(), &ContainerConfig{Name: "logs", Image: "alpine"})
	require.NoError(t, err)
	return m, c.ID
}

func setCreateScript(t *testing.T, m *podmanManager, create string) {
	t.Helper()
	script := "#!/bin/sh\ncase \"$1\" in\ncreate) " + create + " ;;\nstate) printf '%s' '" + stateRunning + "' ;;\nesac\n"
	path := filepath.Join(t.TempDir(), "oci")
	require.NoError(t, os.WriteFile(path, []byte(script), 0o755))
	m.runtime.config.OCIRuntime = path
}

func readLogs(t *testing.T, m *podmanManager, id string, since *time.Time) (stdout, stderr string) {
	t.Helper()
	logs, err := m.GetContainerLogs(t.Context(), id, false, since)
	require.NoError(t, err)
	return string(logs.Stdout), string(logs.Stderr)
}

func TestContainerLogs_KeepsEachOutput(t *testing.T) {
	m, id := newLogManager(t, "echo to-out; echo to-err >&2")

	stdout, stderr := readLogs(t, m, id, nil)
	assert.Empty(t, stdout+stderr, "a container that is not started has written nothing")

	require.NoError(t, m.StartContainer(t.Context(), id))
	stdout, stderr = readLogs(t, m, id, nil)
	assert.Equal(t, "to-out\n", stdout)
	assert.Equal(t, "to-err\n", stderr)

	stdout, _ = readLogs(t, m, "logs", nil)
	assert.Equal(t, "to-out\n", stdout, "a container is found by its name")
}

// TestContainerLogs_OutputAfterCreate: the container outlives the create
// command and still writes to its log.
func TestContainerLogs_OutputAfterCreate(t *testing.T) {
	gate := filepath.Join(t.TempDir(), "gate")
	m, id := newLogManager(t, "(while [ ! -e '"+gate+"' ]; do sleep 0.01; done; echo later) &")
	require.NoError(t, m.StartContainer(t.Context(), id))
	stdout, _ := readLogs(t, m, id, nil)
	assert.Empty(t, stdout)

	require.NoError(t, os.WriteFile(gate, nil, 0o600))
	assert.Eventually(t, func() bool {
		stdout, _ := readLogs(t, m, id, nil)
		return stdout == "later\n"
	}, 30*time.Second, 10*time.Millisecond)
}

func TestContainerLogs_EachStartBeginsALog(t *testing.T) {
	m, id := newLogManager(t, "echo first")
	require.NoError(t, m.StartContainer(t.Context(), id))

	setCreateScript(t, m, "echo refused >&2; exit 1")
	requireContainerOp(t, m.StartContainer(t.Context(), id), "create")
	stdout, stderr := readLogs(t, m, id, nil)
	assert.Equal(t, "first\n", stdout, "a refused start leaves the log of the running container")
	assert.Empty(t, stderr)

	setCreateScript(t, m, "echo second")
	require.NoError(t, m.StartContainer(t.Context(), id))
	stdout, _ = readLogs(t, m, id, nil)
	assert.Equal(t, "second\n", stdout)

	state, err := m.runtime.lookupContainer(id)
	require.NoError(t, err)
	left, err := filepath.Glob(filepath.Join(state.BundleDir, "start-*"))
	require.NoError(t, err)
	assert.Empty(t, left, "no start leaves its working files")
	info, err := os.Stat(filepath.Join(state.BundleDir, stdoutLogFile))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	require.NoError(t, m.RemoveContainer(t.Context(), id, false))
	_, err = os.Stat(state.BundleDir)
	assert.ErrorIs(t, err, os.ErrNotExist, "the log goes with its container")
}

func TestContainerLogs_Since(t *testing.T) {
	m, id := newLogManager(t, "echo to-out; echo to-err >&2")
	require.NoError(t, m.StartContainer(t.Context(), id))
	state, err := m.runtime.lookupContainer(id)
	require.NoError(t, err)
	since := time.Now().Add(-time.Hour)
	old := since.Add(-time.Minute)
	require.NoError(t, os.Chtimes(filepath.Join(state.BundleDir, stdoutLogFile), old, old))

	stdout, stderr := readLogs(t, m, id, &since)
	assert.Empty(t, stdout, "nothing was written to it since")
	assert.Equal(t, "to-err\n", stderr)
}

func TestContainerLogs_Refusals(t *testing.T) {
	m, id := newLogManager(t, "echo to-out")
	_, err := m.GetContainerLogs(t.Context(), "unknown", false, nil)
	assert.ErrorIs(t, err, ErrContainerNotFound)

	require.NoError(t, m.StartContainer(t.Context(), id))
	state, err := m.runtime.lookupContainer(id)
	require.NoError(t, err)
	path := filepath.Join(state.BundleDir, stdoutLogFile)
	require.NoError(t, os.Truncate(path, maxContainerLogBytes))
	stdout, _ := readLogs(t, m, id, nil)
	assert.Len(t, stdout, maxContainerLogBytes)

	require.NoError(t, os.Truncate(path, maxContainerLogBytes+1))
	_, err = m.GetContainerLogs(t.Context(), id, false, nil)
	requireContainerOp(t, err, "logs")
	var size *logSizeError
	require.ErrorAs(t, err, &size)
	assert.Equal(t, stdoutLogFile, size.name)
}

// TestInspectContainer_EndedByItself: a container that ends without a stop is
// not reported as running.
func TestInspectContainer_EndedByItself(t *testing.T) {
	m, id := newLogManager(t, "true")
	require.NoError(t, m.StartContainer(t.Context(), id))
	fakeContainerRunning(t, 1)

	for _, want := range []ContainerState{ContainerStateRunning, ContainerStateExited} {
		c, err := m.InspectContainer(t.Context(), id)
		require.NoError(t, err)
		assert.Equal(t, want, c.State)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := m.InspectContainer(ctx, id)
	assert.ErrorIs(t, err, context.Canceled, "a look-up that was cut short does not say the container ended")
}
