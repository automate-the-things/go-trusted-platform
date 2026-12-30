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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultRuntimeConfig(t *testing.T) {
	config := DefaultRuntimeConfig()

	require.NotNil(t, config)
	assert.NotEmpty(t, config.Root)
	assert.NotEmpty(t, config.RunRoot)
	assert.NotEmpty(t, config.TmpDir)
	assert.NotEmpty(t, config.GraphDriverName)
	assert.NotEmpty(t, config.StaticDir)
	assert.NotEmpty(t, config.VolumePath)
	assert.NotEmpty(t, config.OCIRuntime)
	assert.NotEmpty(t, config.ImageStorePath)
}

func TestRuntimeConfig_Validate(t *testing.T) {
	tests := []struct {
		name      string
		config    *RuntimeConfig
		expectErr bool
		errField  string
	}{
		{
			name:      "valid config",
			config:    DefaultRuntimeConfig(),
			expectErr: false,
		},
		{
			name: "missing root",
			config: &RuntimeConfig{
				Root:            "",
				RunRoot:         DefaultRunRoot,
				TmpDir:          DefaultTmpDir,
				StaticDir:       "/var/lib/containers/storage/libpod",
				VolumePath:      "/var/lib/containers/storage/volumes",
				OCIRuntime:      DefaultOCIRuntime,
				ImageStorePath:  "/var/lib/containers/storage/images",
				GraphDriverName: DefaultGraphDriver,
			},
			expectErr: true,
			errField:  "root",
		},
		{
			name: "missing run_root",
			config: &RuntimeConfig{
				Root:            DefaultStorageRoot,
				RunRoot:         "",
				TmpDir:          DefaultTmpDir,
				StaticDir:       "/var/lib/containers/storage/libpod",
				VolumePath:      "/var/lib/containers/storage/volumes",
				OCIRuntime:      DefaultOCIRuntime,
				ImageStorePath:  "/var/lib/containers/storage/images",
				GraphDriverName: DefaultGraphDriver,
			},
			expectErr: true,
			errField:  "run_root",
		},
		{
			name: "invalid graph driver",
			config: &RuntimeConfig{
				Root:            DefaultStorageRoot,
				RunRoot:         DefaultRunRoot,
				TmpDir:          DefaultTmpDir,
				StaticDir:       "/var/lib/containers/storage/libpod",
				VolumePath:      "/var/lib/containers/storage/volumes",
				OCIRuntime:      DefaultOCIRuntime,
				ImageStorePath:  "/var/lib/containers/storage/images",
				GraphDriverName: "invalid_driver",
			},
			expectErr: true,
			errField:  "graph_driver",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if tt.expectErr {
				require.Error(t, err)
				if tt.errField != "" {
					assert.Contains(t, err.Error(), tt.errField)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestRuntimeError_Error(t *testing.T) {
	tests := []struct {
		name     string
		err      *RuntimeError
		expected string
	}{
		{
			name: "with wrapped error",
			err: &RuntimeError{
				Operation: "start",
				Err:       ErrContainerNotFound,
			},
			expected: "runtime start: container not found",
		},
		{
			name: "without wrapped error",
			err: &RuntimeError{
				Operation: "initialize",
			},
			expected: "runtime initialize",
		},
		{
			name: "with custom error",
			err: &RuntimeError{
				Operation: "stop",
				Err:       errors.New("custom error"),
			},
			expected: "runtime stop: custom error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, tt.err.Error())
		})
	}
}

func TestRuntimeError_Unwrap(t *testing.T) {
	wrapped := ErrContainerNotFound
	err := &RuntimeError{
		Operation: "start",
		Err:       wrapped,
	}

	assert.Equal(t, wrapped, err.Unwrap())
	assert.ErrorIs(t, err, wrapped)
}

func TestParseUserSpec(t *testing.T) {
	tests := []struct {
		name        string
		spec        string
		expectedUID uint32
		expectedGID uint32
	}{
		{
			name:        "empty spec",
			spec:        "",
			expectedUID: 0,
			expectedGID: 0,
		},
		{
			name:        "uid only",
			spec:        "1000",
			expectedUID: 1000,
			expectedGID: 0,
		},
		{
			name:        "uid:gid",
			spec:        "1000:1000",
			expectedUID: 1000,
			expectedGID: 1000,
		},
		{
			name:        "different uid and gid",
			spec:        "1000:2000",
			expectedUID: 1000,
			expectedGID: 2000,
		},
		{
			name:        "root user",
			spec:        "0:0",
			expectedUID: 0,
			expectedGID: 0,
		},
		{
			name:        "invalid uid (uses 0)",
			spec:        "notanumber",
			expectedUID: 0,
			expectedGID: 0,
		},
		{
			name:        "invalid gid (uses 0)",
			spec:        "1000:notanumber",
			expectedUID: 1000,
			expectedGID: 0,
		},
		{
			name:        "name spec (returns 0)",
			spec:        "nobody:nogroup",
			expectedUID: 0,
			expectedGID: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			uid, gid := parseUserSpec(tt.spec)
			assert.Equal(t, tt.expectedUID, uid)
			assert.Equal(t, tt.expectedGID, gid)
		})
	}
}

func TestSanitizeImageName(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "simple image name",
			input:    "alpine",
			expected: "alpine",
		},
		{
			name:     "image with tag",
			input:    "alpine:latest",
			expected: "alpine_latest",
		},
		{
			name:     "image with registry",
			input:    "docker.io/library/alpine:3.18",
			expected: "docker.io_library_alpine_3.18",
		},
		{
			name:     "image with digest",
			input:    "alpine@sha256:abc123",
			expected: "alpine_sha256_abc123",
		},
		{
			name:     "complex image reference",
			input:    "gcr.io/my-project/my-image:v1.0.0",
			expected: "gcr.io_my-project_my-image_v1.0.0",
		},
		{
			name:     "empty string",
			input:    "",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := sanitizeImageName(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestRemoveString(t *testing.T) {
	tests := []struct {
		name     string
		slice    []string
		remove   string
		expected []string
	}{
		{
			name:     "remove existing element",
			slice:    []string{"a", "b", "c"},
			remove:   "b",
			expected: []string{"a", "c"},
		},
		{
			name:     "remove first element",
			slice:    []string{"a", "b", "c"},
			remove:   "a",
			expected: []string{"b", "c"},
		},
		{
			name:     "remove last element",
			slice:    []string{"a", "b", "c"},
			remove:   "c",
			expected: []string{"a", "b"},
		},
		{
			name:     "element not in slice",
			slice:    []string{"a", "b", "c"},
			remove:   "d",
			expected: []string{"a", "b", "c"},
		},
		{
			name:     "empty slice",
			slice:    []string{},
			remove:   "a",
			expected: []string{},
		},
		{
			name:     "single element slice",
			slice:    []string{"a"},
			remove:   "a",
			expected: []string{},
		},
		{
			name:     "duplicate elements - removes all",
			slice:    []string{"a", "b", "a", "c"},
			remove:   "a",
			expected: []string{"b", "c"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := removeString(tt.slice, tt.remove)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// fakeOCI describes how the fake OCI runtime script answers each subcommand.
type fakeOCI struct {
	createRC int
	startRC  int
	stateOut string
	stateRC  int
}

// stateRunning is the `state` answer of a running container with PID 4242.
const stateRunning = `{"pid":4242,"status":"running"}`

// writeFakeOCI writes an executable OCI runtime stand-in into a temp dir and
// returns its path. Every subcommand other than create, start and state
// succeeds silently.
func writeFakeOCI(t *testing.T, f fakeOCI) string {
	t.Helper()

	script := fmt.Sprintf("#!/bin/sh\ncase \"$1\" in\n"+
		"create) exit %d ;;\n"+
		"start) exit %d ;;\n"+
		"state) printf '%%s' '%s'; exit %d ;;\n"+
		"esac\nexit 0\n", f.createRC, f.startRC, f.stateOut, f.stateRC)

	path := filepath.Join(t.TempDir(), "fake-oci")
	require.NoError(t, os.WriteFile(path, []byte(script), 0o755))
	return path
}

// testRuntimeConfig returns a runtime configuration rooted in a temp dir.
func testRuntimeConfig(t *testing.T, ociRuntime string) *RuntimeConfig {
	t.Helper()

	dir := t.TempDir()
	return &RuntimeConfig{
		Root:            dir + "/root",
		RunRoot:         dir + "/run",
		TmpDir:          dir + "/tmp",
		GraphDriverName: "vfs",
		StaticDir:       dir + "/static",
		VolumePath:      dir + "/volumes",
		OCIRuntime:      ociRuntime,
		ImageStorePath:  dir + "/images",
	}
}

// newFakeOCIRuntime builds a Runtime whose OCI runtime is the fake script.
func newFakeOCIRuntime(t *testing.T, f fakeOCI) *Runtime {
	t.Helper()

	rt, err := NewRuntime(context.Background(), testRuntimeConfig(t, writeFakeOCI(t, f)))
	require.NoError(t, err)
	return rt
}

// requireContainerOp asserts err is a ContainerError for the given operation.
func requireContainerOp(t *testing.T, err error, op string) {
	t.Helper()

	var cerr *ContainerError
	require.ErrorAs(t, err, &cerr)
	assert.Equal(t, op, cerr.Operation)
}

func TestRuntimeStartContainer_FakeOCI(t *testing.T) {
	tests := []struct {
		name    string
		oci     fakeOCI
		wantOp  string
		wantPID int
	}{
		{name: "started", oci: fakeOCI{stateOut: stateRunning}, wantPID: 4242},
		{name: "pid unreadable", oci: fakeOCI{stateOut: "not-json"}, wantPID: 0},
		{name: "create fails", oci: fakeOCI{createRC: 1}, wantOp: "create"},
		{name: "start fails", oci: fakeOCI{startRC: 1}, wantOp: "start"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt := newFakeOCIRuntime(t, tt.oci)
			id := createTestContainer(t, rt, "start-"+strings.ReplaceAll(tt.name, " ", "-"))

			err := rt.StartContainer(context.Background(), id)
			state, lerr := rt.lookupContainer(id)
			require.NoError(t, lerr)

			if tt.wantOp != "" {
				requireContainerOp(t, err, tt.wantOp)
				assert.Equal(t, ContainerStateCreated, state.State)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, ContainerStateRunning, state.State)
			assert.Equal(t, tt.wantPID, state.PID)
			assert.NotNil(t, state.StartedAt)
		})
	}
}

func TestRuntimeStartContainer_UnknownContainer(t *testing.T) {
	rt := newFakeOCIRuntime(t, fakeOCI{stateOut: stateRunning})

	err := rt.StartContainer(context.Background(), "missing")
	require.ErrorIs(t, err, ErrContainerNotFound)
}

func TestRuntimeStateQueries_FakeOCI(t *testing.T) {
	tests := []struct {
		name        string
		oci         fakeOCI
		wantRunning bool
		wantPID     int
		wantPIDErr  bool
		wantExit    int
	}{
		{name: "running", oci: fakeOCI{stateOut: stateRunning}, wantRunning: true, wantPID: 4242, wantExit: 0},
		{name: "stopped", oci: fakeOCI{stateOut: `{"pid":7,"status":"stopped"}`}, wantPID: 7, wantExit: 0},
		{name: "invalid json", oci: fakeOCI{stateOut: "garbage"}, wantPIDErr: true, wantExit: -1},
		{name: "state fails", oci: fakeOCI{stateRC: 1}, wantPIDErr: true, wantExit: -1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt := newFakeOCIRuntime(t, tt.oci)
			ctx := context.Background()

			assert.Equal(t, tt.wantRunning, rt.isContainerRunning(ctx, "c1"))

			pid, err := rt.getContainerPID(ctx, "c1")
			if tt.wantPIDErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantPID, pid)

			assert.Equal(t, tt.wantExit, rt.getContainerExitCode(ctx, "c1"))
		})
	}
}

func TestRuntimeRemoveContainer_FakeOCI(t *testing.T) {
	tests := []struct {
		name      string
		oci       fakeOCI
		force     bool
		wantState ContainerState
	}{
		{name: "running and forced is stopped first", oci: fakeOCI{stateOut: stateRunning}, force: true, wantState: ContainerStateStopped},
		{name: "running not forced", oci: fakeOCI{stateOut: stateRunning}, wantState: ContainerStateCreated},
		{name: "not running and forced", oci: fakeOCI{stateRC: 1}, force: true, wantState: ContainerStateCreated},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The stop's grace wait sees the container exit at once.
			fakeContainerRunning(t, 0)
			rt := newFakeOCIRuntime(t, tt.oci)
			name := "rm-" + strings.ReplaceAll(tt.name, " ", "-")
			id := createTestContainer(t, rt, name)
			state, err := rt.lookupContainer(id)
			require.NoError(t, err)

			require.NoError(t, rt.RemoveContainer(context.Background(), name, tt.force))

			assert.Equal(t, tt.wantState, state.State)
			assert.NoDirExists(t, state.BundleDir)
			_, err = rt.InspectContainer(context.Background(), id)
			require.ErrorIs(t, err, ErrContainerNotFound)
			_, err = rt.InspectContainer(context.Background(), name)
			require.ErrorIs(t, err, ErrContainerNotFound)
		})
	}
}

func TestRuntimeRemoveContainer_UnknownContainer(t *testing.T) {
	rt := newFakeOCIRuntime(t, fakeOCI{})

	err := rt.RemoveContainer(context.Background(), "missing", true)
	require.ErrorIs(t, err, ErrContainerNotFound)
}

func TestRuntimeListContainers_FiltersRunningAndDeduplicates(t *testing.T) {
	rt := newFakeOCIRuntime(t, fakeOCI{stateOut: stateRunning})
	ctx := context.Background()
	runningID := createTestContainer(t, rt, "list-running")
	createdID := createTestContainer(t, rt, "list-created")
	require.NoError(t, rt.StartContainer(ctx, runningID))

	all, err := rt.ListContainers(ctx, true)
	require.NoError(t, err)
	ids := make([]string, 0, len(all))
	for _, s := range all {
		ids = append(ids, s.ID)
	}
	assert.ElementsMatch(t, []string{runningID, createdID}, ids)

	running, err := rt.ListContainers(ctx, false)
	require.NoError(t, err)
	require.Len(t, running, 1)
	assert.Equal(t, runningID, running[0].ID)
}

func TestRuntimeInspectContainer_ByIDAndName(t *testing.T) {
	rt := newFakeOCIRuntime(t, fakeOCI{})
	id := createTestContainer(t, rt, "inspect-me")

	byID, err := rt.InspectContainer(context.Background(), id)
	require.NoError(t, err)
	byName, err := rt.InspectContainer(context.Background(), "inspect-me")
	require.NoError(t, err)
	assert.Same(t, byID, byName)

	_, err = rt.InspectContainer(context.Background(), "nope")
	require.ErrorIs(t, err, ErrContainerNotFound)
}

// fakeImageTool puts an executable named tool on a fresh PATH. The script
// appends its arguments to the returned log file and exits with rc.
func fakeImageTool(t *testing.T, binDir, tool string, rc int) string {
	t.Helper()

	logPath := filepath.Join(binDir, tool+".log")
	script := fmt.Sprintf("#!/bin/sh\necho \"$@\" >> '%s'\nexit %d\n", logPath, rc)
	require.NoError(t, os.WriteFile(filepath.Join(binDir, tool), []byte(script), 0o755))
	return logPath
}

func readToolLog(t *testing.T, path string) string {
	t.Helper()

	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	require.NoError(t, err)
	return strings.TrimSpace(string(data))
}

func TestRuntimePullImage_ToolFallbacks(t *testing.T) {
	tests := []struct {
		name      string
		podmanRC  int // -1: no podman on PATH
		skopeoRC  int // -1: no skopeo on PATH
		wantErr   bool
		wantStore bool
	}{
		{name: "podman pulls", podmanRC: 0, skopeoRC: -1},
		{name: "podman fails then skopeo copies", podmanRC: 1, skopeoRC: 0, wantStore: true},
		{name: "skopeo only", podmanRC: -1, skopeoRC: 0, wantStore: true},
		{name: "both fail", podmanRC: 1, skopeoRC: 1, wantErr: true, wantStore: true},
		{name: "no tools", podmanRC: -1, skopeoRC: -1, wantErr: true},
	}

	const ref = "docker.io/library/alpine:3.20"
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt := newFakeOCIRuntime(t, fakeOCI{})
			binDir := t.TempDir()
			t.Setenv("PATH", binDir)

			var podmanLog, skopeoLog string
			if tt.podmanRC >= 0 {
				podmanLog = fakeImageTool(t, binDir, "podman", tt.podmanRC)
			}
			if tt.skopeoRC >= 0 {
				skopeoLog = fakeImageTool(t, binDir, "skopeo", tt.skopeoRC)
			}

			err := rt.PullImage(context.Background(), ref)
			if tt.wantErr {
				require.ErrorIs(t, err, ErrImagePullFailed)
			} else {
				require.NoError(t, err)
			}

			destDir := filepath.Join(rt.Config().ImageStorePath, sanitizeImageName(ref))
			if tt.wantStore {
				assert.DirExists(t, destDir)
				assert.Equal(t, "copy docker://"+ref+" dir:"+destDir, readToolLog(t, skopeoLog))
			} else {
				assert.NoDirExists(t, destDir)
			}
			if podmanLog != "" {
				assert.Equal(t, "pull "+ref, readToolLog(t, podmanLog))
			}
		})
	}
}

func TestRuntimeRemoveImage_PodmanAndLocalStore(t *testing.T) {
	const ref = "registry.local/app:1"

	tests := []struct {
		name       string
		podmanRC   int // -1: no podman on PATH
		force      bool
		wantArgs   string
		wantStored bool
	}{
		{name: "podman removes with force", podmanRC: 0, force: true, wantArgs: "rmi -f " + ref, wantStored: true},
		{name: "podman removes", podmanRC: 0, wantArgs: "rmi " + ref, wantStored: true},
		{name: "podman fails, local store removed", podmanRC: 1, wantArgs: "rmi " + ref},
		{name: "no podman, local store removed", podmanRC: -1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt := newFakeOCIRuntime(t, fakeOCI{})
			binDir := t.TempDir()
			t.Setenv("PATH", binDir)
			var podmanLog string
			if tt.podmanRC >= 0 {
				podmanLog = fakeImageTool(t, binDir, "podman", tt.podmanRC)
			}
			destDir := filepath.Join(rt.Config().ImageStorePath, sanitizeImageName(ref))
			require.NoError(t, os.MkdirAll(destDir, 0o755))

			require.NoError(t, rt.RemoveImage(context.Background(), ref, tt.force))

			if tt.wantStored {
				assert.DirExists(t, destDir)
			} else {
				assert.NoDirExists(t, destDir)
			}
			if podmanLog != "" {
				assert.Equal(t, tt.wantArgs, readToolLog(t, podmanLog))
			}
		})
	}
}

func TestGenerateOCIConfig_ResourcesMountsDevicesAndCaps(t *testing.T) {
	rt := newFakeOCIRuntime(t, fakeOCI{})
	cfg := &ContainerConfig{
		Name:      "oci",
		Image:     "alpine",
		TPMAccess: true,
		Mounts: []Mount{
			{Source: "/data", Target: "/mnt/data", Type: "bind", ReadOnly: true, Options: []string{"rbind"}},
		},
		Resources: &ResourceLimits{
			MemoryLimit:       512,
			MemoryReservation: 256,
			MemorySwap:        1024,
			CPUShares:         100,
			CPUQuota:          50000,
			CPUPeriod:         100000,
			PidsLimit:         64,
		},
		CapAdd:  []string{"SYS_ADMIN", "CAP_NET_ADMIN"},
		CapDrop: []string{"KILL", "CAP_CHOWN"},
	}

	oci := rt.generateOCIConfig(cfg, "/rootfs")

	mount := oci.Mounts[len(oci.Mounts)-1]
	assert.Equal(t, ociMount{Destination: "/mnt/data", Type: "bind", Source: "/data", Options: []string{"rbind", "ro"}}, mount)

	require.Len(t, oci.Linux.Devices, 1)
	assert.Equal(t, ociLinuxDevice{Path: TPMDevicePath, Type: "c", Major: 10, Minor: 224}, oci.Linux.Devices[0])

	res := oci.Linux.Resources
	require.NotNil(t, res)
	assert.Equal(t, int64(512), *res.Memory.Limit)
	assert.Equal(t, int64(256), *res.Memory.Reservation)
	assert.Equal(t, int64(1024), *res.Memory.Swap)
	assert.Equal(t, uint64(100), *res.CPU.Shares)
	assert.Equal(t, int64(50000), *res.CPU.Quota)
	assert.Equal(t, uint64(100000), *res.CPU.Period)
	assert.Equal(t, int64(64), res.Pids.Limit)

	caps := oci.Process.Capabilities
	for _, set := range [][]string{caps.Bounding, caps.Effective, caps.Permitted} {
		assert.Contains(t, set, "CAP_SYS_ADMIN")
		assert.Contains(t, set, "CAP_NET_ADMIN")
		assert.NotContains(t, set, "CAP_KILL")
		assert.NotContains(t, set, "CAP_CHOWN")
	}
}

func TestGenerateOCIConfig_PrivilegedHasNoCapabilitySet(t *testing.T) {
	rt := newFakeOCIRuntime(t, fakeOCI{})

	oci := rt.generateOCIConfig(&ContainerConfig{
		Name:       "priv",
		Image:      "alpine",
		Privileged: true,
		Resources:  &ResourceLimits{CPUQuota: 1000},
	}, "/rootfs")

	assert.Nil(t, oci.Process.Capabilities)
	assert.False(t, oci.Process.NoNewPrivileges)
	assert.Empty(t, oci.Linux.Devices)
	assert.Nil(t, oci.Linux.Resources.Memory)
	assert.Nil(t, oci.Linux.Resources.CPU.Shares)
	assert.Nil(t, oci.Linux.Resources.CPU.Period)
	assert.Nil(t, oci.Linux.Resources.Pids)
}
