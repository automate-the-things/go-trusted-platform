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

package container

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	runtime "github.com/jeremyhahn/go-trusted-platform/pkg/compute/container"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/podman"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// writingOCI stands in for the OCI runtime. Its container writes a line to each
// output at once, and another one to each when the file go is there; then it
// ends. DIR is the directory of the files.
const writingOCI = `#!/bin/sh
case "$1" in
create)
	echo "to stdout"
	echo "to stderr" >&2
	(
		while [ ! -e DIR/go ]; do sleep 0.05; done
		echo "more to stdout"
		echo "more to stderr" >&2
		: > DIR/done
	) &
	;;
state)
	if [ -e DIR/done ]; then
		echo '{"pid":4242,"status":"stopped"}'
	else
		echo '{"pid":4242,"status":"running"}'
	fi
	;;
esac
`

// startWriter starts a container of writingOCI behind the daemon's compute
// service. goOn lets the container write its second lines and end.
func startWriter(t *testing.T) (svc *daemon.ComputeGRPCService, id string, goOn func()) {
	t.Helper()
	dir := t.TempDir()
	oci := filepath.Join(dir, "oci")
	require.NoError(t, os.WriteFile(oci, []byte(strings.ReplaceAll(writingOCI, "DIR", dir)), 0o755))

	manager, err := podman.NewPodmanManager(&podman.ManagerConfig{
		Runtime: &podman.RuntimeConfig{
			Root:            dir + "/root",
			RunRoot:         dir + "/run",
			TmpDir:          dir + "/tmp",
			GraphDriverName: "vfs",
			StaticDir:       dir + "/static",
			VolumePath:      dir + "/volumes",
			OCIRuntime:      oci,
			ImageStorePath:  dir + "/images",
		},
		MaxContainers: 1,
	})
	require.NoError(t, err)
	require.NoError(t, manager.Initialize(t.Context()))
	engine, err := runtime.NewOrchestrator(runtime.OrchestratorConfig{Logger: slog.New(slog.DiscardHandler)},
		runtime.WithPodmanBackend(runtime.NewEmbeddedPodmanAdapter(manager)))
	require.NoError(t, err)
	logger := logging.DefaultLogger()
	orch, err := runtime.NewComputeOrchestrator(&compute.OrchestratorConfig{
		Type:            compute.ComputeTypeContainer,
		WorkDir:         dir,
		DefaultMemory:   512,
		DefaultCPUs:     1,
		DefaultDiskSize: "10G",
		MaxInstances:    1,
		NetworkBridge:   "br-int",
	}, logger, runtime.WithComputeEngine(engine))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, orch.Close()) })

	instance, err := orch.Create(t.Context(), &entities.DeviceProfile{
		Name:  "writer",
		Model: "container:image=docker.io/library/busybox:latest",
	})
	require.NoError(t, err)
	require.NoError(t, orch.Start(t.Context(), instance.ID))
	goOn = func() { assert.NoError(t, os.WriteFile(filepath.Join(dir, "go"), nil, 0o600)) }
	t.Cleanup(func() {
		goOn()
		assert.Eventually(t, func() bool {
			_, err := os.Stat(filepath.Join(dir, "done"))
			return err == nil
		}, 10*time.Second, 20*time.Millisecond, "the container never ended")
	})
	return daemon.NewComputeGRPCService(logger, orch), instance.ID, goOn
}

// What a container writes to stdout and to stderr is captured, and the flags of
// the command choose between the two, in a read and in a followed log.
func TestLogsCommand_SelectsTheOutputOfAContainer(t *testing.T) {
	for name, tc := range map[string]struct {
		flags       []string
		first, more []string
	}{
		"both":   {nil, []string{"to stdout", "to stderr"}, []string{"more to stdout", "more to stderr"}},
		"stdout": {[]string{"--stdout"}, []string{"to stdout"}, []string{"more to stdout"}},
		"stderr": {[]string{"--stderr"}, []string{"to stderr"}, []string{"more to stderr"}},
	} {
		t.Run(name, func(t *testing.T) {
			svc, id, goOn := startWriter(t)
			flags := serveLogs(t, svc, cli.OutputFormatTable)
			args := append([]string{id}, tc.flags...)

			out, err := runLogsCommand(t, flags, args...)
			require.NoError(t, err)
			assert.Equal(t, strings.Join(tc.first, "\n")+"\n", out, "read")

			later := time.AfterFunc(300*time.Millisecond, goOn)
			defer later.Stop()
			out, err = runLogsCommand(t, flags, append(args, "--follow")...)
			require.NoError(t, err)
			assert.ElementsMatch(t, append(tc.first, tc.more...), strings.Split(strings.TrimSuffix(out, "\n"), "\n"), "followed")
		})
	}
}
