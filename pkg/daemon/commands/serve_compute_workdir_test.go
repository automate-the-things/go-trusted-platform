package commands

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
)

// A node that sets compute.work_dir gets it: an unprivileged daemon (the
// web e2e harness) keeps its compute state under its own directory.
func TestComputeOrchestratorConfig_WorkDirFromConfig(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "compute")
	a := &app.App{ComputeConfig: &compute.OrchestratorConfig{WorkDir: dir}}

	cfg := computeOrchestratorConfig(a, "/run/openvswitch/db.sock")
	require.NotNil(t, cfg)
	assert.Equal(t, dir, cfg.WorkDir)
	assert.Equal(t, "/run/openvswitch/db.sock", cfg.OVSSocketPath)
	assert.Equal(t, compute.ComputeTypeContainer, cfg.Type)
}

func TestComputeOrchestratorConfig_WorkDirDefault(t *testing.T) {
	const want = "/var/lib/platformd/compute"
	cases := []struct {
		name string
		app  *app.App
	}{
		{name: "nil app", app: nil},
		{name: "nil compute config", app: &app.App{}},
		{name: "work_dir unset", app: &app.App{ComputeConfig: &compute.OrchestratorConfig{Provider: compute.ProviderKind("no-such-provider")}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := computeOrchestratorConfig(tc.app, "")
			require.NotNil(t, cfg)
			assert.Equal(t, want, cfg.WorkDir)
			if tc.app != nil && tc.app.ComputeConfig != nil {
				assert.Equal(t, tc.app.ComputeConfig.Provider, cfg.Provider, "the provider is still copied")
			}
		})
	}
}
