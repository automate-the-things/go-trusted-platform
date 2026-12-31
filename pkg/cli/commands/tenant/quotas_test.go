package tenant

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// TestRunQuotasSet_AllGroupsMergeExisting sets one field in every quota
// group and asserts the server receives the new value while the fields the
// caller left alone keep the tenant's existing limits.
func TestRunQuotasSet_AllGroupsMergeExisting(t *testing.T) {
	srv, flags := startTenantServer(t)

	for _, format := range []cli.OutputFormat{cli.OutputFormatTable, cli.OutputFormatYAML} {
		name := "merge-" + string(format)
		f := flags(format)
		require.NoError(t, runTenantCreate(f, &createTenantOptions{
			Name: name, MaxVMs: 5, MaxBridges: 2, MaxVolumesGB: 10,
		}))

		require.NoError(t, runQuotasSet(f, name, &quotasSetOptions{
			MaxContainers: 4, setMaxContainers: true,
			MaxVCPUs: 8, setMaxVCPUs: true,
			MaxMemoryGB: 3, setMaxMemoryGB: true,
			MaxPorts: 16, setMaxPorts: true,
			MaxBandwidthMbps: 100, setMaxBandwidthMbps: true,
			MaxSnapshots: 6, setMaxSnapshots: true,
		}))

		srv.mu.Lock()
		got, err := srv.byName(name)
		srv.mu.Unlock()
		require.NoError(t, err)

		compute := got.GetComputeQuota()
		assert.Equal(t, int64(5), compute.GetMaxVms(), "untouched MaxVMs keeps the existing limit")
		assert.Equal(t, int64(4), compute.GetMaxContainers())
		assert.Equal(t, int64(8), compute.GetMaxVcpus())
		assert.Equal(t, int64(3*1024), compute.GetMaxMemoryMb(), "memory is given in GB and sent in MB")

		network := got.GetNetworkQuota()
		assert.Equal(t, int64(2), network.GetMaxBridges(), "untouched MaxBridges keeps the existing limit")
		assert.Equal(t, int64(16), network.GetMaxPorts())
		assert.Equal(t, int64(100), network.GetMaxBandwidthMbps())

		storage := got.GetStorageQuota()
		assert.Equal(t, int64(10), storage.GetMaxVolumesGb(), "untouched MaxVolumesGB keeps the existing limit")
		assert.Equal(t, int64(6), storage.GetMaxSnapshots())
	}
}

// TestRunQuotasSet_OverridesEveryField asserts each explicitly set flag
// replaces the existing limit.
func TestRunQuotasSet_OverridesEveryField(t *testing.T) {
	srv, flags := startTenantServer(t)
	f := flags(cli.OutputFormatJSON)
	require.NoError(t, runTenantCreate(f, &createTenantOptions{
		Name: "override", MaxVMs: 5, MaxBridges: 2, MaxVolumesGB: 10,
	}))

	require.NoError(t, runQuotasSet(f, "override", &quotasSetOptions{
		MaxVMs: 9, setMaxVMs: true,
		MaxBridges: 7, setMaxBridges: true,
		MaxVolumesGB: 50, setMaxVolumesGB: true,
	}))

	srv.mu.Lock()
	got, err := srv.byName("override")
	srv.mu.Unlock()
	require.NoError(t, err)
	assert.Equal(t, int64(9), got.GetComputeQuota().GetMaxVms())
	assert.Equal(t, int64(7), got.GetNetworkQuota().GetMaxBridges())
	assert.Equal(t, int64(50), got.GetStorageQuota().GetMaxVolumesGb())
}

// TestRunQuotasSet_InvalidOutputFormat asserts an unknown output format is
// reported as a typed error after the update.
func TestRunQuotasSet_InvalidOutputFormat(t *testing.T) {
	_, flags := startTenantServer(t)
	require.NoError(t, runTenantCreate(flags(cli.OutputFormatJSON), &createTenantOptions{Name: "fmt"}))

	err := runQuotasSet(flags(cli.OutputFormat("xml")), "fmt", &quotasSetOptions{MaxVMs: 1, setMaxVMs: true})
	var want cli.ErrInvalidOutputFormat
	require.ErrorAs(t, err, &want)
	assert.Equal(t, "xml", want.Format)
}
