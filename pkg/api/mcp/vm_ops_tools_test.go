package mcp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// vmAmountProvider records the amounts the VM tools hand to the provider.
type vmAmountProvider struct {
	*computeRecordingProvider
	amounts []uint64
}

func (p *vmAmountProvider) VMDiskAttach(_ context.Context, _ string, spec VMDiskAttachSpec) (interface{}, error) {
	p.amounts = append(p.amounts, spec.SizeGB)
	return map[string]interface{}{}, nil
}

func (p *vmAmountProvider) VMMigrate(_ context.Context, _, _ string, _ bool, bandwidthMbps uint64) (interface{}, error) {
	p.amounts = append(p.amounts, bandwidthMbps)
	return map[string]interface{}{}, nil
}

// TestVMToolAmounts checks that a disk size and a migration bandwidth reach
// the provider as given, and that a negative one is refused before it does.
func TestVMToolAmounts(t *testing.T) {
	tools := []struct {
		name   string
		amount string
		args   map[string]interface{}
	}{
		{"vm_disk_attach", "size_gb", map[string]interface{}{"vm_id": "vm-1", "path": "/disk.qcow2"}},
		{"vm_migrate", "bandwidth_mbps", map[string]interface{}{"vm_id": "vm-1", "destination_host": "node-2"}},
	}
	for _, tool := range tools {
		call := func(amount interface{}) (*vmAmountProvider, error) {
			args := map[string]interface{}{}
			for k, v := range tool.args {
				args[k] = v
			}
			if amount != nil {
				args[tool.amount] = amount
			}
			provider := &vmAmountProvider{computeRecordingProvider: &computeRecordingProvider{mockServiceProvider: newMockServiceProvider()}}
			registry := NewToolRegistry(provider, newTestLogger())
			_, err := registry.ExecuteTool(context.Background(), tool.name, args)
			return provider, err
		}

		t.Run(tool.name+"/negative", func(t *testing.T) {
			provider, err := call(float64(-1))

			var invalid ErrInvalidArgument
			require.ErrorAs(t, err, &invalid)
			assert.Contains(t, invalid.Msg, tool.amount)
			assert.Empty(t, provider.amounts, "a refused call must not reach the provider")
		})
		t.Run(tool.name+"/positive", func(t *testing.T) {
			provider, err := call(float64(20))
			require.NoError(t, err)
			assert.Equal(t, []uint64{20}, provider.amounts)
		})
		t.Run(tool.name+"/absent", func(t *testing.T) {
			provider, err := call(nil)
			require.NoError(t, err)
			assert.Equal(t, []uint64{0}, provider.amounts)
		})
	}
}
