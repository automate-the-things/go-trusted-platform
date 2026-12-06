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

//go:build integration

package tpm

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestIdentityCLI drives the IDevIDService operations of row #2055 through
// the built platformctl against the suite's platformd. The file name sorts
// before multiprotocol_test.go, so it runs before TestTPMMultiProtocol's
// lifecycle clears the TPM.
//
// These subtests are the read-only ones: they change no identity key and no
// certificate on the shared daemon. The stateful subtests (IAK generate, CSR,
// install, delete refusal, IDevID install, LDevID create) wait until the
// daemon's identity state at start is pinned (docs/plans/2055.md, Risks).
func TestIdentityCLI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	var adapter IdentityCommands = NewCLIAdapter()
	require.NoError(t, adapter.Setup(ctx), "the CLI adapter must find platformctl and write its config")
	defer func() {
		if err := adapter.Teardown(); err != nil {
			t.Logf("Warning: teardown error for %s: %v", adapter.Name(), err)
		}
	}()

	t.Run("Status", func(t *testing.T) {
		status, err := adapter.Status(ctx)
		require.NoError(t, err)
		for _, name := range []string{"IAK", "IDevID"} {
			row, ok := status.Object(name)
			require.True(t, ok, "tpm status lists the %s row", name)
			// HasIAK and HasIDevID answered: a failed call fills Error.
			assert.Empty(t, row.Error, "tpm status %s row", name)
			if !row.HandlePresent {
				assert.NotEmpty(t, row.Note, "an absent %s row names its remedy", name)
			}
		}
	})

	t.Run("DeviceAttributes", func(t *testing.T) {
		attrs, err := adapter.DeviceAttributes(ctx)
		require.NoError(t, err)
		assert.NotEmpty(t, attrs.Manufacturer, "GetDeviceAttributes returns the TPM manufacturer")
	})

	t.Run("Flush", func(t *testing.T) {
		flush, err := adapter.Flush(ctx)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, flush.FlushedCount, int64(0))

		// The daemon answers a second flush too: nothing is left to break.
		_, err = adapter.Flush(ctx)
		require.NoError(t, err)
	})
}
