package tpm

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSyncAndReboot_WritesBufferedDataFirst checks that buffered data is
// written before the restart is triggered.
func TestSyncAndReboot_WritesBufferedDataFirst(t *testing.T) {
	trigger := filepath.Join(t.TempDir(), "trigger")
	require.NoError(t, os.WriteFile(trigger, nil, 0o600))

	synced := 0
	require.NoError(t, syncAndReboot(func() {
		synced++
		got, err := os.ReadFile(trigger)
		require.NoError(t, err)
		assert.Empty(t, got, "no restart before the sync")
	}, trigger))

	assert.Equal(t, 1, synced)
	got, err := os.ReadFile(trigger)
	require.NoError(t, err)
	assert.Equal(t, "b", string(got))
}

// TestSyncAndReboot_ReportsATriggerItCannotWrite checks that a restart that
// could not be triggered is an error.
func TestSyncAndReboot_ReportsATriggerItCannotWrite(t *testing.T) {
	err := syncAndReboot(func() {}, filepath.Join(t.TempDir(), "missing-dir", "trigger"))
	require.ErrorIs(t, err, os.ErrNotExist)
}
