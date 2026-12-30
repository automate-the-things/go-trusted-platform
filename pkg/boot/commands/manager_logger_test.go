package commands

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInitializeLogger_FileModeSeam(t *testing.T) {
	t.Run("recovery logs to a file in the log directory", func(t *testing.T) {
		withHostSeams(t)
		logger, err := InitializeLogger("recovery", true, false)
		require.NoError(t, err)
		require.NotNil(t, logger)
		_, statErr := os.Stat(filepath.Join(platformLogDir, "recovery.log"))
		assert.NoError(t, statErr)
	})

	t.Run("an unwritable log directory falls back to the console", func(t *testing.T) {
		dir := withHostSeams(t)
		blocker := filepath.Join(dir, "blocker")
		writeTestFile(t, blocker, "a file, not a directory")
		setFlag(t, &platformLogDir, filepath.Join(blocker, "log"))

		logger, err := InitializeLogger("recovery", false, true)
		require.NoError(t, err)
		assert.NotNil(t, logger)
	})
}
