package commands

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

func TestLoadSealPCRsFromConfig_Seams(t *testing.T) {
	installerConfig := func() string {
		return filepath.Join(installerMountPoint, "etc", "trusted-platform", "config.yaml")
	}

	t.Run("an unparsable installer config falls through to the root config", func(t *testing.T) {
		withHostSeams(t)
		writeTestFile(t, installerConfig(), "seal-pcrs: [unterminated\n")
		writeTestFile(t, rootConfigPath, "seal-pcrs: [7, 9]\n")

		pcrs, err := loadSealPCRsFromConfig(logging.DefaultLogger())
		require.NoError(t, err)
		assert.Equal(t, []uint{7, 9}, pcrs)
	})

	t.Run("a config without seal-pcrs is a typed error naming both paths", func(t *testing.T) {
		withHostSeams(t)
		writeTestFile(t, installerConfig(), "secure-wipe-passes: 3\n")

		pcrs, err := loadSealPCRsFromConfig(logging.DefaultLogger())
		assert.Nil(t, pcrs)
		var msgErr *MessageError
		require.ErrorAs(t, err, &msgErr)
		assert.Contains(t, msgErr.Msg, installerConfig())
		assert.Contains(t, msgErr.Msg, rootConfigPath)
	})
}
