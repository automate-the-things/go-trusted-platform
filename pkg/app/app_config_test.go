package app

import (
	"os"
	"path/filepath"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

func TestCoverage964b_ParsePINsFromConfig(t *testing.T) {
	a := &App{
		Logger:           logging.DefaultLogger(),
		DebugFlag:        true,
		DebugSecretsFlag: true,
		PlatformConfig:   &PlatformInitConfig{SOPin: "config-so-pin", UserPin: xkmssdk.DEFAULT_PASSWORD},
	}
	so, user, err := a.ParsePINs(nil, nil)
	require.NoError(t, err)
	require.Equal(t, []byte("config-so-pin"), so.Bytes())
	require.NotEqual(t, []byte(xkmssdk.DEFAULT_PASSWORD), user.Bytes(), "the default user PIN is replaced")
	require.NotEmpty(t, user.Bytes())
}

func TestCoverage964b_InitConfig(t *testing.T) {
	t.Cleanup(viper.Reset)
	t.Setenv("HOME", t.TempDir())

	t.Run("no config file", func(t *testing.T) {
		viper.Reset()
		a := &App{PlatformDir: t.TempDir(), ConfigDir: t.TempDir()}
		err := a.initConfig("unit")
		require.ErrorAs(t, err, new(viper.ConfigFileNotFoundError))
	})
	t.Run("malformed config file", func(t *testing.T) {
		viper.Reset()
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("platform: [unterminated\n"), 0o600))
		a := &App{PlatformDir: t.TempDir(), ConfigDir: dir}
		err := a.initConfig("unit")
		require.ErrorAs(t, err, new(viper.ConfigParseError))
	})
}

func TestCoverage964d_AssertNoUnresolvedKMSURI(t *testing.T) {
	assert.NoError(t, assertNoUnresolvedKMSURI("tpm.password", ""))
	assert.NoError(t, assertNoUnresolvedKMSURI("tpm.password", "plain-secret"))

	err := assertNoUnresolvedKMSURI("tpm.password", "KMS://vault/so-pin")
	var msg *MessageError
	require.ErrorAs(t, err, &msg)
	assert.Contains(t, msg.Msg, "tpm.password")
	assert.Contains(t, msg.Msg, `"KMS://vault/so-pin"`, "the scheme match is case-insensitive")
}
