package bootstrap

import (
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

func TestSecretsCommands_MissingConfigFailsToRead(t *testing.T) {
	tests := []struct {
		name string
		cmd  func(getFlags func() *cli.CommonFlags) *cobra.Command
	}{
		{name: "status", cmd: newSecretsStatusCommand},
		{name: "verify", cmd: newSecretsVerifyCommand},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			flags := newSocketFlags(t, cli.OutputFormatTable, nil)
			missing := filepath.Join(t.TempDir(), "missing.yaml")
			err := cov964Execute(tt.cmd(func() *cli.CommonFlags { return flags }), "--config", missing)
			var readErr ErrConfigFileReadFailed
			require.ErrorAs(t, err, &readErr)
			assert.Equal(t, missing, readErr.Path)
		})
	}
}

func TestSecretsResolveCommand_UnknownSchemeIsInvalid(t *testing.T) {
	getFlags := func() *cli.CommonFlags { return &cli.CommonFlags{} }
	err := cov964Execute(newSecretsResolveCommand(getFlags), "plain-value")
	var uriErr ErrInvalidSecretURI
	require.ErrorAs(t, err, &uriErr)
	assert.Equal(t, "plain-value", uriErr.URI)
}
