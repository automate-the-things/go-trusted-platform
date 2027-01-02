package bootstrap

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// TestRunSecretsMigrate_SaysTheValuesAreNotStored checks that a migration, a
// dry run and the help say that the values are not stored in the secret store.
func TestRunSecretsMigrate_SaysTheValuesAreNotStored(t *testing.T) {
	const notStored = "[WARNING] The secret values are not stored"

	for _, format := range []cli.OutputFormat{cli.OutputFormatTable, cli.OutputFormatJSON} {
		for name, dryRun := range map[string]bool{"migration": false, "dry run": true} {
			t.Run(string(format)+" "+name, func(t *testing.T) {
				path, _ := migrateFixture(t)
				flags := newSocketFlags(t, format, &fakeKMSServer{})

				var err error
				out := captureStdout(t, func() {
					err = runSecretsMigrate(flags, &secretsMigrateFlags{configPath: path, keyID: testMigrateKey, dryRun: dryRun})
				})
				require.NoError(t, err)
				assert.Equal(t, 1, strings.Count(out, notStored), out)
				assert.NotContains(t, out, "  Stored in KMS")
			})
		}
	}

	t.Run("help", func(t *testing.T) {
		cmd := newSecretsMigrateCommand(func() *cli.CommonFlags { return &cli.CommonFlags{} })
		assert.Contains(t, cmd.Long, "does not store the secret values")
		assert.NotContains(t, cmd.Long, "Encrypts and stores")
		assert.NotContains(t, cmd.Long, "Verifies all migrated secrets can be resolved")
		assert.NotContains(t, cmd.Short, "storage")
	})
}
