package kms

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// TestCryptoHash_RefusesAnUnknownFormat checks that an unknown --format is
// refused in every output format, and that the default is labelled hex.
func TestCryptoHash_RefusesAnUnknownFormat(t *testing.T) {
	flags := startKMSServer964(t, newFakeKMSServer964())
	in := inputFile964(t, "payload")

	for _, output := range []cli.OutputFormat{cli.OutputFormatJSON, cli.OutputFormatYAML, cli.OutputFormatTable} {
		t.Run(string(output), func(t *testing.T) {
			out, err := capture964(t, func() error {
				return runCryptoHash(flags(output), &hashFlags{inputPath: in, algorithm: "sha256", format: "base32"})
			})
			require.ErrorContains(t, err, `invalid --format "base32"`)
			assert.Empty(t, out)
		})
	}

	out, err := capture964(t, func() error {
		return runCryptoHash(flags(cli.OutputFormatJSON), &hashFlags{inputPath: in, algorithm: "sha256"})
	})
	require.NoError(t, err)
	got := json964(t, out)
	assert.Equal(t, "deadbeef", got["hash"])
	assert.Equal(t, "hex", got["format"])
}
