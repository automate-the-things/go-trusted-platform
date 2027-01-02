package kms

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// TestCryptoRandom_RefusesAFormatTheOutputCannotCarry checks that raw bytes
// are refused in the text fields of JSON and YAML, that an unknown --format is
// refused everywhere, and that the default is labelled base64.
func TestCryptoRandom_RefusesAFormatTheOutputCannotCarry(t *testing.T) {
	flags := startKMSServer964(t, newFakeKMSServer964())

	cases := []struct {
		output cli.OutputFormat
		format string
	}{
		{cli.OutputFormatJSON, "raw"},
		{cli.OutputFormatYAML, "raw"},
		{cli.OutputFormatJSON, "base32"},
		{cli.OutputFormatTable, "base32"},
	}
	for _, tc := range cases {
		t.Run(string(tc.output)+" "+tc.format, func(t *testing.T) {
			out, err := capture964(t, func() error {
				return runCryptoRandom(flags(tc.output), &randomFlags{numBytes: 4, format: tc.format})
			})
			require.ErrorContains(t, err, `invalid --format "`+tc.format+`"`)
			assert.Empty(t, out)
		})
	}

	out, err := capture964(t, func() error {
		return runCryptoRandom(flags(cli.OutputFormatTable), &randomFlags{numBytes: 4, format: "raw"})
	})
	require.NoError(t, err)
	assert.Equal(t, "\x01\x02\x03\x04", out)

	out, err = capture964(t, func() error {
		return runCryptoRandom(flags(cli.OutputFormatJSON), &randomFlags{numBytes: 4})
	})
	require.NoError(t, err)
	assert.Equal(t, "base64", json964(t, out)["format"])
}
