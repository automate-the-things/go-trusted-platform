package kms

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// TestBatchRun_UnreadableInputNamesTheReason checks that a batch command says
// why it could not read its input file, and says that no input was given only
// when none was.
func TestBatchRun_UnreadableInputNamesTheReason(t *testing.T) {
	f := startKMSServer964(t, newFakeKMSServer964())(cli.OutputFormatJSON)
	missing := filepath.Join(t.TempDir(), "missing")

	null, err := os.Open(os.DevNull)
	require.NoError(t, err)
	stdin := os.Stdin
	os.Stdin = null
	t.Cleanup(func() {
		os.Stdin = stdin
		assert.NoError(t, null.Close())
	})

	for name, run := range map[string]func(string) error{
		"encrypt": func(path string) error { return runBatchEncrypt(f, &batchEncryptFlags{keyID: "k", inputPath: path}) },
		"decrypt": func(path string) error { return runBatchDecrypt(f, &batchDecryptFlags{keyID: "k", inputPath: path}) },
	} {
		t.Run(name, func(t *testing.T) {
			err := run(missing)
			var fileErr ErrInvalidInputFile
			require.ErrorAs(t, err, &fileErr)
			assert.Equal(t, missing, fileErr.Path)
			require.ErrorIs(t, fileErr.Err, fs.ErrNotExist)
			assert.Equal(t, fileErr.Error(), err.Error())

			assert.Equal(t, ErrBatchInputRequired{}, run(""))
		})
	}
}
