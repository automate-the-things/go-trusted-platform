package qemu

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVM964_StartIncomingDefersTheStream(t *testing.T) {
	tests := []struct {
		name      string
		tlsDir    string
		wantCreds string
	}{
		{"plain", "", ""},
		{"tls", "/etc/pki/migration", migrationTLSCredsObjectID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			argsFile := filepath.Join(t.TempDir(), "args")
			config := fakeQEMUConfig(t, "#!/bin/sh\necho \"$@\" > "+argsFile+"\n")
			vm, err := NewVM(config, nil)
			require.NoError(t, err)

			credsID, err := vm.StartIncoming(context.Background(), tt.tlsDir)
			require.NoError(t, err)
			assert.Equal(t, tt.wantCreds, credsID)
			assert.True(t, vm.IsRunning())

			_, err = vm.StartIncoming(context.Background(), tt.tlsDir)
			assert.ErrorIs(t, err, ErrVMAlreadyRunning)

			require.NoError(t, vm.Wait())
			args, err := os.ReadFile(argsFile)
			require.NoError(t, err)
			assert.Contains(t, string(args), "-incoming defer")
			if tt.tlsDir != "" {
				assert.Contains(t, string(args), "tls-creds-x509,id="+migrationTLSCredsObjectID+",endpoint=server,dir="+tt.tlsDir)
			} else {
				assert.NotContains(t, string(args), "tls-creds-x509")
			}
		})
	}
}

func TestVM964_StartIncomingErrors(t *testing.T) {
	t.Run("disk missing", func(t *testing.T) {
		config := fakeQEMUConfig(t, "#!/bin/sh\n")
		require.NoError(t, os.Remove(config.DiskPath))
		vm, err := NewVM(config, nil)
		require.NoError(t, err)

		_, err = vm.StartIncoming(context.Background(), "")
		assert.ErrorIs(t, err, ErrDiskNotFound)
	})

	t.Run("binary cannot be executed", func(t *testing.T) {
		config := fakeQEMUConfig(t, "#!/bin/sh\n")
		require.NoError(t, os.Chmod(config.QEMUBinary, 0o644))
		vm, err := NewVM(config, nil)
		require.NoError(t, err)

		_, err = vm.StartIncoming(context.Background(), "")
		assert.ErrorIs(t, err, ErrQEMUFailed)
		assert.False(t, vm.IsRunning())
	})
}
