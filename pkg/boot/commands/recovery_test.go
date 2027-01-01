package commands

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	platforminitrd "github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunRecovery(t *testing.T) {
	t.Run("device is required", func(t *testing.T) {
		withHostSeams(t)
		setFlag(t, &recoveryDevice, "")
		err := runRecovery(context.Background())
		var msgErr *MessageError
		require.ErrorAs(t, err, &msgErr)
		assert.Equal(t, "--device flag is required", msgErr.Msg)
	})

	t.Run("an empty xkms dir is an invalid configuration", func(t *testing.T) {
		withHostSeams(t)
		setFlag(t, &recoveryDevice, "/dev/nonexistent2")
		setFlag(t, &recoveryXKMSDir, "")
		err := runRecovery(context.Background())
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "invalid configuration", wrapped.Msg)
		assert.ErrorIs(t, err, platforminitrd.ErrInvalidConfig)
	})

	t.Run("a manager that cannot be created fails recovery", func(t *testing.T) {
		withHostSeams(t)
		setFlag(t, &recoveryDevice, "/dev/nonexistent2")
		setFlag(t, &recoveryXKMSDir, t.TempDir())
		withFakeManager(t, nil, &seamError{op: "create manager"})
		err := runRecovery(context.Background())
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "failed to create manager", wrapped.Msg)
		var cause *seamError
		require.True(t, errors.As(wrapped.Err, &cause))
		assert.Equal(t, "create manager", cause.op)
		assert.FileExists(t, filepath.Join(platformLogDir, "recovery.log"))
	})
}
