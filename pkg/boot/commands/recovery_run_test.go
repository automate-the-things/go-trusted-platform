package commands

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	platforminitrd "github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
	storageluks "github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
)

func TestRunRecovery_Seams(t *testing.T) {
	withRecoverySeams := func(t *testing.T) {
		t.Helper()
		withHostSeams(t)
		setFlag(t, &recoveryDevice, "/dev/vda2")
		setFlag(t, &recoveryXKMSDir, t.TempDir())
		setFlag(t, &recoveryEFIPath, t.TempDir())
		setFlag(t, &recoveryInteractive, false)
	}

	t.Run("recovery unlocks the root", func(t *testing.T) {
		withRecoverySeams(t)
		m := &fakeManager{}
		config := withFakeManager(t, m, nil)

		require.NoError(t, runRecovery(context.Background()))
		assert.Equal(t, 1, m.recovered)
		assert.Equal(t, 1, m.closed)
		assert.Equal(t, platforminitrd.ModeRecovery, (*config).Mode)
		assert.FileExists(t, filepath.Join(platformLogDir, "recovery.log"))
	})

	t.Run("recovery offers FIDO2 and the password", func(t *testing.T) {
		withRecoverySeams(t)
		setFlag(t, &recoveryFIDO2, true)
		config := withFakeManager(t, &fakeManager{}, nil)

		require.NoError(t, runRecovery(context.Background()))
		assert.Equal(t, []storageluks.UnlockMethod{storageluks.UnlockFIDO2, storageluks.UnlockPassword}, (*config).FallbackMethods)
	})

	t.Run("recovery without FIDO2 offers the password", func(t *testing.T) {
		withRecoverySeams(t)
		setFlag(t, &recoveryFIDO2, false)
		config := withFakeManager(t, &fakeManager{}, nil)

		require.NoError(t, runRecovery(context.Background()))
		assert.Equal(t, []storageluks.UnlockMethod{storageluks.UnlockPassword}, (*config).FallbackMethods)
	})

	t.Run("interactive recovery runs the menu", func(t *testing.T) {
		withRecoverySeams(t)
		setFlag(t, &recoveryInteractive, true)
		m := &fakeManager{}
		withFakeManager(t, m, nil)

		require.NoError(t, runRecovery(context.Background()))
		assert.Equal(t, 1, m.interactive)
		assert.Zero(t, m.recovered)
	})

	failures := []struct {
		name        string
		interactive bool
		manager     *fakeManager
		wantMsg     string
	}{
		{name: "a platform that does not initialize", manager: &fakeManager{initErr: &seamError{op: "initialize"}}, wantMsg: "failed to initialize platform"},
		{name: "a failed interactive recovery", interactive: true, manager: &fakeManager{interactiveErr: &seamError{op: "menu"}}, wantMsg: "interactive recovery failed"},
		{name: "a failed recovery unlock", manager: &fakeManager{recoveryErr: &seamError{op: "recovery"}}, wantMsg: "recovery failed"},
	}
	for _, tt := range failures {
		t.Run(tt.name, func(t *testing.T) {
			withRecoverySeams(t)
			setFlag(t, &recoveryInteractive, tt.interactive)
			withFakeManager(t, tt.manager, nil)

			err := runRecovery(context.Background())
			var wrapped *WrappedError
			require.ErrorAs(t, err, &wrapped)
			assert.Equal(t, tt.wantMsg, wrapped.Msg)
			var cause *seamError
			require.ErrorAs(t, err, &cause)
			assert.Equal(t, 1, tt.manager.closed)
		})
	}
}
