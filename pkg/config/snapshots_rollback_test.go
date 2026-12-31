// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// useConfigFile writes content to a file called name, points Viper at it
// and reads it.
func useConfigFile(t *testing.T, name, content string) string {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	viper.SetConfigFile(path)
	require.NoError(t, viper.ReadInConfig())
	return path
}

func requireFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, want, string(got))
}

// A rollback gives the file the bytes it had, in its own format, and none
// of the defaults, overrides, environment values and unpersisted updates
// that were in force when the snapshot was taken.
func TestRollbackTo_RestoresTheFileOnly(t *testing.T) {
	for name, tc := range map[string]struct{ before, after string }{
		"config.yaml": {"# the operator's note\ndns:\n  default-ttl: 60\n", "dns:\n  default-ttl: 120\n"},
		"config.json": {"{\"dns\": {\"default-ttl\": 60}}\n", "{\"dns\": {\"default-ttl\": 120}}\n"},
		"config.toml": {"[dns]\ndefault-ttl = 60\n", "[dns]\ndefault-ttl = 120\n"},
	} {
		t.Run(name, func(t *testing.T) {
			path := useConfigFile(t, name, tc.before)
			viper.Set("debug", true)
			viper.SetDefault("tenant-id", "default")
			t.Setenv("ROLLBACK_PROBE", "from-env")
			require.NoError(t, viper.BindEnv("probe", "ROLLBACK_PROBE"))
			_, err := ApplySection(nil, "logging", map[string]string{"level": "debug"}, false)
			require.NoError(t, err)

			store := newTestStore(t)
			snap, err := CaptureCurrent(store, "manual", "tester")
			require.NoError(t, err)

			require.NoError(t, os.WriteFile(path, []byte(tc.after), 0o600))
			_, err = ReloadFromDisk(nil)
			require.NoError(t, err)
			require.Equal(t, 120, viper.GetInt("dns.default-ttl"))

			preID, err := RollbackTo(store, snap.ID, "tester", nil)
			require.NoError(t, err)
			requireFile(t, path, tc.before)
			assert.Equal(t, 60, viper.GetInt("dns.default-ttl"))

			// The rollback is itself undone the same way.
			_, err = RollbackTo(store, preID, "tester", nil)
			require.NoError(t, err)
			requireFile(t, path, tc.after)
			assert.Equal(t, 120, viper.GetInt("dns.default-ttl"))
		})
	}
}

// An empty configuration file is content too, not a missing one.
func TestRollbackTo_RestoresAnEmptyFile(t *testing.T) {
	path := useConfigFile(t, "config.yaml", "")
	store := newTestStore(t)
	snap, err := CaptureCurrent(store, "manual", "tester")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte("a: 1\n"), 0o600))

	_, err = RollbackTo(store, snap.ID, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, "")
}

// The file is edited before the reload is asked for, so the snapshot the
// reload takes holds the file as it was last loaded: at start, by a reload,
// or written by a persisted update.
func TestRollbackTo_PreReloadSnapshotUndoesTheEdit(t *testing.T) {
	path := useConfigFile(t, "config.yaml", "a: 1\n")
	RecordLoadedFile()
	store := newTestStore(t)

	reloadEdit := func(content string) string {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		_, id, snapErr, err := ReloadFromDiskWithSnapshot(store, nil, "tester")
		require.NoError(t, snapErr)
		require.NoError(t, err)
		return id
	}
	first := reloadEdit("a: 2\n")
	second := reloadEdit("a: 3\n")

	_, err := RollbackTo(store, second, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, "a: 2\n")
	_, err = RollbackTo(store, first, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, "a: 1\n")
	assert.Equal(t, 1, viper.GetInt("a"))

	_, err = ApplySection(nil, "svc", map[string]string{"k": "v"}, true)
	require.NoError(t, err)
	persisted, err := os.ReadFile(path)
	require.NoError(t, err)
	third := reloadEdit("a: 4\n")
	_, err = RollbackTo(store, third, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, string(persisted))
}

// A current file that cannot be saved aside stops the rollback before the
// file is written.
func TestRollbackTo_StopsWhenTheFileCannotBeSaved(t *testing.T) {
	t.Run("the copy cannot be written", func(t *testing.T) {
		// The name fits a file name's 255 bytes; the copy's longer one does not.
		path := useConfigFile(t, strings.Repeat("c", 240)+".yaml", "a: 1\n")
		store := newTestStore(t)
		snap, err := CaptureCurrent(store, "manual", "tester")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, []byte("a: 2\n"), 0o600))

		_, err = RollbackTo(store, snap.ID, "tester", nil)
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		requireFile(t, path, "a: 2\n")
	})
	t.Run("the file cannot be read", func(t *testing.T) {
		useConfigFile(t, "config.yaml", "a: 1\n")
		gone := filepath.Join(t.TempDir(), "gone.yaml")
		store := newTestStore(t)
		require.NoError(t, store.Put(&Snapshot{ID: "s1", SourcePath: gone, File: []byte("a: 2\n")}))

		_, err := RollbackTo(store, "s1", "tester", nil)
		require.ErrorIs(t, err, fs.ErrNotExist)
		_, err = os.Stat(gone)
		require.ErrorIs(t, err, fs.ErrNotExist)
	})
}

// A snapshot that holds only the merged settings is refused: there is no
// file content to restore.
func TestRollbackTo_RefusesASnapshotWithoutTheFile(t *testing.T) {
	path := useConfigFile(t, "config.yaml", "a: 1\n")
	store := newTestStore(t)
	require.NoError(t, store.Put(&Snapshot{ID: "old", SourcePath: path, Tree: map[string]interface{}{"a": 2}}))

	_, err := RollbackTo(store, "old", "tester", nil)
	var invalid ErrInvalidSnapshotConfig
	require.ErrorAs(t, err, &invalid)
	assert.Equal(t, "snapshot.file", invalid.Field)
	requireFile(t, path, "a: 1\n")
}

// A snapshot is not taken of a configuration file that cannot be read, also
// when a reload has no record of what was loaded.
func TestCaptureCurrent_UnreadableFile(t *testing.T) {
	path := useConfigFile(t, "config.yaml", "a: 1\n")
	require.NoError(t, os.Remove(path))
	RecordLoadedFile()
	store := newTestStore(t)

	_, err := CaptureCurrent(store, "manual", "tester")
	require.ErrorIs(t, err, fs.ErrNotExist)
	_, id, snapErr, reloadErr := ReloadFromDiskWithSnapshot(store, nil, "tester")
	require.ErrorIs(t, snapErr, fs.ErrNotExist)
	require.ErrorIs(t, reloadErr, fs.ErrNotExist)
	assert.Empty(t, id)
}
