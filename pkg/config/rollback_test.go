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
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// loadRollbackConfig writes content to a file called name in a new
// directory, reads it into a clean Viper and returns the file's path.
func loadRollbackConfig(t *testing.T, name, content string) string {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	viper.SetConfigFile(path)
	require.NoError(t, viper.ReadInConfig())
	RecordLoadedFile()
	return path
}

// replaceAndReload installs content at path and reloads it.
func replaceAndReload(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	_, err := ReloadFromDisk(nil)
	require.NoError(t, err)
}

func requireFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, want, string(got))
}

// A rollback writes what the file stated, in the file's own format: no
// default, override or environment value becomes a setting of the file.
func TestRollbackTo_RestoresTheFileContent(t *testing.T) {
	cases := []struct{ name, file, before, after string }{
		{"yaml", "config.yaml", "# the resolver\ndns:\n  ttl: 60\n", "dns:\n  ttl: 90\n"},
		{"json", "config.json", "{\"dns\": {\"ttl\": 60}}\n", "{\"dns\": {\"ttl\": 90}}\n"},
		{"toml", "config.toml", "# the resolver\n[dns]\nttl = 60\n", "[dns]\nttl = 90\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := loadRollbackConfig(t, tc.file, tc.before)
			viper.SetDefault("tenant-id", "default")
			viper.Set("debug", true)
			t.Setenv("ROLLBACK_PROBE", "from-the-environment")
			require.NoError(t, viper.BindEnv("probe.value", "ROLLBACK_PROBE"))

			store := newTestStore(t)
			snap, err := CaptureCurrent(store, "manual", "tester")
			require.NoError(t, err)
			replaceAndReload(t, path, tc.after)
			require.Equal(t, 90, viper.GetInt("dns.ttl"))

			undo, err := RollbackTo(store, snap.ID, "tester", nil)
			require.NoError(t, err)
			requireFile(t, path, tc.before)
			assert.Equal(t, 60, viper.GetInt("dns.ttl"))
			assert.True(t, viper.GetBool("debug"))

			// The rollback itself is undone the same way.
			_, err = RollbackTo(store, undo, "tester", nil)
			require.NoError(t, err)
			requireFile(t, path, tc.after)
			assert.Equal(t, 90, viper.GetInt("dns.ttl"))
		})
	}
}

// The snapshot a reload takes is taken after the new file was installed.
// Rolling back to it restores the content the replaced configuration was
// read from, not the new file.
func TestRollbackTo_PreReloadSnapshotUndoesTheReload(t *testing.T) {
	const before, after = "dns:\n  ttl: 60\n", "dns:\n  ttl: 90\n"
	path := loadRollbackConfig(t, "config.yaml", before)
	store := newTestStore(t)

	require.NoError(t, os.WriteFile(path, []byte(after), 0o600))
	_, id, snapErr, err := ReloadFromDiskWithSnapshot(store, nil, "tester")
	require.NoError(t, snapErr)
	require.NoError(t, err)
	require.Equal(t, 90, viper.GetInt("dns.ttl"))

	_, err = RollbackTo(store, id, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, before)
	assert.Equal(t, 60, viper.GetInt("dns.ttl"))
}

// A reload after a persisted update records the updated file.
func TestRollbackTo_PreReloadSnapshotAfterPersistedUpdate(t *testing.T) {
	path := loadRollbackConfig(t, "config.yaml", "dns:\n  ttl: 60\n")
	store := newTestStore(t)
	_, err := ApplySection(nil, "dns", map[string]string{"ttl": "75"}, true)
	require.NoError(t, err)
	persisted, err := os.ReadFile(path)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(path, []byte("dns:\n  ttl: 90\n"), 0o600))
	_, id, snapErr, err := ReloadFromDiskWithSnapshot(store, nil, "tester")
	require.NoError(t, snapErr)
	require.NoError(t, err)

	_, err = RollbackTo(store, id, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, string(persisted))
	assert.Equal(t, 75, viper.GetInt("dns.ttl"))
}

// Each of several reloads records the content of the one before it.
func TestRollbackTo_PreReloadSnapshotAfterAnotherReload(t *testing.T) {
	path := loadRollbackConfig(t, "config.yaml", "a: 1\n")
	store := newTestStore(t)
	replaceAndReload(t, path, "a: 2\n")
	require.NoError(t, os.WriteFile(path, []byte("a: 3\n"), 0o600))
	_, id, snapErr, err := ReloadFromDiskWithSnapshot(store, nil, "tester")
	require.NoError(t, snapErr)
	require.NoError(t, err)

	_, err = RollbackTo(store, id, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, "a: 2\n")
}

// Without a record of what was loaded, the snapshot of a reload does not
// pass off the new file as the old one.
func TestRollbackTo_PreReloadSnapshotOfUnrecordedLoadIsRefused(t *testing.T) {
	path := loadRollbackConfig(t, "config.yaml", "a: 1\n")
	other := filepath.Join(filepath.Dir(path), "other.yaml")
	require.NoError(t, os.WriteFile(other, []byte("a: 5\n"), 0o600))
	viper.SetConfigFile(other)
	require.NoError(t, viper.ReadInConfig())
	store := newTestStore(t)
	_, id, snapErr, err := ReloadFromDiskWithSnapshot(store, nil, "tester")
	require.NoError(t, snapErr)
	require.NoError(t, err)

	_, err = RollbackTo(store, id, "tester", nil)
	var refused ErrSnapshotWithoutFileContent
	require.ErrorAs(t, err, &refused)
	requireFile(t, other, "a: 5\n")
}

// A snapshot without the file's content is refused, and nothing changes.
func TestRollbackTo_RefusesSnapshotWithoutFileContent(t *testing.T) {
	for _, name := range []string{"config.yaml", "config.json", "config.toml"} {
		t.Run(name, func(t *testing.T) {
			content := map[string]string{
				"config.yaml": "a: 2\n", "config.json": "{\"a\": 2}\n", "config.toml": "a = 2\n",
			}[name]
			path := loadRollbackConfig(t, name, content)
			store := newTestStore(t)
			// The document an earlier version stored.
			doc, err := json.Marshal(map[string]any{
				"id": "old", "source_path": path, "tree": map[string]any{"a": 1},
			})
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(store.pathFor("old"), doc, 0o600))

			_, err = RollbackTo(store, "old", "tester", nil)
			var refused ErrSnapshotWithoutFileContent
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, "old", refused.ID)
			assert.Contains(t, err.Error(), "does not record the content of the configuration file")
			requireFile(t, path, content)
			assert.Equal(t, 2, viper.GetInt("a"))
			all, err := store.List(0)
			require.NoError(t, err)
			assert.Len(t, all, 1, "a refused rollback takes no snapshot")
		})
	}
}

// The recorded content can state secrets, comments included, so a
// marshalled snapshot does not carry it; the store does.
func TestSnapshot_FileContentStaysInTheStore(t *testing.T) {
	const content = "# note-only-in-the-file\na: 1\n"
	loadRollbackConfig(t, "config.yaml", content)
	store := newTestStore(t)
	snap, err := CaptureCurrent(store, "manual", "tester")
	require.NoError(t, err)

	got, err := store.Get(snap.ID)
	require.NoError(t, err)
	assert.Equal(t, content, string(got.FileContent))
	body, err := json.Marshal(got)
	require.NoError(t, err)
	var keys map[string]any
	require.NoError(t, json.Unmarshal(body, &keys))
	for _, k := range []string{"id", "created_at", "reason", "actor", "source_path", "tree"} {
		assert.Contains(t, keys, k)
	}
	assert.Len(t, keys, 6, "a marshalled snapshot holds only the fields it always had")

	info, err := os.Stat(store.pathFor(snap.ID))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// An empty configuration file is a recorded content, not a missing one.
func TestRollbackTo_EmptyFile(t *testing.T) {
	path := loadRollbackConfig(t, "config.yaml", "")
	store := newTestStore(t)
	snap, err := CaptureCurrent(store, "manual", "tester")
	require.NoError(t, err)
	replaceAndReload(t, path, "a: 2\n")
	_, err = RollbackTo(store, snap.ID, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, "")
}

// Without a backup of the current file there is no rollback.
func TestRollbackTo_StopsWhenTheBackupFails(t *testing.T) {
	t.Run("write", func(t *testing.T) {
		// The file's name leaves no room for the backup's suffix.
		name := strings.Repeat("c", 245) + ".yaml"
		path := loadRollbackConfig(t, name, "a: 1\n")
		store := newTestStore(t)
		snap, err := CaptureCurrent(store, "manual", "tester")
		require.NoError(t, err)
		replaceAndReload(t, path, "a: 2\n")

		_, err = RollbackTo(store, snap.ID, "tester", nil)
		require.Error(t, err)
		requireFile(t, path, "a: 2\n")
		assert.Equal(t, 2, viper.GetInt("a"))
		entries, err := os.ReadDir(filepath.Dir(path))
		require.NoError(t, err)
		assert.Len(t, entries, 1, "a failed rollback leaves no other file")
	})
	t.Run("read", func(t *testing.T) {
		path := loadRollbackConfig(t, "config.yaml", "a: 1\n")
		store := newTestStore(t)
		snap, err := CaptureCurrent(store, "manual", "tester")
		require.NoError(t, err)
		require.NoError(t, os.Remove(path))

		_, err = RollbackTo(store, snap.ID, "tester", nil)
		require.ErrorIs(t, err, os.ErrNotExist)
		_, err = os.Stat(path)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

// A rollback puts a complete new file in place of the current one: a
// second name of the current file keeps its content.
func TestRollbackTo_ReplacesTheFileInOneStep(t *testing.T) {
	path := loadRollbackConfig(t, "config.yaml", "a: 1\n")
	store := newTestStore(t)
	snap, err := CaptureCurrent(store, "manual", "tester")
	require.NoError(t, err)
	replaceAndReload(t, path, "a: 2\n")
	require.NoError(t, os.Chmod(path, 0o644))
	second := filepath.Join(t.TempDir(), "second-name.yaml")
	require.NoError(t, os.Link(path, second))

	_, err = RollbackTo(store, snap.ID, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, "a: 1\n")
	requireFile(t, second, "a: 2\n")
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	require.Len(t, entries, 2, "the file and its backup")
	for _, e := range entries {
		if e.Name() != "config.yaml" {
			assert.Contains(t, e.Name(), "config.yaml.rolled-back-")
			requireFile(t, filepath.Join(filepath.Dir(path), e.Name()), "a: 2\n")
		}
	}
}

// A configuration path that is a symbolic link stays one.
func TestRollbackTo_KeepsASymbolicLink(t *testing.T) {
	path := loadRollbackConfig(t, "real.yaml", "a: 1\n")
	link := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.Symlink(path, link))
	viper.SetConfigFile(link)
	store := newTestStore(t)
	snap, err := CaptureCurrent(store, "manual", "tester")
	require.NoError(t, err)
	replaceAndReload(t, path, "a: 2\n")

	_, err = RollbackTo(store, snap.ID, "tester", nil)
	require.NoError(t, err)
	info, err := os.Lstat(link)
	require.NoError(t, err)
	assert.NotZero(t, info.Mode()&os.ModeSymlink)
	requireFile(t, path, "a: 1\n")
}
