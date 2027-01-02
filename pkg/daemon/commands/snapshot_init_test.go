// Copyright (c) 2024 Jeremy Hahn
// Copyright (c) 2024 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed under the GNU Affero General Public
// License v3.0 and a Commercial License. See LICENSE file in the root
// directory.

package commands

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
)

func TestInitSnapshotStore(t *testing.T) {
	assert.Nil(t, initSnapshotStore(newTestLogger(), nil))

	dir := t.TempDir()
	store := initSnapshotStore(newTestLogger(), &app.App{PlatformDir: dir})
	require.NotNil(t, store)
	assert.DirExists(t, filepath.Join(dir, "config-snapshots"))

	logger, logs := bufferLogger()
	assert.Nil(t, initSnapshotStore(logger, &app.App{PlatformDir: regularFile(t)}))
	assert.Contains(t, logs.String(), "config snapshot store unavailable")
}
