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

func TestInitGatewayControlPlane(t *testing.T) {
	assert.Nil(t, initGatewayControlPlane(newTestLogger(), nil))

	dir := t.TempDir()
	cp := initGatewayControlPlane(newTestLogger(), &app.App{PlatformDir: dir})
	require.NotNil(t, cp)
	assert.NotNil(t, cp.Store)
	assert.NotNil(t, cp.DesiredCfg)
	assert.DirExists(t, filepath.Join(dir, "gateway", "state"))

	logger, logs := bufferLogger()
	assert.Nil(t, initGatewayControlPlane(logger, &app.App{PlatformDir: regularFile(t)}))
	assert.Contains(t, logs.String(), "gateway control plane: store unavailable")
}
