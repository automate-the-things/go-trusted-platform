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

//go:build !fips

package iso

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

func TestGenerateAPKINDEX_FileCloseErrorFailsTheBuild(t *testing.T) {
	failOutputClose(t)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "broken.apk"), []byte("skipped"), 0o600))
	b := NewPreFetchBuilder(&PreFetchConfig{Version: "3.22", Architecture: "x86_64", WorkDir: t.TempDir()}, logging.DefaultLogger())

	err := b.GenerateAPKINDEX(context.Background(), dir)

	var indexErr *ErrAPKINDEXFailed
	require.ErrorAs(t, err, &indexErr)
	assert.ErrorIs(t, err, errOutput)
}
