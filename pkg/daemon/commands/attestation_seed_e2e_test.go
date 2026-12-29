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

//go:build e2e_seed

package commands

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	attestationstore "github.com/jeremyhahn/go-trusted-platform/pkg/attestation/store"
)

func TestAttestationSeed_E2EBuildSeedsFromEnv(t *testing.T) {
	require.NotNil(t, seedAttestationStore, "e2e_seed build must install the seed hook")

	t.Setenv(attestationSeedDirEnv, writeSeedManifest(t, "host-seed-1"))

	svcs, err := initAttestationServices(newTestLogger(), &app.App{PlatformDir: t.TempDir()})
	require.NoError(t, err)
	got, err := svcs.Service.Store().ListManifests(attestationstore.ListFilter{})
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "host-seed-1", got[0].ID)
}

func TestAttestationSeed_E2EBuildUnsetReadsNothing(t *testing.T) {
	t.Setenv(attestationSeedDirEnv, "")
	svcs, err := initAttestationServices(newTestLogger(), &app.App{PlatformDir: t.TempDir()})
	require.NoError(t, err)
	got, err := svcs.Service.Store().ListManifests(attestationstore.ListFilter{})
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestAttestationSeed_E2EBuildBadSeedFailsInit(t *testing.T) {
	dir := writeSeedManifest(t, "host-seed-1")
	require.NoError(t, os.Rename(filepath.Join(dir, "host-seed-1.json"), filepath.Join(dir, "other-id.json")))
	t.Setenv(attestationSeedDirEnv, dir)

	_, err := initAttestationServices(newTestLogger(), &app.App{PlatformDir: t.TempDir()})
	var unavailable ErrAttestationStoreUnavailable
	assert.True(t, errors.As(err, &unavailable), "err = %v", err)
}
