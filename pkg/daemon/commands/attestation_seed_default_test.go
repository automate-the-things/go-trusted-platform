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

//go:build !e2e_seed

package commands

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	attestationstore "github.com/jeremyhahn/go-trusted-platform/pkg/attestation/store"
)

// TestAttestationSeed_DefaultBuildIgnoresSeedDir pins that a default build
// (the production binary) never seeds trusted manifests from the
// environment: with PLATFORMD_ATTESTATION_SEED_DIR naming a directory that
// holds a valid manifest, attestation init stores nothing.
func TestAttestationSeed_DefaultBuildIgnoresSeedDir(t *testing.T) {
	assert.Nil(t, seedAttestationStore, "default build must not install a seed hook")

	t.Setenv("PLATFORMD_ATTESTATION_SEED_DIR", writeSeedManifest(t, "host-seed-1"))

	svcs, err := initAttestationServices(newTestLogger(), &app.App{PlatformDir: t.TempDir()})
	require.NoError(t, err)
	got, err := svcs.Service.Store().ListManifests(attestationstore.ListFilter{})
	require.NoError(t, err)
	assert.Empty(t, got)
}
