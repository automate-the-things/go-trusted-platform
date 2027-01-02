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

package vtpm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/swtpm"
)

// watchedSWTPM calls during while the state it belongs to is being built.
type watchedSWTPM struct {
	*seededSWTPM
	during func() error
}

func (w *watchedSWTPM) Initialize(ctx context.Context) error {
	return errors.Join(w.seededSWTPM.Initialize(ctx), w.during())
}

// newWatchedService returns a service that calls during in each build.
func newWatchedService(t *testing.T, during func(*Service) error) *Service {
	t.Helper()
	svc, err := NewService(createTestConfig(t), nil, nil)
	require.NoError(t, err)
	svc.newCloneSWTPM = func(config *swtpm.Config, _ *logging.Logger) (cloneSWTPM, error) {
		return &watchedSWTPM{
			seededSWTPM: &seededSWTPM{t: t, stateDir: config.StateDir},
			during:      func() error { return during(svc) },
		}, nil
	}
	return svc
}

// bundleFolders returns the names in the folder of the bundles.
func bundleFolders(t *testing.T, svc *Service) []string {
	t.Helper()
	entries, err := os.ReadDir(svc.config.BundlesDir())
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// While a template is built, its own tenant can neither list nor start what
// lies in the folder of the bundles, and no call waits for the build.
func TestService_TemplateIsNoBundleWhileItIsBuilt(t *testing.T) {
	builds := 0
	svc := newWatchedService(t, func(svc *Service) error {
		builds++
		for _, name := range bundleFolders(t, svc) {
			require.False(t, isBundleID(name), "%s can be started as a bundle", name)
			writeTenantManifest(t, svc.config.BundlePath(name), name, testTenant, BundleModeTemplate)
			for verb, call := range bundleVerbs(svc, tenantCtx(), name) {
				assert.ErrorIs(t, call(), ErrBundleNotFound{ID: name}, verb)
			}
		}
		listed, err := svc.ListBundles(tenantCtx(), nil)
		require.NoError(t, err)
		assert.Empty(t, listed)
		return nil
	})

	created, err := svc.CreateTemplate(tenantCtx(), &CreateTemplateOptions{ID: "base", Description: "golden image"})
	require.NoError(t, err)
	assert.Equal(t, 1, builds)
	assert.Empty(t, bundleFolders(t, svc))

	template, err := svc.GetTemplate(tenantCtx(), "base")
	require.NoError(t, err)
	assert.Equal(t, "base", template.ID)
	assert.Equal(t, testTenant, template.TenantID)
	assert.Equal(t, "golden image", template.Description)
	assert.Equal(t, EKAlgorithmRSA, created.EKAlgorithm, "an omitted algorithm is the configured one")
	assert.FileExists(t, filepath.Join(created.TPMStateDir, "tpm2-00.permall"))
	assert.FileExists(t, created.NVRAMPath)
}

// A template that cannot be built or published leaves nothing behind, and
// the template that has its ID stays as it is.
func TestService_RefusedTemplateLeavesNothingBehind(t *testing.T) {
	errBuild := errors.New("no space left")
	svc := newWatchedService(t, func(*Service) error { return errBuild })
	_, err := svc.CreateTemplate(tenantCtx(), &CreateTemplateOptions{ID: "base"})
	require.ErrorIs(t, err, errBuild)
	assert.Empty(t, bundleFolders(t, svc))
	_, err = svc.GetTemplate(tenantCtx(), "base")
	assert.ErrorIs(t, err, ErrTemplateNotFound{ID: "base"})

	svc = newWatchedService(t, func(*Service) error { return nil })
	_, err = svc.CreateTemplate(tenantCtx(), &CreateTemplateOptions{ID: "base", Description: "first"})
	require.NoError(t, err)
	_, err = svc.CreateTemplate(tenantCtx(), &CreateTemplateOptions{ID: "base", Description: "second"})
	require.Error(t, err)
	assert.Empty(t, bundleFolders(t, svc))
	template, err := svc.GetTemplate(tenantCtx(), "base")
	require.NoError(t, err)
	assert.Equal(t, "first", template.Description)
}
