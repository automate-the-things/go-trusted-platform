package app

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCAParams_EKTrustAnchors pins that the CA built from caParams carries
// TCG EK trust anchors: the platform CA's own chain file, after every anchor
// the operator configured. Without them go-xkms refuses every EK certificate
// ("no ek trust anchors configured") and platform identity provisioning fails.
func TestCAParams_EKTrustAnchors(t *testing.T) {
	t.Run("platform chain only", func(t *testing.T) {
		app := &App{CAConfig: defaultCAConfig(), PlatformDir: t.TempDir()}
		params, err := app.caParams(NewCAStoreFactory(app, app.PlatformDir, nil, nil, nil))
		require.NoError(t, err)
		require.NotNil(t, params.Config)
		require.NotNil(t, params.Config.TCGConfig)
		require.NotNil(t, params.Config.TCGConfig.TrustAnchors)
		assert.Empty(t, params.Config.TCGConfig.TrustAnchors.EmbeddedRoots)
		assert.Equal(t,
			[]string{filepath.Join(app.PlatformDir, "ca", ekTrustAnchorsFile)},
			params.Config.TCGConfig.TrustAnchors.ExternalRootPaths)
		assert.Zero(t, params.Config.DefaultCertValidityDays)
	})

	t.Run("operator anchors kept and not mutated", func(t *testing.T) {
		app := &App{CAConfig: defaultCAConfig(), PlatformDir: t.TempDir()}
		tcg := newOf(app.CAConfig.TCGConfig)
		tcg.TrustAnchors = newOf(tcg.TrustAnchors)
		tcg.TrustAnchors.EmbeddedRoots = []string{"manufacturer"}
		tcg.TrustAnchors.ExternalRootPaths = []string{"/etc/tpm/roots.pem"}
		app.CAConfig.TCGConfig = tcg

		for range 2 {
			params, err := app.caParams(NewCAStoreFactory(app, app.PlatformDir, nil, nil, nil))
			require.NoError(t, err)
			anchors := params.Config.TCGConfig.TrustAnchors
			assert.Equal(t, []string{"manufacturer"}, anchors.EmbeddedRoots)
			assert.Equal(t,
				[]string{"/etc/tpm/roots.pem", app.ekTrustAnchorsPath()},
				anchors.ExternalRootPaths)
		}
		assert.Equal(t, []string{"/etc/tpm/roots.pem"}, tcg.TrustAnchors.ExternalRootPaths)
	})
}
