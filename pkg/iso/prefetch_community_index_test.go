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

// The builds here compute APKINDEX C: checksums, which a FIPS build refuses.

package iso

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A community index the mirror fails to serve fails the build before the
// marker is written. A 404 (a mirror without the repository) stays tolerated:
// TestBuildLocalRepository_CarriesThePlatformPackages builds from one.
func TestBuildLocalRepository_CommunityIndexFailure(t *testing.T) {
	broken := map[string]http.HandlerFunc{
		"unavailable":  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
		"not an index": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>busy</html>")) },
	}
	for name, community := range broken {
		t.Run(name, func(t *testing.T) {
			whole := platformMirror(t)
			mux := http.NewServeMux()
			mux.HandleFunc("/v3.22/community/x86_64/APKINDEX.tar.gz", community)
			mux.Handle("/", whole.Config.Handler)
			mirror := httptest.NewServer(mux)
			t.Cleanup(mirror.Close)

			isoDir := t.TempDir()
			b := newPlatformBuilder(t, mirror.URL, platformOutput(t, "", platformApkFiles...), isoDir)
			err := b.BuildLocalRepository(context.Background())

			var failed *ErrAPKINDEXFailed
			require.ErrorAs(t, err, &failed)
			assert.Equal(t, "community", failed.Repository)
			assert.NoFileExists(t, filepath.Join(isoDir, ".pre-fetch"))
		})
	}
}
