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

package iso

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// Of several packages that provide a name, every resolution takes the same
// one, a requested package first, and returns its own name with its
// dependencies.
func TestResolveAllDependencies_ProviderIsFixed(t *testing.T) {
	b := NewPreFetchBuilder(&PreFetchConfig{Version: "3.22", Architecture: "x86_64"}, logging.DefaultLogger())
	for _, e := range []*apkPackageEntry{
		{Name: "app", Version: "1.0", Dependencies: []string{"virtual"}},
		{Name: "provider-a", Version: "1.0", Provides: []string{"virtual"}, Dependencies: []string{"lib-a"}},
		{Name: "provider-b", Version: "1.0", Provides: []string{"virtual"}, Dependencies: []string{"lib-b"}},
		{Name: "provider-c", Version: "1.0", Provides: []string{"virtual"}},
		{Name: "lib-a", Version: "1.0"},
		{Name: "lib-b", Version: "1.0"},
	} {
		b.packageIndex[e.Name] = e
	}

	// Map order changes between iterations, so one round could pass by chance.
	for range 50 {
		packages, err := b.resolveAllDependencies([]string{"app"})
		require.NoError(t, err)
		require.Equal(t, []string{"app", "lib-a", "provider-a"}, packages)

		packages, err = b.resolveAllDependencies([]string{"app", "provider-c"})
		require.NoError(t, err)
		require.Equal(t, []string{"app", "provider-c"}, packages)
	}
	assert.Equal(t, "provider-a", b.findPackage("virtual").Name)
}
