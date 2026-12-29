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

package tenant

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseIsolationClass_AcceptsTheTwoClasses(t *testing.T) {
	tests := []struct {
		word string
		want IsolationClass
	}{
		{word: "shared-network", want: IsolationClassSharedNetwork},
		{word: "dedicated-cluster", want: IsolationClassDedicatedCluster},
	}

	for _, tt := range tests {
		t.Run(tt.word, func(t *testing.T) {
			got, err := ParseIsolationClass(tt.word)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
			assert.True(t, got.Valid())
		})
	}
}

func TestParseIsolationClass_RefusesAnyOtherWord(t *testing.T) {
	tests := []struct {
		name string
		word string
	}{
		{name: "empty", word: ""},
		{name: "unknown word", word: "shared"},
		{name: "other case", word: "Shared-Network"},
		{name: "surrounding space", word: " shared-network "},
		{name: "underscore", word: "dedicated_cluster"},
		{name: "enum name", word: "TENANT_ISOLATION_CLASS_SHARED_NETWORK"},
		{name: "go-quicbaas isolation type", word: "barrier"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseIsolationClass(tt.word)
			var invalid ErrInvalidIsolationClass
			require.ErrorAs(t, err, &invalid)
			assert.Equal(t, tt.word, invalid.Value)
			assert.Contains(t, err.Error(), "shared-network")
			assert.Contains(t, err.Error(), "dedicated-cluster")
			assert.Empty(t, got)
			assert.False(t, IsolationClass(tt.word).Valid())
		})
	}
}
