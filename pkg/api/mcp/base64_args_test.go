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

package mcp

import (
	"encoding/base64"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
)

func TestDecodeBase64Arg(t *testing.T) {
	refused := errors.New("refused")
	var gotKey string
	var gotCause error
	invalid := func(key string, cause error) error {
		gotKey, gotCause = key, cause
		return refused
	}

	for name, args := range map[string]map[string]interface{}{
		"absent": {},
		"empty":  {"field": ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := decodeBase64Arg(args, "field", invalid)
			require.NoError(t, err)
			assert.Nil(t, got)
		})
	}

	got, err := decodeBase64Arg(map[string]interface{}{"field": base64.StdEncoding.EncodeToString([]byte("value"))}, "field", invalid)
	require.NoError(t, err)
	assert.Equal(t, []byte("value"), got)

	_, err = decodeBase64Arg(map[string]interface{}{"field": "%%"}, "field", invalid)
	require.ErrorIs(t, err, refused)
	assert.Equal(t, "field", gotKey)
	var corrupt base64.CorruptInputError
	assert.ErrorAs(t, gotCause, &corrupt)
}

// Both arguments are required before either is decoded, and each failure
// names its own argument.
func TestDecodeBase64Pair(t *testing.T) {
	noFirst, noSecond := errors.New("no first"), errors.New("no second")
	valid := base64.StdEncoding.EncodeToString([]byte("value"))
	for _, tc := range []struct {
		name          string
		first, second string
		want          string
	}{
		{"both valid", valid, valid, ""},
		{"both absent", "", "", "no first"},
		{"second absent, first not base64", "%%", "", "no second"},
		{"first not base64", "%%", valid, "invalid a"},
		{"second not base64", valid, "%%", "invalid b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, err := decodeBase64Pair(map[string]interface{}{"a": tc.first, "b": tc.second},
				requiredArg{key: "a", missing: noFirst}, requiredArg{key: "b", missing: noSecond},
				func(key string, _ error) error { return errors.New("invalid " + key) })
			if tc.want == "" {
				require.NoError(t, err)
				assert.Equal(t, []byte("value"), a)
				assert.Equal(t, []byte("value"), b)
				return
			}
			require.EqualError(t, err, tc.want)
			assert.Nil(t, a)
			assert.Nil(t, b)
		})
	}
}

// Every family of tools answers an argument that is not base64 as an invalid
// argument.
func TestInvalidBase64_IsInvalidArgument(t *testing.T) {
	want := mcpwire.CodeForClass(codes.InvalidArgument)
	cause := base64.CorruptInputError(0)
	for name, invalid := range map[string]invalidBase64{
		"kms":      invalidKMSBase64,
		"tpm":      invalidTPMBase64,
		"idevid":   invalidIDevIDBase64,
		"manifest": invalidManifestBase64,
	} {
		assert.Equal(t, want, toolErrorCode(invalid("field", cause)), name)
	}

	_, err := vmToolEvidence(map[string]interface{}{"quote": "%%"}, "quote")
	assert.Equal(t, want, toolErrorCode(err), "vm evidence")
	assert.Equal(t, want, toolErrorCode(ErrVMInvalidNonce{Cause: cause}), "vm nonce")
}
