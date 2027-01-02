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

package vtpm

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newValidationStore returns a service and the directory of an empty bundle.
func newValidationStore(t *testing.T, id string) (*Service, string) {
	t.Helper()
	config := createTestConfig(t)
	service, err := NewService(config, nil, &mockCA{})
	require.NoError(t, err)
	dir := filepath.Join(config.BundlesDir(), id)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "tpm"), 0o700))
	return service, dir
}

// TestService_ValidateBundle_Unreadable uses a directory and a link to itself
// in place of a file, because these cannot be read by any user, root included.
func TestService_ValidateBundle_Unreadable(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string){
		"manifest does not read": func(t *testing.T, dir string) {
			require.NoError(t, os.Mkdir(filepath.Join(dir, "manifest.json"), 0o700))
		},
		"manifest does not resolve": func(t *testing.T, dir string) {
			manifest := filepath.Join(dir, "manifest.json")
			require.NoError(t, os.Symlink(manifest, manifest))
		},
		"bundle file does not read": func(t *testing.T, dir string) {
			manifest, err := json.Marshal(&Manifest{
				Version:   ManifestVersion,
				TenantID:  testTenant,
				ID:        "b1",
				Mode:      BundleModePreAssigned,
				Checksums: map[string]string{"tpm": "sha256:0"},
			})
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600))
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			service, dir := newValidationStore(t, "b1")
			damage(t, dir)

			err := service.ValidateBundle(tenantCtx(), "b1")

			var unreadable ErrBundleUnreadable
			require.ErrorAs(t, err, &unreadable)
			assert.Equal(t, "b1", unreadable.ID)
			require.Error(t, unreadable.Cause)
			assert.NotContains(t, err.Error(), dir)
		})
	}
}

func TestService_ValidateBundle_DamagedManifestIsInvalid(t *testing.T) {
	service, dir := newValidationStore(t, "b1")
	// The manifest still names its tenant: one that does not is unreadable.
	damaged := []byte(`{"version":"` + ManifestVersion + `","tenant_id":"` + testTenant + `","created_at":"never"}`)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), damaged, 0o600))

	err := service.ValidateBundle(tenantCtx(), "b1")

	var invalid ErrInvalidManifest
	require.ErrorAs(t, err, &invalid)
	assert.NoError(t, ValidationFault("b1", err))
}

func TestService_ValidateBundle_ImpossibleNameIsAbsent(t *testing.T) {
	service, _ := newValidationStore(t, "b1")

	for _, id := range []string{"absent", strings.Repeat("a", 300), "b\x001"} {
		err := service.ValidateBundle(tenantCtx(), id)
		var notFound ErrBundleNotFound
		assert.ErrorAs(t, err, &notFound)
	}
}

func TestValidationFault(t *testing.T) {
	pathErr := &os.PathError{Op: "open", Path: "/srv/store/b1", Err: os.ErrPermission}

	for name, answer := range map[string]error{
		"valid":               nil,
		"checksum mismatch":   ErrChecksumMismatch{File: "tpm/state"},
		"invalid manifest":    &WrappedError{Msg: "read", Err: ErrInvalidManifest{Reason: "no version"}},
		"unsupported version": ErrUnsupportedManifestVersion{},
	} {
		assert.NoError(t, ValidationFault("b1", answer), name)
	}

	assert.Equal(t, ErrBundleNotFound{ID: "b1"},
		ValidationFault("b1", &WrappedError{Msg: "open /srv/store/b1", Err: ErrBundleNotFound{ID: "b1"}}),
		"a wrapping text does not reach the caller")

	unreadable := ErrBundleUnreadable{ID: "b1", Cause: pathErr}
	assert.Equal(t, unreadable, ValidationFault("b1", unreadable))

	fault := ValidationFault("b1", pathErr)
	assert.Equal(t, unreadable, fault)
	assert.True(t, errors.Is(fault, os.ErrPermission))
	assert.NotContains(t, fault.Error(), "/srv")
}
