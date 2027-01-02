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

package kms

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	kmssvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/kms"
)

func TestKeyRun964_JSONCarriesTheBackendAnswer(t *testing.T) {
	flags := startKMSServer964(t, newFakeKMSServer964())
	f := flags(cli.OutputFormatJSON)

	out, err := capture964(t, func() error { return runKeyGenerate(f, "tenant-kek", "aes-256", "encrypt", true, true, "", "", "ops") })
	require.NoError(t, err)
	var generated kmssvc.GenerateKeyResult
	require.NoError(t, json.Unmarshal([]byte(out), &generated))
	require.NotNil(t, generated.Key)
	assert.Equal(t, "tenant-kek", generated.Key.KeyID)
	assert.Equal(t, uint64(3), generated.Key.Version)

	out, err = capture964(t, func() error { return runKeyGet(f, "tenant-kek", 3) })
	require.NoError(t, err)
	var got kmssvc.GetKeyResult
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	require.NotNil(t, got.Metadata)
	assert.Equal(t, "Tenant KEK", got.Metadata.Name)

	out, err = capture964(t, func() error { return runKeyList(f, 10, "") })
	require.NoError(t, err)
	var listed kmssvc.ListKeysResult
	require.NoError(t, json.Unmarshal([]byte(out), &listed))
	require.Len(t, listed.Keys, 1)
	assert.Equal(t, "page-2", listed.NextCursor)

	out, err = capture964(t, func() error { return runKeyDelete(f, "tenant-kek", 7, false) })
	require.NoError(t, err)
	var deleted kmssvc.DeleteKeyResult
	require.NoError(t, json.Unmarshal([]byte(out), &deleted))
	assert.Equal(t, "tenant-kek", deleted.KeyID)

	out, err = capture964(t, func() error { return runKeyRotate(f, "tenant-kek", true) })
	require.NoError(t, err)
	var rotated kmssvc.RotateKeyResult
	require.NoError(t, json.Unmarshal([]byte(out), &rotated))
	assert.Equal(t, uint64(4), rotated.NewVersion)

	out, err = capture964(t, func() error { return runKeyVersions(f, "tenant-kek", 10, "") })
	require.NoError(t, err)
	assert.Equal(t, "tenant-kek", json964(t, out)["key_id"])
}

func TestKeyRun964_TablePrintsTheKey(t *testing.T) {
	flags := startKMSServer964(t, newFakeKMSServer964())
	f := flags(cli.OutputFormatTable)

	cases := []struct {
		name string
		run  func() error
		want []string
	}{
		{"generate", func() error { return runKeyGenerate(f, "tenant-kek", "aes-256", "encrypt", true, true, "", "", "") },
			[]string{"Key generated successfully: tenant-kek", "Tenant KEK", "wraps tenant DEKs"}},
		{"get", func() error { return runKeyGet(f, "tenant-kek", 0) },
			[]string{"tenant-kek", "Tenant KEK", "wraps tenant DEKs", "Updated At"}},
		{"list", func() error { return runKeyList(f, 10, "") }, []string{"tenant-kek", "Total Count", "7", "page-2"}},
		{"delete scheduled", func() error { return runKeyDelete(f, "tenant-kek", 7, false) },
			[]string{"Key tenant-kek scheduled for deletion", "Deletion Date"}},
		{"delete forced", func() error { return runKeyDelete(f, "tenant-kek", 0, true) }, []string{"Key tenant-kek deleted permanently"}},
		{"rotate", func() error { return runKeyRotate(f, "tenant-kek", false) }, []string{"Key tenant-kek rotated successfully", "4"}},
		{"versions", func() error { return runKeyVersions(f, "tenant-kek", 10, "") }, []string{"3"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := capture964(t, tc.run)
			require.NoError(t, err)
			for _, want := range tc.want {
				assert.Contains(t, out, want)
			}
		})
	}
}

func TestKeyRun964_ListWithNoKeys(t *testing.T) {
	srv := newFakeKMSServer964()
	srv.listKeys = &platformv1.ListKeysResponse{}
	flags := startKMSServer964(t, srv)

	out, err := capture964(t, func() error { return runKeyList(flags(cli.OutputFormatTable), 10, "") })
	require.NoError(t, err)
	assert.Contains(t, out, "No keys found")
}

func TestKeyRun964_BackendFailureIsWrapped(t *testing.T) {
	srv := newFakeKMSServer964()
	srv.fail = errBackend964
	flags := startKMSServer964(t, srv)
	f := flags(cli.OutputFormatJSON)

	cases := []struct {
		msg string
		run func() error
	}{
		{"failed to generate key", func() error { return runKeyGenerate(f, "k", "aes-256", "encrypt", false, false, "", "", "") }},
		{"failed to get key", func() error { return runKeyGet(f, "k", 0) }},
		{"failed to list keys", func() error { return runKeyList(f, 10, "") }},
		{"failed to delete key", func() error { return runKeyDelete(f, "k", 7, false) }},
		{"failed to rotate key", func() error { return runKeyRotate(f, "k", false) }},
	}
	for _, tc := range cases {
		t.Run(tc.msg, func(t *testing.T) {
			err := tc.run()
			var wrapped *WrappedError
			require.ErrorAs(t, err, &wrapped)
			assert.Equal(t, tc.msg, wrapped.Msg)
			assert.Equal(t, codes.Unavailable, status.Code(errors.Unwrap(err)))
			assert.Contains(t, err.Error(), tc.msg+": ")
		})
	}

	var versionsErr ErrListKeyVersionsFailed
	require.ErrorAs(t, runKeyVersions(f, "k", 10, ""), &versionsErr)
	assert.Equal(t, "k", versionsErr.KeyID)
}

func TestKeyRun964_GenerateRejectsBadArguments(t *testing.T) {
	flags := startKMSServer964(t, newFakeKMSServer964())
	f := flags(cli.OutputFormatJSON)

	var algErr ErrInvalidKeyAlgorithm
	require.ErrorAs(t, runKeyGenerate(f, "k", "rot13", "encrypt", false, false, "", "", ""), &algErr)
	assert.Equal(t, "rot13", algErr.Algorithm)

	require.Error(t, runKeyGenerate(f, "k", "aes-256", "launch", false, false, "", "", ""))
}

func TestKeyRun964_GenerateAppliesTheDisplayName(t *testing.T) {
	flags := startKMSServer964(t, newFakeKMSServer964())
	f := flags(cli.OutputFormatJSON)

	var renamed atomic.Pointer[kms.UpdateKeyMetadataRequest]
	t.Cleanup(SetKMSClientFactory(func(*cli.BaseCommand) (quicbaassdk.KMSClient, error) {
		return &fakeKMSClient{updateKeyMetadataFn: func(_ context.Context, req *kms.UpdateKeyMetadataRequest) (*kms.KeyMetadataResponse, error) {
			renamed.Store(req)
			return &kms.KeyMetadataResponse{KeyID: req.KeyID, Name: req.Name}, nil
		}}, nil
	}))

	out, err := capture964(t, func() error {
		return runKeyGenerate(f, "tenant-kek", "aes-256", "encrypt", false, false, "Display", "", "")
	})
	require.NoError(t, err)
	require.NotNil(t, renamed.Load())
	assert.Equal(t, "Display", renamed.Load().Name)
	var generated kmssvc.GenerateKeyResult
	require.NoError(t, json.Unmarshal([]byte(out), &generated))
	assert.Equal(t, "Display", generated.Metadata.Name)

	t.Cleanup(SetKMSClientFactory(func(*cli.BaseCommand) (quicbaassdk.KMSClient, error) { return nil, errFactory964 }))
	require.ErrorIs(t, runKeyGenerate(f, "tenant-kek", "aes-256", "encrypt", false, false, "Display", "", ""), errFactory964)
}
