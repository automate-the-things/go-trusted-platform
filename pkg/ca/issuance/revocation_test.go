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

package issuance

import (
	"context"
	"errors"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-quicbaas/pkg/api"
	"github.com/jeremyhahn/go-quicbaas/pkg/catalog"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/objectstorage"
	baaserrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
)

type fakeRevocationCA struct {
	revoked bool
	err     error
}

func (f fakeRevocationCA) IsRevoked(*big.Int) (bool, error) { return f.revoked, f.err }

type fakeRevocationObjects struct {
	err error
	key *string
}

func (f fakeRevocationObjects) GetObject(_ context.Context, req *objectstorage.GetObjectRequest) (*objectstorage.GetObjectResponse, error) {
	if f.key != nil {
		*f.key = req.Key
	}
	if f.err != nil {
		return nil, f.err
	}
	return &objectstorage.GetObjectResponse{}, nil
}

func TestIsRevoked(t *testing.T) {
	outage := errors.New("connection refused")
	missing := errors.New("object not found")
	// serviceErr is what the object storage service makes of any catalog error.
	serviceErr := func(cause error) error {
		return api.NewNotFoundWithCauseError("objectstorage.GetObject", "object", cause)
	}
	// remoteErr is the same answer after a remote transport kept only its text.
	remoteErr := func(cause error) error {
		return baaserrors.NewNotFound("objectstorage.GetObject", serviceErr(cause).Error())
	}
	noEntry := catalog.NewEntryNotFoundError("default:revocations/255.json")
	closed := catalog.NewCatalogClosedError()
	unreadable := catalog.NewStorageError("get", outage)
	refused := catalog.NewKeyInvalidError("revocations/255.json", "missing separator ':'")
	lostBlob := api.NewStorageOperationError("objectstorage.GetObject", "read from backend", errors.New("key not found: revocations/255.json"))
	remoteClosed, remoteUnreadable, remoteRefused := remoteErr(closed), remoteErr(unreadable), remoteErr(refused)

	tests := []struct {
		name    string
		ca      RevocationChecker
		objects RevocationObjects
		revoked bool
		wantErr error
	}{
		{name: "CA says revoked", ca: fakeRevocationCA{revoked: true}, revoked: true},
		{name: "CA says revoked during a store outage", ca: fakeRevocationCA{revoked: true}, objects: fakeRevocationObjects{err: outage}, revoked: true},
		{name: "record says revoked", ca: fakeRevocationCA{}, objects: fakeRevocationObjects{}, revoked: true},
		{name: "record says revoked when the CA fails", ca: fakeRevocationCA{err: outage}, objects: fakeRevocationObjects{}, revoked: true},
		{name: "no record and CA says no", ca: fakeRevocationCA{}, objects: fakeRevocationObjects{err: missing}},
		{name: "CA alone says no", ca: fakeRevocationCA{}},
		{name: "store alone has no record", objects: fakeRevocationObjects{err: missing}},
		{name: "store read fails", ca: fakeRevocationCA{}, objects: fakeRevocationObjects{err: outage}, wantErr: outage},
		{name: "missing service is an outage", ca: fakeRevocationCA{}, objects: fakeRevocationObjects{err: errServiceMissing}, wantErr: errServiceMissing},
		{name: "CA lookup fails", ca: fakeRevocationCA{err: outage}, objects: fakeRevocationObjects{err: missing}, wantErr: outage},
		{name: "nothing to ask", wantErr: errNoRevocationSource},
		{name: "catalog has no entry", objects: fakeRevocationObjects{err: serviceErr(noEntry)}},
		{name: "remote catalog has no entry", objects: fakeRevocationObjects{err: remoteErr(noEntry)}},
		{name: "remote not found without a cause", objects: fakeRevocationObjects{err: baaserrors.NewNotFound("objectstorage.GetObject", "no such object")}},
		{name: "adapter names the missing key", objects: fakeRevocationObjects{err: errors.New("object not found: revocations/255.json")}},
		{name: "catalog is closed", ca: fakeRevocationCA{}, objects: fakeRevocationObjects{err: serviceErr(closed)}, wantErr: closed},
		{name: "catalog read fails", ca: fakeRevocationCA{}, objects: fakeRevocationObjects{err: serviceErr(unreadable)}, wantErr: outage},
		{name: "remote catalog is closed", ca: fakeRevocationCA{}, objects: fakeRevocationObjects{err: remoteClosed}, wantErr: remoteClosed},
		{name: "remote catalog read fails", ca: fakeRevocationCA{}, objects: fakeRevocationObjects{err: remoteUnreadable}, wantErr: remoteUnreadable},
		{name: "record is listed but its content is lost", ca: fakeRevocationCA{}, objects: fakeRevocationObjects{err: lostBlob}, wantErr: lostBlob},
		{name: "store refuses the name and CA says no", ca: fakeRevocationCA{}, objects: fakeRevocationObjects{err: serviceErr(refused)}},
		{name: "remote store refuses the name and CA says no", ca: fakeRevocationCA{}, objects: fakeRevocationObjects{err: remoteRefused}},
		{name: "store alone refuses the name", objects: fakeRevocationObjects{err: serviceErr(refused)}, wantErr: refused},
		{name: "remote store alone refuses the name", objects: fakeRevocationObjects{err: remoteRefused}, wantErr: remoteRefused},
		{name: "store refuses the name and the CA fails", ca: fakeRevocationCA{err: outage}, objects: fakeRevocationObjects{err: serviceErr(refused)}, wantErr: outage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			revoked, err := IsRevoked(context.Background(), tt.ca, tt.objects, big.NewInt(255))
			assert.Equal(t, tt.revoked, revoked)
			if tt.wantErr == nil {
				require.NoError(t, err)
				return
			}
			var lookup *RevocationLookupError
			require.ErrorAs(t, err, &lookup)
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

var errServiceMissing = errors.New("service not found")

func TestIsRevoked_ReadsTheDecimalSerialRecord(t *testing.T) {
	var key string
	_, err := IsRevoked(context.Background(), nil, fakeRevocationObjects{key: &key}, big.NewInt(255))
	require.NoError(t, err)
	assert.Equal(t, "revocations/255.json", key)
}
