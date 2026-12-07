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

// The go-quicbaas SDK DAO encodes entities with go-qrdb's JSON DAO codec,
// which go-codec v1.4.0 compiles only under codec_json: without it
// quicbaassdk.NewDAO fails with `codec "json" is not supported in this
// build`, so no SDK DAO (and no DAO not-found error) exists in an untagged
// build. The tagged runs (make test-pkg, CI) carry codec_json; the other
// isNotFoundError shapes stay in TestIsNotFoundError_AllShapes, untagged.

//go:build codec_json

package webauthn

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsNotFoundError_SDKDAOShapes(t *testing.T) {
	// The go-quicbaas SDK DAO answers a missing record with the qrdb DAO
	// not-found error; only the quicbaassdk.IsDAONotFound branch knows it.
	// The error is built through the go-quicbaas SDK alone (docs/SPEC.md
	// layer boundary): a DAO Get of a missing ID.
	daoNotFound := sdkDAONotFound(t, "user", 1)
	assert.True(t, isNotFoundError(daoNotFound), "bare SDK DAO not-found")
	assert.True(t, isNotFoundError(pointerTo(t, daoNotFound)), "pointer SDK DAO not-found")
	assert.True(t, isNotFoundError(fmt.Errorf("lookup user: %w", daoNotFound)), "wrapped SDK DAO not-found")
	assert.False(t, isNotFoundError(fmt.Errorf("lookup: %w", errors.New("kv backend unavailable"))), "wrapped backend error")
}

// emptySDKKVStore is a go-quicbaas SDK KV store holding no records: every
// Get answers "no such key". Only Get is implemented; the DAO Get path
// needs nothing else.
type emptySDKKVStore struct{ quicbaassdk.QRDBKVStore }

func (emptySDKKVStore) Get(context.Context, string) ([]byte, error) { return nil, nil }

// sdkNotFoundEntity is the smallest go-quicbaas SDK DAO entity.
type sdkNotFoundEntity struct{ ID uint64 }

func (e *sdkNotFoundEntity) EntityID() uint64      { return e.ID }
func (e *sdkNotFoundEntity) SetEntityID(id uint64) { e.ID = id }

// sdkDAONotFound returns the error a go-quicbaas SDK DAO Get of a missing
// ID answers.
func sdkDAONotFound(t *testing.T, entityType string, id uint64) error {
	t.Helper()
	dao, err := quicbaassdk.NewDAO(emptySDKKVStore{}, entityType,
		func() *sdkNotFoundEntity { return &sdkNotFoundEntity{} })
	require.NoError(t, err)
	_, err = dao.Get(context.Background(), id)
	require.Error(t, err)
	require.True(t, quicbaassdk.IsDAONotFound(err), "SDK DAO Get of a missing ID: %v", err)
	return err
}

// pointerTo returns a pointer to err's value, as an error.
func pointerTo(t *testing.T, err error) error {
	t.Helper()
	p := reflect.New(reflect.TypeOf(err))
	p.Elem().Set(reflect.ValueOf(err))
	ptr, ok := p.Interface().(error)
	require.True(t, ok, "pointer to %T is not an error", err)
	return ptr
}
