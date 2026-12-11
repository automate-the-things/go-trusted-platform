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

package quicbaas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startedMockStorage(t *testing.T) *MockStorage {
	t.Helper()
	mock := NewMockStorage()
	require.NoError(t, mock.Start(context.Background()))
	return mock
}

func TestMockStorage_PutIfUnchanged(t *testing.T) {
	ctx := context.Background()
	mock := startedMockStorage(t)

	written, err := mock.PutIfUnchanged(ctx, "T", 1, []byte("old"), []byte("new"), 0)
	require.NoError(t, err)
	assert.False(t, written, "an absent entity does not match expected bytes")

	written, err = mock.PutIfUnchanged(ctx, "T", 1, nil, []byte("v1"), 0)
	require.NoError(t, err)
	assert.True(t, written, "nil expected creates an absent entity")

	written, err = mock.PutIfUnchanged(ctx, "T", 1, nil, []byte("other"), 0)
	require.NoError(t, err)
	assert.False(t, written, "nil expected does not overwrite an existing entity")

	written, err = mock.PutIfUnchanged(ctx, "T", 1, []byte("stale"), []byte("other"), 0)
	require.NoError(t, err)
	assert.False(t, written, "stale expected bytes write nothing")

	written, err = mock.PutIfUnchanged(ctx, "T", 1, []byte("v1"), []byte("v2"), 0)
	require.NoError(t, err)
	assert.True(t, written)

	data, found, err := mock.Get(ctx, "T", 1, 0)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, "v2", string(data))
}

func TestGenericDAO_CompareAndUpdate_Saves(t *testing.T) {
	ctx := context.Background()
	dao := newMockTestRoleStore(t, startedMockStorage(t))
	require.NoError(t, dao.Save(ctx, &TestRole{ID: 11, Name: "before"}))

	require.NoError(t, dao.CompareAndUpdate(ctx, 11, func(role *TestRole) error {
		role.Name = "after"
		return nil
	}))

	got, err := dao.Get(ctx, 11)
	require.NoError(t, err)
	assert.Equal(t, "after", got.Name)
}

func TestGenericDAO_CompareAndUpdate_MutateErrorWritesNothing(t *testing.T) {
	ctx := context.Background()
	dao := newMockTestRoleStore(t, startedMockStorage(t))
	require.NoError(t, dao.Save(ctx, &TestRole{ID: 12, Name: "before"}))

	refusal := errors.New("refused")
	err := dao.CompareAndUpdate(ctx, 12, func(role *TestRole) error {
		role.Name = "after"
		return refusal
	})
	assert.Same(t, refusal, err, "mutate's error is returned as is")

	got, err := dao.Get(ctx, 12)
	require.NoError(t, err)
	assert.Equal(t, "before", got.Name)
}

func TestGenericDAO_CompareAndUpdate_NotFound(t *testing.T) {
	dao := newMockTestRoleStore(t, startedMockStorage(t))
	err := dao.CompareAndUpdate(context.Background(), 13, func(*TestRole) error { return nil })
	assert.ErrorAs(t, err, &ErrNotFound{})
}

func TestGenericDAO_CompareAndUpdate_UnsupportedStore(t *testing.T) {
	ctx := context.Background()
	mock := startedMockStorage(t)
	// Embedding the interface hides PutIfUnchanged: a store with put and get only.
	dao := newMockTestRoleStoreOn(t, struct{ Storage }{mock})
	require.NoError(t, dao.Save(ctx, &TestRole{ID: 14, Name: "before"}))

	called := false
	err := dao.CompareAndUpdate(ctx, 14, func(*TestRole) error {
		called = true
		return nil
	})
	assert.ErrorAs(t, err, &ErrConditionalSaveUnsupported{})
	assert.False(t, called, "nothing is read or changed on a store without compare-and-set")
}

// interferingStorage is a MockStorage on which another writer changes the
// entity just before each of the first `times` conditional saves, as a second
// control-plane process would between this one's read and its save.
type interferingStorage struct {
	*MockStorage
	times int
	count int
}

func (s *interferingStorage) PutIfUnchanged(ctx context.Context, entityType string, id uint64, expected, data []byte, shardID uint64) (bool, error) {
	if s.count < s.times {
		s.count++
		other, err := json.Marshal(&TestRole{ID: id, Name: fmt.Sprintf("other-%d", s.count)})
		if err != nil {
			return false, err
		}
		if err := s.MockStorage.Put(ctx, entityType, id, other, shardID); err != nil {
			return false, err
		}
	}
	return s.MockStorage.PutIfUnchanged(ctx, entityType, id, expected, data, shardID)
}

func TestGenericDAO_CompareAndUpdate_RereadsAfterAnotherWriter(t *testing.T) {
	ctx := context.Background()
	storage := &interferingStorage{MockStorage: startedMockStorage(t), times: 1}
	dao := newMockTestRoleStoreOn(t, storage)
	require.NoError(t, dao.Save(ctx, &TestRole{ID: 15, Name: "before"}))

	var seen []string
	require.NoError(t, dao.CompareAndUpdate(ctx, 15, func(role *TestRole) error {
		seen = append(seen, role.Name)
		role.Name += "+mine"
		return nil
	}))

	assert.Equal(t, []string{"before", "other-1"}, seen, "the second attempt sees the other writer's state")
	got, err := dao.Get(ctx, 15)
	require.NoError(t, err)
	assert.Equal(t, "other-1+mine", got.Name, "the other writer's change is kept, not overwritten")
}

func TestGenericDAO_CompareAndUpdate_GivesUpOnConcurrentUpdates(t *testing.T) {
	ctx := context.Background()
	storage := &interferingStorage{MockStorage: startedMockStorage(t), times: compareAndUpdateAttempts}
	dao := newMockTestRoleStoreOn(t, storage)
	require.NoError(t, dao.Save(ctx, &TestRole{ID: 16, Name: "before"}))

	calls := 0
	err := dao.CompareAndUpdate(ctx, 16, func(role *TestRole) error {
		calls++
		role.Name = "mine"
		return nil
	})
	assert.ErrorAs(t, err, &ErrConcurrentUpdate{})
	assert.Equal(t, compareAndUpdateAttempts, calls)

	got, err := dao.Get(ctx, 16)
	require.NoError(t, err)
	assert.Equal(t, fmt.Sprintf("other-%d", compareAndUpdateAttempts), got.Name, "no attempt overwrote the other writer")
}

func newMockTestRoleStoreOn(t *testing.T, storage Storage) *GenericDAO[*TestRole] {
	t.Helper()
	return NewGenericDAO[*TestRole](
		storage,
		"TestRole",
		func() *TestRole { return &TestRole{} },
		newTestLogger(t),
	)
}
