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

package cluster

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// childDeleteStorage changes what a delete of one entity type does.
type childDeleteStorage struct {
	*quicbaas.MockStorage
	entityType string
	failWith   error // the delete fails with this error
	vanish     bool  // the entity is gone by the time it is read for the delete
}

func (s *childDeleteStorage) Get(ctx context.Context, entityType string, id, shardID uint64) ([]byte, bool, error) {
	if s.vanish && entityType == s.entityType {
		if err := s.MockStorage.Delete(ctx, entityType, id, shardID); err != nil {
			return nil, false, err
		}
		return nil, false, nil
	}
	return s.MockStorage.Get(ctx, entityType, id, shardID)
}

func (s *childDeleteStorage) Delete(ctx context.Context, entityType string, id, shardID uint64) error {
	if s.failWith != nil && entityType == s.entityType {
		return s.failWith
	}
	return s.MockStorage.Delete(ctx, entityType, id, shardID)
}

// newBridgeWithChildren returns a state manager that holds the bridge br-test
// with the flow flow-1 and the port port-1.
func newBridgeWithChildren(t *testing.T, entityType string) (*QuicBaaSStateManager, *childDeleteStorage) {
	t.Helper()
	ctx := context.Background()
	storage := &childDeleteStorage{MockStorage: quicbaas.NewMockStorage(), entityType: entityType}
	require.NoError(t, storage.Start(ctx))
	t.Cleanup(func() { _ = storage.Stop(context.Background()) })

	sm := NewQuicBaaSStateManager(storage, logging.DefaultLogger(), WithStateManagerTimeout(5*time.Second))
	require.NoError(t, sm.CreateBridge(ctx, &BridgeState{ID: "br-test", Name: "test-bridge"}))
	require.NoError(t, sm.CreatePort(ctx, &PortState{ID: "port-1", Name: "eth0", BridgeID: "br-test"}))
	require.NoError(t, sm.CreateFlow(ctx, &FlowState{
		ID:       "flow-1",
		BridgeID: "br-test",
		Match:    &FlowMatch{},
		Actions:  []*FlowAction{{Type: ActionNormal}},
	}))
	return sm, storage
}

func TestDeleteBridge_ChildDeleteFailureKeepsTheBridge(t *testing.T) {
	for _, tt := range []struct{ entityType, child string }{
		{entityTypeFlow, "flow-1"},
		{entityTypePort, "port-1"},
	} {
		t.Run(tt.entityType, func(t *testing.T) {
			ctx := context.Background()
			sm, storage := newBridgeWithChildren(t, tt.entityType)
			cause := errors.New("storage refused the delete")
			storage.failWith = cause

			err := sm.DeleteBridge(ctx, "br-test", 1)
			require.ErrorIs(t, err, cause)
			assert.Contains(t, err.Error(), tt.child, "the error names what could not be deleted")
			_, err = sm.GetBridge(ctx, "br-test")
			require.NoError(t, err, "the bridge stays while a child is left")

			// The same call works once the child can be deleted.
			storage.failWith = nil
			require.NoError(t, sm.DeleteBridge(ctx, "br-test", 1))
			_, err = sm.GetBridge(ctx, "br-test")
			var gone ErrBridgeNotFound
			require.ErrorAs(t, err, &gone)
		})
	}
}

func TestDeleteBridge_ChildAlreadyGoneIsNoFailure(t *testing.T) {
	for _, entityType := range []string{entityTypeFlow, entityTypePort} {
		t.Run(entityType, func(t *testing.T) {
			ctx := context.Background()
			sm, storage := newBridgeWithChildren(t, entityType)
			storage.vanish = true

			require.NoError(t, sm.DeleteBridge(ctx, "br-test", 1))
			_, err := sm.GetBridge(ctx, "br-test")
			var gone ErrBridgeNotFound
			require.ErrorAs(t, err, &gone)
		})
	}
}
