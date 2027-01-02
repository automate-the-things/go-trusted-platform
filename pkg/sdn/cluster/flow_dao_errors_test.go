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
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFlowDAO_List_CorruptData verifies that corrupt flow data is skipped.
func TestFlowDAO_List_CorruptData(t *testing.T) {
	mock := quicbaas.NewMockStorage()
	require.NoError(t, mock.Start(context.Background()))
	defer mock.Stop(context.Background())

	logger := logging.DefaultLogger()
	dao := NewFlowDAO(mock, logger, WithFlowRequestTimeout(5*time.Second))

	mock.SetData("SDNFlow", 1, []byte("invalid-json"))

	ctx := context.Background()
	flows, err := dao.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, flows)
}

// TestFlowDAO_ListByBridge_CorruptData verifies corrupt entries are skipped.
func TestFlowDAO_ListByBridge_CorruptData(t *testing.T) {
	mock := quicbaas.NewMockStorage()
	require.NoError(t, mock.Start(context.Background()))
	defer mock.Stop(context.Background())

	logger := logging.DefaultLogger()
	dao := NewFlowDAO(mock, logger, WithFlowRequestTimeout(5*time.Second))

	mock.SetData("SDNFlow", 1, []byte("bad"))

	ctx := context.Background()
	flows, err := dao.ListByBridge(ctx, "br-1")
	require.NoError(t, err)
	assert.Empty(t, flows)
}

// TestFlowDAO_ListByBridgeAndTable_CorruptData verifies corrupt entries are skipped.
func TestFlowDAO_ListByBridgeAndTable_CorruptData(t *testing.T) {
	mock := quicbaas.NewMockStorage()
	require.NoError(t, mock.Start(context.Background()))
	defer mock.Stop(context.Background())

	logger := logging.DefaultLogger()
	dao := NewFlowDAO(mock, logger, WithFlowRequestTimeout(5*time.Second))

	mock.SetData("SDNFlow", 1, []byte("bad"))

	ctx := context.Background()
	flows, err := dao.ListByBridgeAndTable(ctx, "br-1", 0)
	require.NoError(t, err)
	assert.Empty(t, flows)
}
