// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/query"
	baaserrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// remoteKV is the cluster's KV behind a fake remote SDK client: plain
// Get/Put/List, and the KV transaction served the way the gRPC transport
// serves it (method Transaction; Execute is unimplemented).
type remoteKV struct {
	mu   sync.Mutex
	data map[string]map[uint64][]byte
	txns int
}

func (r *remoteKV) put(entityType string, id uint64, data []byte) {
	if r.data[entityType] == nil {
		r.data[entityType] = map[uint64][]byte{}
	}
	r.data[entityType][id] = append([]byte(nil), data...)
}

type remoteKVClient struct {
	quicbaassdk.KVClient
	kv *remoteKV
}

func (c remoteKVClient) Get(_ context.Context, req *service.GetRequest) (*service.GetResponse, error) {
	c.kv.mu.Lock()
	defer c.kv.mu.Unlock()
	data, ok := c.kv.data[req.EntityType][req.ID]
	return &service.GetResponse{Found: ok, Data: append([]byte(nil), data...)}, nil
}

func (c remoteKVClient) Put(_ context.Context, req *service.PutRequest) (*service.PutResponse, error) {
	c.kv.mu.Lock()
	defer c.kv.mu.Unlock()
	c.kv.put(req.EntityType, req.ID, req.Data)
	return &service.PutResponse{}, nil
}

func (c remoteKVClient) List(_ context.Context, req *service.ListRequest) (*service.ListResponse, error) {
	c.kv.mu.Lock()
	defer c.kv.mu.Unlock()
	resp := &service.ListResponse{}
	for id, data := range c.kv.data[req.EntityType] {
		resp.Entities = append(resp.Entities, &service.Entity{ID: id, EntityType: req.EntityType, Data: append([]byte(nil), data...)})
	}
	return resp, nil
}

// remoteQuery has no secondary index: lookups fall back to a scan.
type remoteQuery struct{}

func (remoteQuery) Execute(context.Context, *query.QueryRequest) (*query.QueryResponse, error) {
	return nil, errors.New("no secondary index")
}

type remoteTransport struct {
	quicbaassdk.Transport
	kv *remoteKV
}

func (t remoteTransport) Request(_ context.Context, svc, method string, req interface{}) (interface{}, error) {
	if svc != "quicbaas.Transaction" || method != "Transaction" {
		return nil, baaserrors.NewUnimplemented("kvHandler.handleRequest", "unsupported method: "+method)
	}
	txn := req.(*service.TransactionRequest)
	t.kv.mu.Lock()
	defer t.kv.mu.Unlock()
	t.kv.txns++
	for _, c := range txn.Compare {
		data, found := t.kv.data[c.EntityType][c.ID]
		switch c.Target {
		case service.CompareTargetExists:
			if found {
				return &service.TransactionResponse{}, nil
			}
		case service.CompareTargetValue:
			if !found || !bytes.Equal(data, c.Value) {
				return &service.TransactionResponse{}, nil
			}
		default:
			return nil, errors.New("unexpected compare target")
		}
	}
	for _, op := range txn.Success {
		switch op.OpType {
		case service.TransactionOpTypePut:
			t.kv.put(op.EntityType, op.ID, op.Data)
		case service.TransactionOpTypeDelete:
			delete(t.kv.data[op.EntityType], op.ID)
		}
	}
	return &service.TransactionResponse{Succeeded: true}, nil
}

type remoteSDK struct {
	quicbaassdk.Client
	kv *remoteKV
}

func (c remoteSDK) KV() quicbaassdk.KVClient       { return remoteKVClient{kv: c.kv} }
func (c remoteSDK) Query() quicbaassdk.QueryClient { return remoteQuery{} }
func (c remoteSDK) Transport() quicbaassdk.Transport {
	return remoteTransport{kv: c.kv}
}

// On the remote transport (an SDK storage with no embedded service) an
// ordinary invitation is accepted: the conditional write goes to the
// cluster as one KV transaction (#3359).
func TestInvitationService_Accept_RemoteSDKStorage(t *testing.T) {
	ctx := context.Background()
	kv := &remoteKV{data: map[string]map[uint64][]byte{}}
	storage, err := quicbaas.NewSDKStorage(remoteSDK{kv: kv})
	require.NoError(t, err)
	require.NoError(t, storage.Start(ctx))
	logger := logging.DefaultLogger()
	invDAO := quicbaas.NewInvitationDAO(storage, logger)
	users := quicbaas.NewUserDAO(storage, logger)

	now := time.Now()
	inv := &entities.Invitation{
		ID: 7301, Token: "tok-remote", TenantID: "tenant-a", Email: "member@example.com",
		Role: "member", Status: entities.InvitationStatusPending,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	seed, err := json.Marshal(inv)
	require.NoError(t, err)
	kv.mu.Lock()
	kv.put("Invitation", inv.ID, seed)
	kv.mu.Unlock()
	stored, err := invDAO.Get(ctx, inv.ID)
	require.NoError(t, err, "the seeded record is the DAO's invitation")
	require.Equal(t, inv.Token, stored.Token)

	svc := NewInvitationService(logger, invDAO, users)
	require.NoError(t, svc.Accept(ctx, inv.Token, 42))

	got, err := invDAO.Get(ctx, inv.ID)
	require.NoError(t, err)
	assert.Equal(t, entities.InvitationStatusAccepted, got.Status)
	assert.Equal(t, uint64(42), got.AcceptedByID)
	assert.Equal(t, 1, kv.txns, "the accept is one KV transaction")
}
