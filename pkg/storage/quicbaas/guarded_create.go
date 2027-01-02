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

package quicbaas

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"sync"

	"github.com/jeremyhahn/go-quicbaas/pkg/service"
	sdkparamstore "github.com/jeremyhahn/go-quicbaas/sdk/go/client/parameterstore"
	quicbaasErrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
)

// GuardedCreator creates a key only when nothing is stored at it. The check
// and the write are one step in the store, so among every process sharing
// the store exactly one caller creates a given key: the others are told it
// exists. It is the guard for a claim that must be once per cluster, such
// as a profile's first-use EK pin.
type GuardedCreator interface {
	// PutIfAbsent stores value at key and reports true when key held no
	// value; it reports false, and stores nothing, when key already exists.
	PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error)

	// ReleaseGuarded removes key, so the next PutIfAbsent of it creates it
	// again. Releasing a key that is not there is not an error.
	ReleaseGuarded(ctx context.Context, key string) error
}

var (
	// *Client is the store pkg/app passes the datastores (dbFactory.Client()).
	_ GuardedCreator = (*Client)(nil)
	_ GuardedCreator = (*SDKStorage)(nil)
	_ GuardedCreator = (*MockStorage)(nil)
)

// ErrGuardedCreate wraps a store failure of a guarded create or release.
type ErrGuardedCreate struct {
	Key string
	Err error
}

func (e *ErrGuardedCreate) Error() string {
	return "guarded create of " + e.Key + " failed: " + e.Err.Error()
}

func (e *ErrGuardedCreate) Unwrap() error { return e.Err }

// guardedCreate creates key in the QuicBaaS ParameterStore with Overwrite
// false: the ParameterStore refuses the write server-side, with
// AlreadyExists, when the parameter is there, so the claim holds across
// every control-plane node sharing the cluster (the pattern of the TOFU pin
// store, pinStoreBackend.PutIfAbsent).
func guardedCreate(ctx context.Context, ps sdkparamstore.Client, key string, value []byte) (bool, error) {
	if ps == nil {
		return false, &ErrGuardedCreate{Key: key, Err: ErrNilPinStoreBackend{}}
	}
	_, err := ps.SetParameter(ctx, &sdkparamstore.SetParameterRequest{
		Path:      key,
		Value:     value,
		Type:      "binary",
		Overwrite: false,
	})
	if err != nil {
		if quicbaasErrors.IsAlreadyExists(err) || isPinAlreadyExistsString(err) {
			return false, nil
		}
		return false, &ErrGuardedCreate{Key: key, Err: err}
	}
	return true, nil
}

// guardedRelease deletes key from the ParameterStore; a key that is not
// there is already released.
func guardedRelease(ctx context.Context, ps sdkparamstore.Client, key string) error {
	if ps == nil {
		return &ErrGuardedCreate{Key: key, Err: ErrNilPinStoreBackend{}}
	}
	if _, err := ps.DeleteParameter(ctx, &sdkparamstore.DeleteParameterRequest{Path: key}); err != nil {
		if quicbaasErrors.IsNotFound(err) || isPinNotFoundString(err) {
			return nil
		}
		return &ErrGuardedCreate{Key: key, Err: err}
	}
	return nil
}

// PutIfAbsent creates key in the cluster's ParameterStore, once.
func (c *Client) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	// An embedded service is called directly: its transport serves no
	// ParameterStore.
	if svc := c.Service(); svc != nil {
		return embeddedGuardedCreate(c.ensureDeadline(ctx), svc, key, value)
	}
	sdk := c.SDK()
	if sdk == nil {
		return false, ErrServerNotStarted{}
	}
	return guardedCreate(c.ensureDeadline(ctx), sdk.ParameterStore(), key, value)
}

// ReleaseGuarded removes a key PutIfAbsent created.
func (c *Client) ReleaseGuarded(ctx context.Context, key string) error {
	// An embedded service is called directly: its transport serves no
	// ParameterStore.
	if svc := c.Service(); svc != nil {
		return embeddedGuardedRelease(c.ensureDeadline(ctx), svc, key)
	}
	sdk := c.SDK()
	if sdk == nil {
		return ErrServerNotStarted{}
	}
	return guardedRelease(c.ensureDeadline(ctx), sdk.ParameterStore(), key)
}

// guardedEntityType is the KV entity type that holds guarded keys on an
// embedded service, whose transport serves no ParameterStore.
const guardedEntityType = "gtp_guarded_keys"

// guardedEntityID maps a guarded key to its KV entity ID (FNV-1a, never 0).
func guardedEntityID(key string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	if id := h.Sum64(); id != 0 {
		return id
	}
	return 1
}

// embeddedGuardedCreate is the guarded create on an embedded service: one
// compare-and-swap transaction that writes the key's entity only when it does
// not exist (an Exists compare with NotEqual holds for an absent key).
func embeddedGuardedCreate(ctx context.Context, svc service.QuicBaaS, key string, value []byte) (bool, error) {
	id := guardedEntityID(key)
	resp, err := svc.Transaction(ctx, &service.TransactionRequest{
		Compare: []*service.CompareCondition{{
			EntityType: guardedEntityType,
			ID:         id,
			Target:     service.CompareTargetExists,
			Operator:   service.CompareOperatorNotEqual,
		}},
		Success: []*service.TransactionOp{{
			OpType:     service.TransactionOpTypePut,
			EntityType: guardedEntityType,
			ID:         id,
			Data:       value,
		}},
	})
	if err != nil {
		return false, &ErrGuardedCreate{Key: key, Err: err}
	}
	return resp != nil && resp.Succeeded, nil
}

// embeddedGuardedRelease deletes the key's entity on an embedded service in
// a transaction; deleting an absent entity is not an error.
func embeddedGuardedRelease(ctx context.Context, svc service.QuicBaaS, key string) error {
	_, err := svc.Transaction(ctx, &service.TransactionRequest{
		Success: []*service.TransactionOp{{
			OpType:     service.TransactionOpTypeDelete,
			EntityType: guardedEntityType,
			ID:         guardedEntityID(key),
		}},
	})
	if err != nil && !IsNotFound(err) && !isNotFoundString(err) {
		return &ErrGuardedCreate{Key: key, Err: err}
	}
	return nil
}

// swapStripes order the swaps of one record within the process.
var swapStripes [64]sync.Mutex

// lockSwapStripe locks the stripe of one record and returns its unlock. The
// standalone embedded backend does not order one transaction's compare and
// put against another's, so concurrent swaps of a record could each see the
// bytes they expected. The embedded store is served by this process alone,
// whether a swap reaches it directly or through an SDK client's embedded
// transport, so a fixed set of stripes orders them all; no lock outlives the
// call and the set never grows.
func lockSwapStripe(entityType string, id uint64) func() {
	stripe := &swapStripes[guardedEntityID(fmt.Sprintf("%s/%d", entityType, id))%uint64(len(swapStripes))]
	stripe.Lock()
	return stripe.Unlock
}

// errRecordSwapUnsupported is the compare-and-swap refused on a storage that
// cannot apply it atomically (no SDK client, or a transport that serves no
// KV transaction), so a conditional write there fails rather than degrading
// to a read followed by a plain write.
var errRecordSwapUnsupported = errors.New("storage has no atomic record compare-and-swap")

// recordSwapper replaces one stored record only while it still holds the
// bytes its caller read: expected nil means the record must be absent, and
// data nil deletes the record instead of writing it. It
// reports false, having written nothing, when another writer changed the
// record first. The swap is one KV transaction, so it leaves no guard key
// behind and needs no lock held across calls.
type recordSwapper interface {
	swapRecord(ctx context.Context, entityType string, id, shardID uint64, expected, data []byte) (bool, error)
}

// embeddedSwapRecord is recordSwapper on the embedded service: one
// transaction compares the record (its absence, or its stored value) and
// puts data when it matches.
func embeddedSwapRecord(ctx context.Context, svc service.QuicBaaS, entityType string, id, shardID uint64, expected, data []byte) (bool, error) {
	defer lockSwapStripe(entityType, id)()
	resp, err := svc.Transaction(ctx, swapRequest(entityType, id, shardID, expected, data))
	if err != nil {
		return false, fmt.Errorf("compare-and-swap %s %d: %w", entityType, id, err)
	}
	return resp != nil && resp.Succeeded, nil
}

// swapRequest is the one KV transaction of a record swap: it compares the
// record (its absence when expected is nil, else its stored value) and puts
// data, or deletes the record when data is nil, when the compare holds.
func swapRequest(entityType string, id, shardID uint64, expected, data []byte) *service.TransactionRequest {
	cmp := &service.CompareCondition{
		EntityType: entityType,
		ID:         id,
		Target:     service.CompareTargetExists,
		Operator:   service.CompareOperatorNotEqual,
	}
	if expected != nil {
		cmp.Target = service.CompareTargetValue
		cmp.Operator = service.CompareOperatorEqual
		cmp.Value = expected
	}
	op := &service.TransactionOp{
		OpType:     service.TransactionOpTypePut,
		EntityType: entityType,
		ID:         id,
		Data:       data,
	}
	if data == nil {
		op = &service.TransactionOp{OpType: service.TransactionOpTypeDelete, EntityType: entityType, ID: id}
	}
	return &service.TransactionRequest{
		Compare: []*service.CompareCondition{cmp},
		Success: []*service.TransactionOp{op},
		ShardID: shardID,
	}
}

// transactionService is the SDK service name of the KV transaction.
const transactionService = "quicbaas.Transaction"

// transactionRequester sends one unary SDK request: the SDK transport.
type transactionRequester interface {
	Request(ctx context.Context, service, method string, req interface{}) (interface{}, error)
}

// remoteSwapRecord is recordSwapper over an SDK transport: the swap is the
// same KV transaction the embedded service runs, applied by the cluster as
// one step. The transports name it differently: the SDK's transaction
// method is Execute, and the gRPC transport routes it by the KV method name
// Transaction, answering Execute as unimplemented. Unimplemented means
// nothing ran, so Transaction is tried then; a transport that serves
// neither refuses the swap with errRecordSwapUnsupported.
func remoteSwapRecord(ctx context.Context, t transactionRequester, entityType string, id, shardID uint64, expected, data []byte) (bool, error) {
	// An SDK client of an embedded server reaches the same unordered
	// backend, so the swap takes the record's stripe too (#3359).
	defer lockSwapStripe(entityType, id)()
	req := swapRequest(entityType, id, shardID, expected, data)
	raw, err := t.Request(ctx, transactionService, "Execute", req)
	if err != nil && quicbaasErrors.IsUnimplemented(err) {
		raw, err = t.Request(ctx, transactionService, "Transaction", req)
	}
	if err != nil {
		if quicbaasErrors.IsUnimplemented(err) {
			return false, fmt.Errorf("%w: %v", errRecordSwapUnsupported, err)
		}
		return false, fmt.Errorf("compare-and-swap %s %d: %w", entityType, id, err)
	}
	resp, ok := raw.(*service.TransactionResponse)
	if !ok || resp == nil {
		return false, fmt.Errorf("compare-and-swap %s %d: %w", entityType, id, ErrUnexpectedResponse{Method: "Transaction", Got: raw})
	}
	return resp.Succeeded, nil
}

// swapRecord uses the embedded service's KV transaction; on the remote
// transport it sends the same KV transaction through the SDK's transport,
// as SDKStorage.swapRecord does. A client with neither refuses the swap.
func (c *Client) swapRecord(ctx context.Context, entityType string, id, shardID uint64, expected, data []byte) (bool, error) {
	c.mu.RLock()
	svc, sdk := c.service, c.sdk
	c.mu.RUnlock()
	if svc != nil {
		return embeddedSwapRecord(ctx, svc, entityType, id, shardID, expected, data)
	}
	if sdk == nil {
		return false, errRecordSwapUnsupported
	}
	t := sdk.Transport()
	if t == nil {
		return false, errRecordSwapUnsupported
	}
	return remoteSwapRecord(ctx, t, entityType, id, shardID, expected, data)
}

// swapRecord uses the embedded service the factory handed the storage; on
// the remote transport it sends the same KV transaction through the SDK's
// transport. A storage with no SDK client refuses the swap.
func (s *SDKStorage) swapRecord(ctx context.Context, entityType string, id, shardID uint64, expected, data []byte) (bool, error) {
	if !s.IsStarted() {
		return false, ErrStorageNotStarted{}
	}
	if s.embedded != nil {
		return embeddedSwapRecord(ctx, s.embedded, entityType, id, shardID, expected, data)
	}
	if s.sdk == nil {
		return false, errRecordSwapUnsupported
	}
	t := s.sdk.Transport()
	if t == nil {
		return false, errRecordSwapUnsupported
	}
	return remoteSwapRecord(ctx, t, entityType, id, shardID, expected, data)
}

// swapRecord compares and swaps under the mock's lock.
func (m *MockStorage) swapRecord(_ context.Context, entityType string, id, _ uint64, expected, data []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.PutError != nil {
		return false, m.PutError
	}
	if !m.started {
		return false, ErrServerNotStarted{}
	}
	current, found := m.data[entityType][id]
	if expected == nil && found || expected != nil && (!found || !bytes.Equal(current, expected)) {
		return false, nil
	}
	if data == nil {
		delete(m.data[entityType], id)
		return true, nil
	}
	if m.data[entityType] == nil {
		m.data[entityType] = make(map[uint64][]byte)
	}
	m.data[entityType][id] = data
	return true, nil
}

// PutIfAbsent creates key in the cluster's ParameterStore, once.
func (s *SDKStorage) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if !s.IsStarted() {
		return false, ErrStorageNotStarted{}
	}
	return guardedCreate(ctx, s.sdk.ParameterStore(), key, value)
}

// ReleaseGuarded removes a key PutIfAbsent created.
func (s *SDKStorage) ReleaseGuarded(ctx context.Context, key string) error {
	if !s.IsStarted() {
		return ErrStorageNotStarted{}
	}
	return guardedRelease(ctx, s.sdk.ParameterStore(), key)
}

// PutIfAbsent creates key in the mock's guarded keyspace under its lock, so
// every caller sharing one MockStorage sees one creator per key. PutError
// injects a failure.
func (m *MockStorage) PutIfAbsent(_ context.Context, key string, value []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.PutError != nil {
		return false, &ErrGuardedCreate{Key: key, Err: m.PutError}
	}
	if m.guarded == nil {
		m.guarded = make(map[string][]byte)
	}
	if _, exists := m.guarded[key]; exists {
		return false, nil
	}
	m.guarded[key] = append([]byte(nil), value...)
	return true, nil
}

// ReleaseGuarded removes key from the mock's guarded keyspace. DeleteError
// injects a failure.
func (m *MockStorage) ReleaseGuarded(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.DeleteError != nil {
		return &ErrGuardedCreate{Key: key, Err: m.DeleteError}
	}
	delete(m.guarded, key)
	return nil
}

// HasGuarded reports whether key is held in the mock's guarded keyspace.
func (m *MockStorage) HasGuarded(key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.guarded[key]
	return ok
}
