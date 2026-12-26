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
	"context"
	"hash/fnv"

	"github.com/jeremyhahn/go-quicbaas/pkg/service"
	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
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

// guardedKeyspace binds the system tenant on ctx for a guarded key on an
// embedded service. The service is called directly, past the SDK transport
// that binds a tenant, and since go-quicbaas v0.16.2 it refuses a request
// with no tenant bound ("tenantctx: no tenant is bound"). A guarded key is a
// claim once per cluster, so it lives in the system keyspace whatever tenant
// the caller is bound to: two tenants never both win one claim.
func guardedKeyspace(ctx context.Context) context.Context {
	return tenantctx.WithSystem(ctx)
}

// embeddedGuardedCreate is the guarded create on an embedded service: one
// compare-and-swap transaction that writes the key's entity only when it does
// not exist (an Exists compare with NotEqual holds for an absent key).
func embeddedGuardedCreate(ctx context.Context, svc service.QuicBaaS, key string, value []byte) (bool, error) {
	id := guardedEntityID(key)
	resp, err := svc.Transaction(guardedKeyspace(ctx), &service.TransactionRequest{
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
	_, err := svc.Transaction(guardedKeyspace(ctx), &service.TransactionRequest{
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
