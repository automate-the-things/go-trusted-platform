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
	"errors"
	"hash/fnv"

	"github.com/jeremyhahn/go-quicbaas/pkg/interfaces"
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

// guardedParamStore is the part of the ParameterStore the guarded keys use.
type guardedParamStore interface {
	SetParameter(ctx context.Context, req *sdkparamstore.SetParameterRequest) (*sdkparamstore.SetParameterResponse, error)
	DeleteParameter(ctx context.Context, req *sdkparamstore.DeleteParameterRequest) (*sdkparamstore.DeleteParameterResponse, error)
	ListParameters(ctx context.Context, req *sdkparamstore.ListParametersRequest) (*sdkparamstore.ListParametersResponse, error)
}

// guardedCreateAttempts bounds the creates of a key that is reported held and
// then found free, because its holder released it in between.
const guardedCreateAttempts = 3

// guardedCreate creates key in the QuicBaaS ParameterStore with Overwrite
// false: the ParameterStore refuses the write server-side, with
// AlreadyExists, when the parameter is there, so the claim holds across
// every control-plane node sharing the cluster (the pattern of the TOFU pin
// store, pinStoreBackend.PutIfAbsent). The refusal counts as a held key only
// when the store also lists the key: the error alone may be about something
// else that exists.
func guardedCreate(ctx context.Context, ps guardedParamStore, key string, value []byte) (bool, error) {
	if ps == nil {
		return false, &ErrGuardedCreate{Key: key, Err: ErrNilPinStoreBackend{}}
	}
	var err error
	for range guardedCreateAttempts {
		_, err = ps.SetParameter(ctx, &sdkparamstore.SetParameterRequest{
			Path:      key,
			Value:     value,
			Type:      "binary",
			Overwrite: false,
		})
		if err == nil {
			return true, nil
		}
		if !quicbaasErrors.IsAlreadyExists(err) && !isPinAlreadyExistsString(err) {
			break
		}
		held, listErr := guardedKeyHeld(ctx, ps, key)
		if listErr != nil {
			err = errors.Join(err, listErr)
			break
		}
		if held {
			return false, nil
		}
	}
	return false, &ErrGuardedCreate{Key: key, Err: err}
}

// guardedRelease deletes key from the ParameterStore; a key that is not
// there is already released. A not-found answer counts as that only when the
// store lists its keys without this one: a missing shard or route is reported
// as not found too, and leaves the key held.
func guardedRelease(ctx context.Context, ps guardedParamStore, key string) error {
	if ps == nil {
		return &ErrGuardedCreate{Key: key, Err: ErrNilPinStoreBackend{}}
	}
	_, err := ps.DeleteParameter(ctx, &sdkparamstore.DeleteParameterRequest{Path: key})
	if err == nil {
		return nil
	}
	if quicbaasErrors.IsNotFound(err) || isPinNotFoundString(err) {
		held, listErr := guardedKeyHeld(ctx, ps, key)
		if listErr == nil && !held {
			return nil
		}
		err = errors.Join(err, listErr)
	}
	return &ErrGuardedCreate{Key: key, Err: err}
}

// guardedKeyHeld reports whether the ParameterStore lists key.
func guardedKeyHeld(ctx context.Context, ps guardedParamStore, key string) (bool, error) {
	cursor := ""
	for {
		resp, err := ps.ListParameters(ctx, &sdkparamstore.ListParametersRequest{
			Prefix: key, Recursive: true, Cursor: cursor,
		})
		if err != nil {
			return false, err
		}
		if resp == nil {
			return false, ErrOperationFailed{Operation: "list", Cause: errors.New("no response")}
		}
		for _, p := range resp.Parameters {
			if p != nil && p.Path == key {
				return true, nil
			}
		}
		if resp.NextCursor == "" || resp.NextCursor == cursor {
			return false, nil
		}
		cursor = resp.NextCursor
	}
}

// guardedParams is the ParameterStore the client's guarded keys are in. It is
// the cluster's own in both connection modes, so a daemon that embeds the
// service and one connected to it remotely claim the same key.
func (c *Client) guardedParams() (guardedParamStore, error) {
	// An embedded service is called directly: its transport serves no
	// ParameterStore.
	if svc := c.Service(); svc != nil {
		if ps := svc.ParameterStoreService(); ps != nil {
			return embeddedParamStore{ps: ps}, nil
		}
		return nil, ErrNilPinStoreBackend{}
	}
	sdk := c.SDK()
	if sdk == nil {
		return nil, ErrServerNotStarted{}
	}
	if ps := sdk.ParameterStore(); ps != nil {
		return ps, nil
	}
	return nil, ErrNilPinStoreBackend{}
}

// PutIfAbsent creates key in the cluster's ParameterStore, once.
func (c *Client) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	ctx = c.ensureDeadline(ctx)
	if svc := c.Service(); svc != nil {
		held, err := legacyGuardedHeld(ctx, svc, key)
		if err != nil {
			return false, &ErrGuardedCreate{Key: key, Err: err}
		}
		if held {
			return false, nil
		}
	}
	ps, err := c.guardedParams()
	if err != nil {
		return false, &ErrGuardedCreate{Key: key, Err: err}
	}
	return guardedCreate(ctx, ps, key, value)
}

// ReleaseGuarded removes a key PutIfAbsent created.
func (c *Client) ReleaseGuarded(ctx context.Context, key string) error {
	ctx = c.ensureDeadline(ctx)
	if svc := c.Service(); svc != nil {
		if err := legacyGuardedRelease(ctx, svc, key); err != nil {
			return err
		}
	}
	ps, err := c.guardedParams()
	if err != nil {
		return &ErrGuardedCreate{Key: key, Err: err}
	}
	return guardedRelease(ctx, ps, key)
}

// embeddedParamStore serves the guarded keys from the ParameterStore of an
// embedded service, the one the service's remote clients reach.
type embeddedParamStore struct {
	ps service.ParameterStoreService
}

func (e embeddedParamStore) SetParameter(ctx context.Context, req *sdkparamstore.SetParameterRequest) (*sdkparamstore.SetParameterResponse, error) {
	if _, err := e.ps.SetParameter(ctx, &interfaces.SetParameterRequest{
		Path: req.Path, Value: req.Value, Type: req.Type, Overwrite: req.Overwrite,
	}); err != nil {
		return nil, err
	}
	return &sdkparamstore.SetParameterResponse{Path: req.Path}, nil
}

func (e embeddedParamStore) DeleteParameter(ctx context.Context, req *sdkparamstore.DeleteParameterRequest) (*sdkparamstore.DeleteParameterResponse, error) {
	if _, err := e.ps.DeleteParameter(ctx, &interfaces.DeleteParameterRequest{Path: req.Path}); err != nil {
		return nil, err
	}
	return &sdkparamstore.DeleteParameterResponse{Path: req.Path}, nil
}

func (e embeddedParamStore) ListParameters(ctx context.Context, req *sdkparamstore.ListParametersRequest) (*sdkparamstore.ListParametersResponse, error) {
	resp, err := e.ps.ListParameters(ctx, &interfaces.ListParametersRequest{
		Prefix: req.Prefix, Recursive: req.Recursive, Cursor: req.Cursor,
	})
	if err != nil || resp == nil {
		return nil, err
	}
	out := &sdkparamstore.ListParametersResponse{NextCursor: resp.NextCursor, HasMore: resp.HasMore}
	for _, p := range resp.Parameters {
		if p != nil {
			out.Parameters = append(out.Parameters, &sdkparamstore.ParameterValue{Path: p.Path})
		}
	}
	return out, nil
}

// legacyGuardedEntityType is the KV entity type in which an embedded service
// held its guarded keys before they moved to the ParameterStore. Nothing is
// created there any more, but a key it holds stays held: a first-use EK pin
// taken by an earlier version must not be taken again.
const legacyGuardedEntityType = "gtp_guarded_keys"

// legacyGuardedEntityID maps a guarded key to its KV entity ID (FNV-1a, never 0).
func legacyGuardedEntityID(key string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	if id := h.Sum64(); id != 0 {
		return id
	}
	return 1
}

// legacyGuardedHeld reports whether an earlier version holds key: the
// transaction writes nothing and succeeds only when the entity does not exist (an Exists compare with
// NotEqual holds for an absent key).
func legacyGuardedHeld(ctx context.Context, svc service.QuicBaaS, key string) (bool, error) {
	resp, err := svc.Transaction(ctx, &service.TransactionRequest{
		Compare: []*service.CompareCondition{{
			EntityType: legacyGuardedEntityType,
			ID:         legacyGuardedEntityID(key),
			Target:     service.CompareTargetExists,
			Operator:   service.CompareOperatorNotEqual,
		}},
	})
	if err != nil {
		return false, err
	}
	if resp == nil {
		return false, ErrOperationFailed{Operation: "transaction", Cause: errors.New("no response")}
	}
	return !resp.Succeeded, nil
}

// legacyGuardedRelease deletes the key's entity in a transaction; deleting an absent entity is not an error.
func legacyGuardedRelease(ctx context.Context, svc service.QuicBaaS, key string) error {
	_, err := svc.Transaction(ctx, &service.TransactionRequest{
		Success: []*service.TransactionOp{{
			OpType:     service.TransactionOpTypeDelete,
			EntityType: legacyGuardedEntityType,
			ID:         legacyGuardedEntityID(key),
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
