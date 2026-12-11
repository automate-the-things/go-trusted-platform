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
}

var (
	_ GuardedCreator = (*SDKStorage)(nil)
	_ GuardedCreator = (*MockStorage)(nil)
)

// ErrGuardedCreate wraps a store failure of a guarded create.
type ErrGuardedCreate struct {
	Key string
	Err error
}

func (e *ErrGuardedCreate) Error() string {
	return "guarded create of " + e.Key + " failed: " + e.Err.Error()
}

func (e *ErrGuardedCreate) Unwrap() error { return e.Err }

// PutIfAbsent creates key in the QuicBaaS ParameterStore with Overwrite
// false: the ParameterStore refuses the write server-side, with
// AlreadyExists, when the parameter is there, so the claim holds across
// every control-plane node sharing the cluster (the pattern of the TOFU pin
// store, pinStoreBackend.PutIfAbsent).
func (s *SDKStorage) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if !s.IsStarted() {
		return false, ErrStorageNotStarted{}
	}
	ps := s.sdk.ParameterStore()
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
