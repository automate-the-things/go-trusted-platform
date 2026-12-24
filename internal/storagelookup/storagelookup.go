// Package storagelookup carries the strict entity lookup of
// pkg/storage/quicbaas to the module's own callers without making it part of
// that package's public API.
//
// A strict lookup tells a confirmed entity miss (found=false, nil error) from
// a failed lookup (an error), where Storage.Get folds both into found=false.
// pkg/storage/quicbaas registers the implementation when it is loaded.
package storagelookup

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// Func looks up entity id through dao, a *quicbaas.GenericDAO, and returns
// the decoded entity.
type Func func(ctx context.Context, dao any, id uint64) (any, bool, error)

var (
	mu   sync.RWMutex
	impl Func
)

// ErrUnregistered reports that no strict lookup is registered.
var ErrUnregistered = errors.New("storagelookup: no strict lookup registered")

// Register installs the strict lookup. pkg/storage/quicbaas calls it from
// init; any other caller is a test.
func Register(f Func) {
	mu.Lock()
	defer mu.Unlock()
	impl = f
}

// Lookup returns entity id from dao, found=false with a nil error only when
// the backend confirmed the entity is absent.
func Lookup[E any](ctx context.Context, dao any, id uint64) (E, bool, error) {
	var zero E
	mu.RLock()
	f := impl
	mu.RUnlock()
	if f == nil {
		return zero, false, ErrUnregistered
	}
	v, found, err := f(ctx, dao, id)
	if err != nil || !found {
		return zero, false, err
	}
	e, ok := v.(E)
	if !ok {
		return zero, false, fmt.Errorf("storagelookup: lookup returned %T, want %T", v, zero)
	}
	return e, true, nil
}
