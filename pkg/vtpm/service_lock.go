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

package vtpm

import (
	"context"
	"math"
	"sync"

	"golang.org/x/sync/semaphore"
)

// lockAlone is the weight of a writer of a serviceLock. A reader has weight 1.
const lockAlone = math.MaxInt64

// serviceLock is a sync.RWMutex whose wait can end with a context. Calls get
// it in the order they came. The zero value is unlocked.
type serviceLock struct {
	once sync.Once
	sem  *semaphore.Weighted
}

func (l *serviceLock) uses() *semaphore.Weighted {
	l.once.Do(func() { l.sem = semaphore.NewWeighted(lockAlone) })
	return l.sem
}

// acquire waits for the lock until ctx ends. A lock that is free is taken
// whatever the state of ctx.
func (l *serviceLock) acquire(ctx context.Context, weight int64) error {
	if l.uses().TryAcquire(weight) {
		return nil
	}
	return l.uses().Acquire(ctx, weight)
}

// LockContext takes the lock for a writer, or returns the error of ctx when it
// ends first.
func (l *serviceLock) LockContext(ctx context.Context) error { return l.acquire(ctx, lockAlone) }

// RLockContext takes the lock for a reader, or returns the error of ctx when
// it ends first.
func (l *serviceLock) RLockContext(ctx context.Context) error { return l.acquire(ctx, 1) }

// Lock takes the lock for a writer.
func (l *serviceLock) Lock() {
	_ = l.LockContext(context.Background()) // the background context never ends
}

// Unlock gives back the lock of a writer.
func (l *serviceLock) Unlock() { l.uses().Release(lockAlone) }

// RLock takes the lock for a reader.
func (l *serviceLock) RLock() {
	_ = l.RLockContext(context.Background()) // the background context never ends
}

// RUnlock gives back the lock of a reader.
func (l *serviceLock) RUnlock() { l.uses().Release(1) }
