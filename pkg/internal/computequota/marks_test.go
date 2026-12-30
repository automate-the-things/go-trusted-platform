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

package computequota

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A create that outlived its reservations meets a pass that found them
// expired: one of the two gets the allocation, whichever writes first.
func TestReconcile_CreateCommitsBesideTheDiscard(t *testing.T) {
	setup := func(t *testing.T) (*records, *provider, *Guard, *Hold) {
		t.Helper()
		store, disk := newRecords(t), newProvider()
		resources := Resources{
			Scope: scopeNamed("node-a"), Local: true, Exists: disk.exists,
			Discard: func(_ context.Context, id, _ string) error { disk.drop(id); return nil },
		}
		g := store.guard(t, resources)
		hold, err := g.Reserve(asTenant(), KindVM, "one", 1, 1, 10)
		require.NoError(t, err)
		disk.set("one", hold.Ref(), "first")
		store.expire(t, time.Second)
		return store, disk, g, hold
	}

	t.Run("the commit is first", func(t *testing.T) {
		store, disk, g, hold := setup(t)
		store.onRead = func() { assert.NoError(t, hold.Commit(asTenant())) }
		assert.False(t, g.reconcile(asTenant(), testTenant))
		assert.Contains(t, disk.vms, "one", "the finished VM stays")
		store.requireUse(t, 1, 10, 0)
	})
	t.Run("the claim is first", func(t *testing.T) {
		store, disk, g, hold := setup(t)
		remove := g.resources.Discard
		g.resources.Discard = func(ctx context.Context, id, ref string) error {
			assert.ErrorAs(t, hold.Commit(asTenant()), new(errDiscarded))
			return remove(ctx, id, ref)
		}
		hold.Abandon() // the pass does not look at a create it knows is running
		assert.True(t, g.reconcile(asTenant(), testTenant))
		assert.Empty(t, disk.vms)
		store.requireUse(t, 0, 0, 0)

		require.Error(t, hold.Commit(asTenant()))
		hold.GiveBack(asTenant())
		store.requireUse(t, 0, 0, 0)
	})
	t.Run("the claim's daemon stopped", func(t *testing.T) {
		store, disk, g, hold := setup(t)
		hold.Abandon()
		_, err := hold.claimAbandoned(asTenant())
		require.NoError(t, err)
		require.ErrorAs(t, hold.Commit(asTenant()), new(errDiscarded))
		assert.Contains(t, disk.vms, "one")

		assert.True(t, g.reconcile(asTenant(), testTenant))
		assert.Empty(t, disk.vms)
		store.requireUse(t, 0, 0, 0)
	})
	t.Run("the claim is not written", func(t *testing.T) {
		store, disk, g, hold := setup(t)
		hold.Abandon()
		store.onRead = func() { store.setDown(errDown) }
		assert.False(t, g.reconcile(asTenant(), testTenant))
		assert.Contains(t, disk.vms, "one", "nothing is removed without the claim")
		store.setDown(nil)
		store.requireUse(t, 0, 0, 10)
	})
}

// While one migration attempt or its receiver has the allocation, no other one
// takes it, and an attempt that ends withdraws only its own mark.
func TestStartMove_OneAttemptAtATime(t *testing.T) {
	store, from := newRecords(t), newProvider()
	source := nodeGuard(t, store, from, "node-a")
	hold := create(t, source, from, "one", "first")
	receive := func(node string) (*Hold, error) {
		return nodeGuard(t, store, newProvider(), node).Receive(asTenant(), "one", hold.Ref(), 1, 1, 10)
	}

	endFirst, err := hold.StartMove(asTenant(), "one")
	require.NoError(t, err)
	_, err = hold.StartMove(asTenant(), "one")
	require.ErrorAs(t, err, new(ErrNotTransferable), "the first attempt runs")
	_, err = receive("node-b")
	require.NoError(t, err)
	_, err = hold.StartMove(asTenant(), "one")
	require.ErrorAs(t, err, new(ErrNotTransferable), "a receiver answers the first attempt")

	endFirst()
	endSecond, err := hold.StartMove(asTenant(), "one")
	require.NoError(t, err)
	endFirst()
	second, err := receive("node-c")
	require.NoError(t, err, "the end of the first attempt leaves the second one's mark")
	endFirst()
	require.NoError(t, second.Adopt(asTenant(), "one"), "and the claim of its receiver")
	endSecond()
	hold.GiveBack(asTenant())
	store.requireUse(t, 1, 10, 0)
}

// The store writes the mark of an attempt and its answer is lost: the attempt
// is over, and the VM can be sent again.
func TestStartMove_AnswerLost(t *testing.T) {
	store, from := newRecords(t), newProvider()
	hold := create(t, nodeGuard(t, store, from, "node-a"), from, "one", "first")
	store.lost = errDown
	_, err := hold.StartMove(asTenant(), "one")
	require.ErrorIs(t, err, errDown)
	store.lost = nil
	_, err = hold.StartMove(asTenant(), "one")
	require.NoError(t, err)
}
