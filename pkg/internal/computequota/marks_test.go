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

// received is an allocation a receiver on node-b has adopted for the VM it
// makes there as "incoming".
func received(t *testing.T) (store *records, from, to *provider, source *Guard, hold *Hold) {
	t.Helper()
	store, from, to = newRecords(t), newProvider(), newProvider()
	source = nodeGuard(t, store, from, "node-a")
	sent := create(t, source, from, "one", "first")
	_, err := sent.StartMove(asTenant(), "one")
	require.NoError(t, err)
	hold, err = nodeGuard(t, store, to, "node-b").Receive(asTenant(), "one", sent.Ref(), 1, 1, 10)
	require.NoError(t, err)
	require.NoError(t, hold.Adopt(asTenant(), "incoming"))
	to.set("incoming", hold.Ref(), "arrived")
	return store, from, to, source, hold
}

// A receiver that has the allocation does not keep the VM, the store does not
// take that, and the receiver restarts: the source has the allocation again.
func TestAdopt_NotKeptReturnsToTheSourceAfterARestart(t *testing.T) {
	store, from, to, source, hold := received(t)
	store.setDown(errDown)
	to.drop("incoming")
	hold.Refuse(asTenant())
	store.setDown(nil)
	store.expire(t, time.Second)

	assert.False(t, source.reconcile(asTenant(), testTenant), "the receiver's node decides")
	restarted := nodeGuard(t, store, to, "node-b")
	assert.True(t, restarted.reconcile(asTenant(), testTenant))
	store.requireUse(t, 1, 10, 0)

	assert.False(t, restarted.reconcile(asTenant(), testTenant), "it is the source's")
	assert.False(t, source.reconcile(asTenant(), testTenant), "the VM is there")
	store.requireUse(t, 1, 10, 0)
	from.drop("one")
	assert.True(t, source.reconcile(asTenant(), testTenant))
	store.requireUse(t, 0, 0, 0)
}

// A VM that was kept has no way back: its allocation ends with it. The store
// may take that later.
func TestKept_EndsTheTransfer(t *testing.T) {
	for name, down := range map[string]error{"at once": nil, "store down": errDown} {
		t.Run(name, func(t *testing.T) {
			store, _, to, _, hold := received(t)
			store.setDown(down)
			hold.Kept(asTenant())
			store.setDown(nil)
			end, err := hold.StartMove(asTenant(), "incoming")
			require.NoError(t, err, "it can move on")
			end()

			to.drop("incoming")
			store.expire(t, time.Second)
			assert.True(t, nodeGuard(t, store, to, "node-b").reconcile(asTenant(), testTenant))
			store.requireUse(t, 0, 0, 0)
		})
	}
}
