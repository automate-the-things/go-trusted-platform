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

package backends

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

func modifyPoolBackends(t *testing.T) map[string]ipam.Allocator {
	t.Helper()
	quicbaas, err := NewQuicBaaSBackend(NewMockQuicBaaSClient(), nil)
	require.NoError(t, err)
	return map[string]ipam.Allocator{"memory": NewMemoryBackend(), "quicbaas": quicbaas}
}

// onFakeClock runs a test in a bubble, where waiting for the clock to pass an
// inactivity timeout takes no time.
func onFakeClock(test func(*testing.T)) func(*testing.T) {
	return func(t *testing.T) { synctest.Test(t, test) }
}

// lockedModifiers counts the goroutines that wait for a lock in ModifyPool.
func lockedModifiers() int {
	stacks := make([]byte, 4<<20)
	n := 0
	for stack := range strings.SplitSeq(string(stacks[:runtime.Stack(stacks, true)]), "\n\n") {
		state, _, _ := strings.Cut(stack, "\n")
		if strings.Contains(state, "Mutex.Lock") && strings.Contains(stack, "Backend).ModifyPool(") {
			n++
		}
	}
	return n
}

// TestModifyPool_ConcurrentChangesAllHold runs many changes at once, each
// building on the value it is given; none may be lost.
func TestModifyPool_ConcurrentChangesAllHold(t *testing.T) {
	const writers = 50
	for name, backend := range modifyPoolBackends(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
				ID: "p1", Name: "fabric", CIDR: netip.MustParsePrefix("198.18.1.0/24"),
			}))

			var wg sync.WaitGroup
			var changes, ended atomic.Int32
			errs := make(chan error, writers)
			for range writers {
				wg.Go(func() {
					_, err := backend.ModifyPool(ctx, "p1", func(p *ipam.Pool) error {
						// The first change stays open until every other writer
						// waits for the lock. Without the lock they store their
						// changes meanwhile, and this one overwrites them.
						if changes.Add(1) == 1 {
							assert.Eventually(t, func() bool {
								return int(ended.Load())+lockedModifiers() == writers-1
							}, 10*time.Second, time.Millisecond, "the other writers neither wait nor end")
						}
						p.Description += "x"
						return nil
					})
					ended.Add(1)
					errs <- err
				})
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				require.NoError(t, err)
			}

			got, err := backend.GetPool(ctx, "p1")
			require.NoError(t, err)
			assert.Len(t, got.Description, writers)
		})
	}
}

// TestModifyPool_Refusals verifies a failed change stores nothing and comes
// back as it is, and that validation and a missing pool are refused.
func TestModifyPool_Refusals(t *testing.T) {
	errChange := errors.New("change refused")
	for name, backend := range modifyPoolBackends(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
				ID: "p1", Name: "fabric", CIDR: netip.MustParsePrefix("198.18.1.0/24"),
			}))

			_, err := backend.ModifyPool(ctx, "p1", func(p *ipam.Pool) error {
				p.Description = "half done"
				return errChange
			})
			assert.Equal(t, errChange, err)

			_, err = backend.ModifyPool(ctx, "p1", func(p *ipam.Pool) error {
				p.Description = "half done"
				p.CIDR = netip.MustParsePrefix("198.18.2.0/24")
				return nil
			})
			assert.ErrorIs(t, err, ipam.ErrInvalidCIDR)

			got, err := backend.GetPool(ctx, "p1")
			require.NoError(t, err)
			assert.Empty(t, got.Description, "a refused change must store nothing")

			_, err = backend.ModifyPool(ctx, "missing", func(*ipam.Pool) error {
				t.Error("change called for a missing pool")
				return nil
			})
			assert.ErrorIs(t, err, ipam.ErrPoolNotFound)

			require.NoError(t, backend.Close())
			_, err = backend.ModifyPool(ctx, "p1", func(*ipam.Pool) error { return nil })
			assert.Error(t, err)
		})
	}
}

// TestModifyPool_ReturnsStoredPool verifies the returned pool is the stored
// one, renamed and with the backend's own counters.
func TestModifyPool_ReturnsStoredPool(t *testing.T) {
	for name, backend := range modifyPoolBackends(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
				ID: "p1", Name: "fabric", CIDR: netip.MustParsePrefix("198.18.1.0/24"),
			}))
			before, err := backend.GetPool(ctx, "p1")
			require.NoError(t, err)

			got, err := backend.ModifyPool(ctx, "p1", func(p *ipam.Pool) error {
				p.ID = "other"
				p.Name = "renamed"
				p.TotalIPs = 1
				return nil
			})
			require.NoError(t, err)
			assert.Equal(t, "p1", got.ID, "the ID is not the caller's to change")
			assert.Equal(t, before.TotalIPs, got.TotalIPs)

			stored, err := backend.GetPoolByName(ctx, "renamed")
			require.NoError(t, err)
			assert.Equal(t, got.ID, stored.ID)
			_, err = backend.GetPoolByName(ctx, "fabric")
			assert.ErrorIs(t, err, ipam.ErrPoolNotFound)
		})
	}
}

// poolReadHookClient runs hook once, right after a pool record is read.
type poolReadHookClient struct {
	*MockQuicBaaSClient
	hook func()
}

func (c *poolReadHookClient) Get(ctx context.Context, entityType string, id uint64) ([]byte, bool, error) {
	data, found, err := c.MockQuicBaaSClient.Get(ctx, entityType, id)
	if hook := c.hook; entityType == entityTypePool && hook != nil {
		c.hook = nil
		hook()
	}
	return data, found, err
}

// TestQuicBaaSBackend_AllocationKeepsConcurrentPoolUpdate updates the pool
// between an allocation call's read of it and its write; the update holds.
func TestQuicBaaSBackend_AllocationKeepsConcurrentPoolUpdate(t *testing.T) {
	ctx := context.Background()
	client := &poolReadHookClient{MockQuicBaaSClient: NewMockQuicBaaSClient()}
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID: "p1", Name: "fabric", CIDR: netip.MustParsePrefix("198.18.1.0/24"),
		InactivityTimeout: time.Nanosecond,
	}))
	specific := netip.MustParseAddr("198.18.1.77")

	for i, step := range []struct {
		name string
		call func() error
	}{
		{"Allocate", func() error {
			_, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "p1", DeviceID: "dev-1"})
			return err
		}},
		{"AllocateSpecific", func() error {
			_, err := backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "p1", DeviceID: "dev-2", RequestedIP: specific})
			return err
		}},
		{"Release", func() error { return backend.Release(ctx, specific) }},
		{"ExpireInactive", func() error {
			expired, err := backend.ExpireInactive(ctx, "p1")
			assert.NotEmpty(t, expired)
			return err
		}},
	} {
		want := fmt.Sprintf("update %d", i)
		ran := false
		updated := make(chan error, 1)
		client.hook = func() {
			ran = true
			stored := make(chan struct{})
			go func() {
				defer close(stored)
				_, err := backend.ModifyPool(ctx, "p1", func(p *ipam.Pool) error {
					p.Description = want
					return nil
				})
				updated <- err
			}()
			// The update waits for the call's pool lock. Without that lock it
			// is stored here, before the call writes the pool.
			select {
			case <-stored:
			case <-time.After(50 * time.Millisecond):
			}
		}
		require.NoError(t, step.call(), step.name)
		require.True(t, ran, "%s never read the pool", step.name)
		require.NoError(t, <-updated, step.name)
		got, err := backend.GetPool(ctx, "p1")
		require.NoError(t, err)
		assert.Equal(t, want, got.Description, "%s undid a concurrent update", step.name)
	}
}

// TestPoolCounters_FollowAllocations checks the counters stored in the pool
// record after each call that takes or gives back an address.
func TestPoolCounters_FollowAllocations(t *testing.T) {
	for name, backend := range modifyPoolBackends(t) {
		t.Run(name, onFakeClock(func(t *testing.T) {
			ctx := context.Background()
			require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
				ID: "p1", Name: "fabric", CIDR: netip.MustParsePrefix("198.18.1.0/24"),
			}))
			specific := netip.MustParseAddr("198.18.1.77")
			allocate := func(device string) func() error {
				return func() error {
					_, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "p1", DeviceID: device})
					return err
				}
			}
			allocateSpecific := func() error {
				_, err := backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "p1", DeviceID: "dev-s", RequestedIP: specific})
				return err
			}

			for _, step := range []struct {
				name string
				call func() error
				want uint64
			}{
				{"Allocate", allocate("dev-1"), 1},
				{"Allocate again", allocate("dev-2"), 2},
				{"AllocateSpecific", allocateSpecific, 3},
				{"ModifyPool", func() error {
					_, err := backend.ModifyPool(ctx, "p1", func(p *ipam.Pool) error {
						p.AllocatedIPs = 99
						return nil
					})
					return err
				}, 3},
				{"Release", func() error { return backend.Release(ctx, specific) }, 2},
				{"AllocateSpecific of a released address", allocateSpecific, 3},
				{"ReleaseByDeviceID", func() error {
					_, err := backend.ReleaseByDeviceID(ctx, "dev-1")
					return err
				}, 2},
				{"ExpireInactive", func() error {
					_, err := backend.ModifyPool(ctx, "p1", func(p *ipam.Pool) error {
						p.InactivityTimeout = time.Nanosecond
						return nil
					})
					if err != nil {
						return err
					}
					<-time.After(time.Millisecond)
					expired, err := backend.ExpireInactive(ctx, "p1")
					assert.Len(t, expired, 2)
					return err
				}, 0},
				{"Allocate after expiry", allocate("dev-3"), 1},
			} {
				require.NoError(t, step.call(), step.name)
				got, err := backend.GetPool(ctx, "p1")
				require.NoError(t, err)
				assert.Equal(t, step.want, got.AllocatedIPs, "%s: allocated", step.name)
				assert.Equal(t, got.TotalIPs-step.want, got.AvailableIPs, "%s: available", step.name)
			}
		}))
	}
}

// TestExpireInactive_CountsOnlyHeldAddresses expires an allocation next to
// ones that no longer hold an address: one released, one expired before.
func TestExpireInactive_CountsOnlyHeldAddresses(t *testing.T) {
	for name, backend := range modifyPoolBackends(t) {
		t.Run(name, onFakeClock(func(t *testing.T) {
			ctx := context.Background()
			require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
				ID: "p1", Name: "fabric", CIDR: netip.MustParsePrefix("198.18.1.0/24"),
				InactivityTimeout: time.Nanosecond,
			}))
			allocate := func(device, ip string) netip.Addr {
				addr := netip.MustParseAddr(ip)
				_, err := backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "p1", DeviceID: device, RequestedIP: addr})
				require.NoError(t, err)
				return addr
			}
			expire := func() {
				<-time.After(time.Millisecond)
				expired, err := backend.ExpireInactive(ctx, "p1")
				require.NoError(t, err)
				require.Len(t, expired, 1)
				got, err := backend.GetPool(ctx, "p1")
				require.NoError(t, err)
				assert.Zero(t, got.AllocatedIPs)
				assert.Equal(t, got.TotalIPs, got.AvailableIPs)
			}

			allocate("dev-1", "198.18.1.11")
			expire()
			released := allocate("dev-2", "198.18.1.12")
			require.NoError(t, backend.Release(ctx, released))
			allocate("dev-3", "198.18.1.13")
			expire()
		}))
	}
}
