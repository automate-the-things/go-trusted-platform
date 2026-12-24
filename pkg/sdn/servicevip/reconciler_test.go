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

package servicevip

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

var errBackend = errors.New("backend unavailable")

// fakeWorld is every dependency of a Reconciler. It writes down the calls
// that change something, in order. A call named in fail returns that error
// after it was written down. The test changes it through change: a retry is
// started by a timer, which does not order it after the test's writes.
type fakeWorld struct {
	mu    sync.Mutex
	calls []string
	fail  map[string]error
	vrfs  map[string]uint32

	watches  int
	watchErr error
	watchCtx context.Context
	updates  chan Snapshot
}

func newFakeWorld() *fakeWorld {
	return &fakeWorld{fail: make(map[string]error), vrfs: map[string]uint32{"acme": 7, "umbrella": 8}}
}

func (w *fakeWorld) change(f func(w *fakeWorld)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f(w)
}

func (w *fakeWorld) call(format string, args ...any) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	call := fmt.Sprintf(format, args...)
	w.calls = append(w.calls, call)
	return w.fail[call]
}

// take returns the calls since the last take.
func (w *fakeWorld) take() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	calls := w.calls
	w.calls = nil
	return calls
}

func (w *fakeWorld) Watch(ctx context.Context) (<-chan Snapshot, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.watches++
	if w.watchErr != nil {
		return nil, w.watchErr
	}
	w.watchCtx = ctx
	w.updates = make(chan Snapshot)
	return w.updates, nil
}

// Sync is written down as "sync VRF:name@address>endpoint+endpoint ...".
func (w *fakeWorld) Sync(_ context.Context, desired []Bound) error {
	parts := []string{"sync"}
	for _, b := range desired {
		parts = append(parts, fmt.Sprintf("%d:%s@%s>%s", b.VRF, b.Service.Key.Name, b.Service.Address, endpointList(b.Service.Endpoints)))
	}
	if err := w.call("%s", strings.Join(parts, " ")); err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.fail["sync"]
}

func endpointList(endpoints []Endpoint) string {
	list := make([]string, 0, len(endpoints))
	for _, endpoint := range endpoints {
		list = append(list, endpoint.Address.String())
	}
	return strings.Join(list, "+")
}

// Ensure gives web and db an address each.
func (w *fakeWorld) Ensure(_ context.Context, key Key) (netip.Addr, error) {
	if err := w.call("ensure %s", key.Name); err != nil {
		return netip.Addr{}, err
	}
	return map[string]netip.Addr{
		"web": netip.MustParseAddr("10.96.0.1"),
		"db":  netip.MustParseAddr("10.96.0.2"),
	}[key.Name], nil
}

func (w *fakeWorld) Release(_ context.Context, key Key) error {
	return w.call("release %s", key.Name)
}

func (w *fakeWorld) Set(_ context.Context, key Key, addresses []netip.Addr) error {
	return w.call("set %s %v", key.Name, addresses)
}

func (w *fakeWorld) Delete(_ context.Context, key Key) error {
	return w.call("delete %s", key.Name)
}

func (w *fakeWorld) Number(tenant string) (uint32, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.fail["number "+tenant]; err != nil {
		return 0, err
	}
	vrf, ok := w.vrfs[tenant]
	if !ok {
		return 0, ErrUnknownVRF
	}
	return vrf, nil
}

func (w *fakeWorld) watched() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.watches
}

func (w *fakeWorld) deps() ReconcilerDeps {
	return ReconcilerDeps{
		Source: w, Programmer: w, Addresses: w, Names: w, VRFs: w,
		Logger: slog.New(slog.DiscardHandler),
	}
}

// start runs a Reconciler in the synctest bubble of the caller until the
// test ends, and returns when it waits for its first snapshot.
func (w *fakeWorld) start(t *testing.T) {
	t.Helper()
	r, err := NewReconciler(w.deps())
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
	})
	synctest.Wait()
}

func (w *fakeWorld) send(services ...Service) {
	w.updates <- Snapshot{Services: services}
	synctest.Wait()
}

func acmeService(name string, kind Kind, endpoints ...string) Service {
	svc := Service{
		Key:   Key{Tenant: "acme", Namespace: "shop", Name: name},
		Kind:  kind,
		Ports: []Port{{Name: "http", Protocol: ProtocolTCP, Port: 80, TargetPort: 8080}},
	}
	for _, endpoint := range endpoints {
		var address netip.Addr // the zero Addr for an instance without one
		if endpoint != "" {
			address = netip.MustParseAddr(endpoint)
		}
		svc.Endpoints = append(svc.Endpoints, Endpoint{Instance: "i-" + endpoint, Node: "node-1", Address: address})
	}
	return svc
}

// TestReconciler_DiffsSnapshots feeds snapshots and compares every call each
// one causes.
func TestReconciler_DiffsSnapshots(t *testing.T) {
	web := acmeService("web", KindCluster, "10.0.0.1", "10.0.0.2")
	webOne := acmeService("web", KindCluster, "10.0.0.2")
	webHeadless := acmeService("web", KindHeadless, "10.0.0.2", "10.0.0.1")
	db := acmeService("db", KindCluster, "10.0.0.3")
	given := acmeService("web", KindCluster, "10.0.0.1")
	given.Address = netip.MustParseAddr("203.0.113.5")
	stranger := acmeService("db", KindCluster, "10.0.0.3")
	stranger.Key.Tenant = "nobody"

	const (
		syncWeb    = "sync 7:web@10.96.0.1>10.0.0.1+10.0.0.2"
		syncWebOne = "sync 7:web@10.96.0.1>10.0.0.2"
		setWeb     = "set web [10.96.0.1]"
	)
	created := []string{"ensure web", syncWeb, setWeb}

	// A step sends its snapshot, or with retry waits for the first retry.
	type step struct {
		before   func(w *fakeWorld)
		retry    bool
		services []Service
		want     []string
	}
	tests := []struct {
		name  string
		steps []step
	}{
		{"services are added", []step{
			{services: []Service{web}, want: created},
			{services: []Service{web, db}, want: []string{
				"ensure db", syncWeb + " 7:db@10.96.0.2>10.0.0.3", "set db [10.96.0.2]",
			}},
		}},
		{"an endpoint leaves", []step{
			{services: []Service{web}, want: created},
			{services: []Service{webOne}, want: []string{syncWebOne}},
		}},
		{"a service is removed", []step{
			{services: []Service{web, db}, want: []string{
				"ensure web", "ensure db", syncWeb + " 7:db@10.96.0.2>10.0.0.3", setWeb, "set db [10.96.0.2]",
			}},
			{services: []Service{db}, want: []string{"delete web", "sync 7:db@10.96.0.2>10.0.0.3", "release web"}},
			{services: nil, want: []string{"delete db", "sync", "release db"}},
			{services: nil, want: []string{"sync"}},
		}},
		{"an unchanged snapshot only syncs", []step{
			{services: []Service{web}, want: created},
			{services: []Service{web}, want: []string{syncWeb}},
		}},
		{"a headless service has a name for its instances only", []step{
			{services: []Service{webHeadless}, want: []string{"sync", "set web [10.0.0.1 10.0.0.2]"}},
			{services: []Service{acmeService("web", KindHeadless, "10.0.0.1", "10.0.0.2")}, want: []string{"sync"}},
			{services: []Service{acmeService("web", KindHeadless, "10.0.0.2")}, want: []string{"sync", "set web [10.0.0.2]"}},
			{services: []Service{acmeService("web", KindHeadless)}, want: []string{"sync", "set web []"}},
			{services: nil, want: []string{"delete web", "sync"}},
		}},
		{"a headless instance without an address is left out", []step{
			{services: []Service{acmeService("web", KindHeadless, "", "10.0.0.2")}, want: []string{"sync", "set web [10.0.0.2]"}},
			{retry: true, want: []string{"sync"}},
		}},
		{"a service changes its kind", []step{
			{services: []Service{web}, want: created},
			{services: []Service{webHeadless}, want: []string{"sync", "set web [10.0.0.1 10.0.0.2]", "release web"}},
			{services: []Service{web}, want: created},
		}},
		{"an address the source gives is not allocated", []step{
			{services: []Service{given}, want: []string{"sync 7:web@203.0.113.5>10.0.0.1", "set web [203.0.113.5]"}},
			{services: nil, want: []string{"delete web", "sync"}},
		}},
		{"a service of an unknown kind is refused", []step{
			{services: []Service{acmeService("web", "loadBalancer"), db}, want: []string{
				"ensure db", "sync 7:db@10.96.0.2>10.0.0.3", "set db [10.96.0.2]",
			}},
		}},
		{"a service listed twice counts once", []step{
			{services: []Service{web, webOne}, want: created},
		}},
		{"a tenant without a VRF gets nothing", []step{
			{services: []Service{web, stranger}, want: created},
			{retry: true, want: []string{syncWeb}},
			{
				before:   func(w *fakeWorld) { w.vrfs["nobody"] = 9 },
				services: []Service{web, stranger},
				want:     []string{"ensure db", syncWeb + " 9:db@10.96.0.2>10.0.0.3", "set db [10.96.0.2]"},
			},
		}},
		{"a VRF that is gone takes the flows with it", []step{
			{services: []Service{web}, want: created},
			{before: func(w *fakeWorld) { delete(w.vrfs, "acme") }, services: []Service{web}, want: []string{"sync"}},
			// The number is another tenant's by now.
			{before: func(w *fakeWorld) { w.fail["number acme"] = errBackend }, retry: true, want: []string{"sync"}},
		}},
		{"an unreadable VRF number keeps the last", []step{
			{services: []Service{web}, want: created},
			{before: func(w *fakeWorld) { w.fail["number acme"] = errBackend }, services: []Service{webOne}, want: []string{syncWebOne}},
			{retry: true, want: []string{syncWebOne}},
		}},
		{"a failed Sync is tried again", []step{
			{before: func(w *fakeWorld) { w.fail["sync"] = errBackend }, services: []Service{web}, want: created},
			{retry: true, want: []string{syncWeb}},
		}},
		{"a failed Ensure holds up its service only", []step{
			{before: func(w *fakeWorld) { w.fail["ensure web"] = errBackend }, services: []Service{web, db}, want: []string{
				"ensure web", "ensure db", "sync 7:db@10.96.0.2>10.0.0.3", "set db [10.96.0.2]",
			}},
			{before: func(w *fakeWorld) { clear(w.fail) }, retry: true, want: []string{
				"ensure web", syncWeb + " 7:db@10.96.0.2>10.0.0.3", setWeb,
			}},
		}},
		{"a failed Ensure may have allocated", []step{
			{before: func(w *fakeWorld) { w.fail["ensure web"] = errBackend }, services: []Service{web}, want: []string{"ensure web", "sync"}},
			{services: nil, want: []string{"sync", "release web"}},
		}},
		{"a failed Set is tried again", []step{
			{before: func(w *fakeWorld) { w.fail[setWeb] = errBackend }, services: []Service{web}, want: created},
			{before: func(w *fakeWorld) { clear(w.fail) }, retry: true, want: []string{syncWeb, setWeb}},
		}},
		{"a failed Set may have written", []step{
			{before: func(w *fakeWorld) { w.fail[setWeb] = errBackend }, services: []Service{web}, want: created},
			{services: nil, want: []string{"delete web", "sync", "release web"}},
		}},
		{"a failed Delete and Release are tried again", []step{
			{services: []Service{web}, want: created},
			{before: func(w *fakeWorld) {
				w.fail["delete web"] = errBackend
				w.fail["release web"] = errBackend
			}, services: nil, want: []string{"delete web", "sync", "release web"}},
			{before: func(w *fakeWorld) { clear(w.fail) }, retry: true, want: []string{"delete web", "sync", "release web"}},
			{services: nil, want: []string{"sync"}},
		}},
		{"a service that comes back after a failed removal starts anew", []step{
			{services: []Service{web}, want: created},
			{before: func(w *fakeWorld) {
				w.fail["delete web"] = errBackend
				w.fail["release web"] = errBackend
			}, services: nil, want: []string{"delete web", "sync", "release web"}},
			{services: []Service{web}, want: created},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newFakeWorld()
				w.start(t)
				require.Empty(t, w.take(), "calls before the first snapshot")
				for i, step := range tt.steps {
					if step.before != nil {
						w.change(step.before)
					}
					if step.retry {
						time.Sleep(retryMin)
						synctest.Wait()
					} else {
						w.send(step.services...)
					}
					require.Equal(t, step.want, w.take(), "step %d", i)
				}
			})
		})
	}
}

// TestReconciler_RetriesUntilApplied checks when a snapshot is applied again.
func TestReconciler_RetriesUntilApplied(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newFakeWorld()
		w.start(t)
		w.change(func(w *fakeWorld) { w.fail["sync"] = errBackend })
		w.send()
		require.Len(t, w.take(), 1)

		// The delay doubles up to its limit.
		for delay := retryMin; delay < 4*retryMax; delay *= 2 {
			wait := min(delay, retryMax)
			time.Sleep(wait - time.Nanosecond)
			synctest.Wait()
			require.Empty(t, w.take(), "retried before %s", wait)
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			require.Len(t, w.take(), 1, "no retry after %s", wait)
		}

		// A new snapshot does not wait for the retry, and success ends it.
		w.change(func(w *fakeWorld) { clear(w.fail) })
		w.send()
		require.Len(t, w.take(), 1)
		time.Sleep(10 * retryMax)
		synctest.Wait()
		require.Empty(t, w.take())
	})
}

// TestReconciler_WatchesAgain closes the watch of the source.
func TestReconciler_WatchesAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		web := acmeService("web", KindCluster, "10.0.0.1")
		w := newFakeWorld()
		w.start(t)
		require.Equal(t, 1, w.watched())
		w.send(web)
		require.Len(t, w.take(), 3)

		w.change(func(w *fakeWorld) { w.watchErr = errBackend })
		close(w.updates)
		synctest.Wait()
		require.Error(t, w.watchCtx.Err(), "the context of the closed watch goes on")
		require.Equal(t, 1, w.watched(), "watched again without a delay")
		time.Sleep(retryMin)
		synctest.Wait()
		require.Equal(t, 2, w.watched())
		require.Empty(t, w.take(), "the last snapshot was touched")

		w.change(func(w *fakeWorld) { w.watchErr = nil })
		time.Sleep(2 * retryMin)
		synctest.Wait()
		require.Equal(t, 3, w.watched())
		require.Empty(t, w.take(), "the last snapshot was touched")
		w.send(web)
		require.Equal(t, []string{"sync 7:web@10.96.0.1>10.0.0.1"}, w.take())
	})
}

// TestReconciler_RetriesWithoutSource has a Sync fail and the source close:
// the last snapshot is still applied.
func TestReconciler_RetriesWithoutSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newFakeWorld()
		w.start(t)
		w.change(func(w *fakeWorld) { w.fail["sync"] = errBackend })
		w.send()
		w.change(func(w *fakeWorld) { w.watchErr = errBackend })
		close(w.updates)
		synctest.Wait()
		require.Len(t, w.take(), 1)
		w.change(func(w *fakeWorld) { clear(w.fail) })
		time.Sleep(retryMin)
		synctest.Wait()
		require.Equal(t, []string{"sync"}, w.take())
	})
}

func TestNewReconciler_RefusesMissingDependency(t *testing.T) {
	for name, drop := range map[string]func(*ReconcilerDeps){
		"source":      func(d *ReconcilerDeps) { d.Source = nil },
		"programmer":  func(d *ReconcilerDeps) { d.Programmer = nil },
		"addresses":   func(d *ReconcilerDeps) { d.Addresses = nil },
		"name writer": func(d *ReconcilerDeps) { d.Names = nil },
		"VRF numbers": func(d *ReconcilerDeps) { d.VRFs = nil },
	} {
		t.Run(name, func(t *testing.T) {
			deps := newFakeWorld().deps()
			drop(&deps)
			_, err := NewReconciler(deps)
			require.ErrorIs(t, err, ErrMissingDependency)
			require.ErrorContains(t, err, name)
		})
	}
}
