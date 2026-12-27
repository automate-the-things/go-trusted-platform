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

package topology

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

var publishStart = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// publishFixture is a publisher with a clock, a switch and a store the test
// drives.
type publishFixture struct {
	*Publisher
	now     time.Time
	host    func() Host
	none    bool
	readErr error
	putErr  error
	written []Host
}

func (f *publishFixture) Put(_ context.Context, host Host) error {
	if f.putErr != nil {
		return f.putErr
	}
	f.written = append(f.written, host)
	return nil
}

func newPublishFixture() *publishFixture {
	f := &publishFixture{now: publishStart, host: func() Host { return publishedHost(1) }}
	f.Publisher = NewPublisher(func(context.Context) (Host, bool, error) {
		host := f.host()
		host.ReadAt = f.now
		return host, !f.none, f.readErr
	}, f, logging.DefaultLogger())
	return f
}

// after moves the clock on by d and lets the publisher check once. It returns
// how many records that wrote.
func (f *publishFixture) after(d time.Duration) int {
	before := len(f.written)
	f.now = f.now.Add(d)
	f.publish(context.Background())
	return len(f.written) - before
}

func publishedHost(flows int) Host {
	return Host{ID: "1", State: HostAnswering, Bridges: []Bridge{{
		ID: "u-int", Name: "br-int", Counts: &Counts{Ports: 1, Flows: flows},
		Ports: []Port{{ID: "p1", Name: "tap-web", State: StateUp}},
	}}}
}

func TestPublish_OnChangeAndOnTheInterval(t *testing.T) {
	f := newPublishFixture()
	assert.Equal(t, 1, f.after(0), "the first record")
	assert.Equal(t, 0, f.after(checkInterval), "nothing changed")

	// The counts alone are no change; they go with the interval's record.
	f.host = func() Host { return publishedHost(2) }
	assert.Equal(t, 0, f.after(checkInterval))
	assert.Equal(t, 1, f.after(publishInterval-2*checkInterval))
	assert.Equal(t, 2, f.written[1].Bridges[0].Counts.Flows)
	assert.Equal(t, publishStart.Add(publishInterval), f.written[1].ReadAt)
	assert.NotNil(t, f.last.Bridges[0].Counts, "comparing leaves the record whole")

	for name, change := range map[string]func(h *Host){
		"bridge":       func(h *Host) { h.Bridges = append(h.Bridges, Bridge{ID: "u-2", Name: "br-2"}) },
		"port":         func(h *Host) { h.Bridges[0].Ports = nil },
		"port's state": func(h *Host) { h.Bridges[0].Ports[0].State = StateDown },
		"tunnel":       func(h *Host) { h.Tunnels = []Tunnel{{Kind: LinkOverlay, Remote: netip.MustParseAddr("192.0.2.2")}} },
	} {
		f.host = func() Host {
			host := publishedHost(2)
			change(&host)
			return host
		}
		assert.Equal(t, 1, f.after(time.Second), "a change of a %s", name)
		assert.Equal(t, 0, f.after(time.Second), "a change of a %s is written once", name)
	}
}

func TestPublish_StoreFailureIsRetried(t *testing.T) {
	f := newPublishFixture()
	f.putErr = errors.New("store down")
	assert.Equal(t, 0, f.after(0))
	assert.True(t, f.failing)
	assert.Equal(t, 0, f.after(checkInterval))
	f.putErr = nil
	assert.Equal(t, 1, f.after(checkInterval), "the next check writes it")
	assert.False(t, f.failing)

	// A failed interval write is tried again at the next check as well.
	f.putErr = errors.New("store down")
	assert.Equal(t, 0, f.after(publishInterval))
	f.putErr = nil
	assert.Equal(t, 1, f.after(checkInterval))
}

func TestPublish_FailedReadWritesNothing(t *testing.T) {
	f := newPublishFixture()
	assert.Equal(t, 1, f.after(0))
	f.readErr = errors.New("switch down")
	assert.Equal(t, 0, f.after(2*publishInterval), "the record ages")

	f.readErr, f.none = nil, true
	assert.Equal(t, 0, f.after(publishInterval), "a host in no cluster keeps no record")
}

func TestPublish_StopsWithItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPublishFixture()
		ctx, cancel := context.WithCancel(t.Context())
		ticks, done := make(chan time.Time), make(chan struct{})
		go func() {
			defer close(done)
			f.run(ctx, ticks)
		}()
		// Each tick is taken only when the check before it is over.
		ticks <- time.Time{}
		ticks <- time.Time{}
		// The publisher waits for its next tick when its context ends.
		synctest.Wait()
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the publisher did not stop")
		}
		assert.Len(t, f.written, 1)

		// Run ends at once under a context that is over.
		newPublishFixture().Run(ctx)
	})
}

func TestMembers(t *testing.T) {
	now := publishStart
	record := func(id string, age time.Duration) Host {
		host := publishedHost(1)
		host.ID, host.Name, host.ReadAt = id, "host-"+id, now.Add(-age)
		return host
	}
	self := record("1", 0)
	hosts := Members(self,
		[]Identity{{ID: "1"}, {ID: "2"}, {ID: "3"}, {ID: "4", Name: "host-4"}, {ID: "5"}},
		[]Host{record("1", time.Hour), record("3", staleAfter+time.Nanosecond), record("2", staleAfter), record("5", -time.Hour)}, now)

	require.Len(t, hosts, 5)
	assert.Equal(t, self, hosts[0], "this host is what its switch says, not its record")
	assert.Equal(t, record("2", staleAfter), hosts[1])
	assert.Equal(t, HostNotAnswering, hosts[2].State)
	assert.Len(t, hosts[2].Bridges, 1, "a silent host has what it last had")
	assert.Equal(t, Host{ID: "4", Name: "host-4", State: HostNotAnswering}, hosts[3])
	assert.Equal(t, HostNotAnswering, hosts[4].State, "a record from the future has no known age")
}
