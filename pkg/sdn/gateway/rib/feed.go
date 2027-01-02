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

package rib

import (
	"cmp"
	"context"
	"slices"
)

// feedQueueBound is how many changes wait for a producer that does not read
// its feed. The snapshot does not count.
const feedQueueBound = 1 << 16

// FeedEvent is one message of a producer's feed. Exactly one of Route,
// SnapshotEnd, Removed and PreservedLost is set.
type FeedEvent struct {
	// Sequence numbers the messages of one feed from 1, without gaps.
	Sequence uint64
	// Route is a route rib holds for the producer, as it is now.
	Route *RouteStatus
	// SnapshotEnd follows the last route of the snapshot.
	SnapshotEnd bool
	// Removed names a route rib no longer holds for the producer.
	Removed *RouteKey
	// PreservedLost names a family that was preserved when the producer
	// registered and no longer is. It never becomes preserved again. Each
	// feed names it, one that is opened after the loss behind its snapshot.
	PreservedLost Family
}

// feed is one open feed. RIB.mu guards it.
type feed struct {
	producer Producer
	// told is what the producer knows once it has read everything queued.
	told     map[RouteKey]RouteStatus
	snapshot []FeedEvent
	changes  []FeedEvent
	// ended is why the feed is over; what is still queued is dropped.
	ended error
	// ready wakes the feed's reader.
	ready chan struct{}
}

// WatchInstalled gives send every route rib holds for the producer, adopted
// ones included, then the end of the snapshot, then each change, whatever its
// cause, and each loss of a preserved family. It returns when ctx ends, when
// send fails, when the producer's session ends, and with ErrFeedBehind when
// the producer reads too slowly.
func (r *RIB) WatchInstalled(ctx context.Context, p Producer, send func(FeedEvent) error) error {
	f, err := r.openFeed(p)
	if err != nil {
		return err
	}
	defer r.closeFeed(f)
	for sequence := uint64(1); ; sequence++ {
		event, err := r.nextEvent(ctx, f)
		if err != nil {
			return err
		}
		event.Sequence = sequence
		if err := send(event); err != nil {
			return err
		}
	}
}

func (r *RIB) openFeed(p Producer) (*feed, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.registeredLocked(p); err != nil {
		return nil, err
	}
	held := r.statusesLocked(p)
	f := &feed{
		producer: p, told: make(map[RouteKey]RouteStatus, len(held)),
		snapshot: make([]FeedEvent, 0, len(held)+1), ready: make(chan struct{}, 1),
	}
	for i := range held {
		f.told[held[i].key()] = held[i]
		f.snapshot = append(f.snapshot, FeedEvent{Route: &held[i]})
	}
	f.snapshot = append(f.snapshot, FeedEvent{SnapshotEnd: true})
	if ev := r.evidence[p]; ev != nil {
		// A loss queued to an earlier feed may not have reached the producer.
		for _, family := range ev.lost {
			f.changes = append(f.changes, FeedEvent{PreservedLost: family})
		}
	}
	r.feeds[f] = struct{}{}
	return f, nil
}

func (r *RIB) closeFeed(f *feed) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.feeds, f)
}

// nextEvent waits for the feed's next event.
func (r *RIB) nextEvent(ctx context.Context, f *feed) (FeedEvent, error) {
	for {
		event, ok, err := r.takeEvent(f)
		if ok || err != nil {
			return event, err
		}
		select {
		case <-ctx.Done():
			return FeedEvent{}, ctx.Err()
		case <-f.ready:
		}
	}
}

func (r *RIB) takeEvent(f *feed) (FeedEvent, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if f.ended != nil {
		return FeedEvent{}, false, f.ended
	}
	for _, queue := range []*[]FeedEvent{&f.snapshot, &f.changes} {
		if len(*queue) > 0 {
			event := (*queue)[0]
			(*queue)[0] = FeedEvent{}
			*queue = (*queue)[1:]
			return event, true, nil
		}
	}
	return FeedEvent{}, false, nil
}

// touchLocked marks a route that may have changed, for publishLocked.
func (r *RIB) touchLocked(key RouteKey) {
	if len(r.feeds) > 0 {
		r.touched[key] = struct{}{}
	}
}

// publishLocked ends every operation that changes routes: it queues, for each
// feed, the touched routes whose state is not what the feed last told.
func (r *RIB) publishLocked() {
	for f := range r.feeds {
		for key := range r.touched {
			f.publish(key, r)
			if len(f.changes) > r.feedBound {
				r.endFeedLocked(f, &ErrFeedBehind{Producer: f.producer, Bound: r.feedBound})
				break
			}
		}
		f.wake()
	}
	clear(r.touched)
}

func (f *feed) publish(key RouteKey, r *RIB) {
	told, known := f.told[key]
	if _, held := r.routes[key][f.producer]; !held {
		if known {
			delete(f.told, key)
			f.changes = append(f.changes, FeedEvent{Removed: &key})
		}
		return
	}
	now := r.statusLocked(key, f.producer)
	if known && now.equal(told) {
		return
	}
	f.told[key] = now
	f.changes = append(f.changes, FeedEvent{Route: &now})
}

// endFeedsLocked ends the feeds of the producer.
func (r *RIB) endFeedsLocked(p Producer, why error) {
	for f := range r.feeds {
		if f.producer == p {
			r.endFeedLocked(f, why)
		}
	}
}

func (r *RIB) endFeedLocked(f *feed, why error) {
	delete(r.feeds, f)
	f.ended = why
	f.snapshot, f.changes, f.told = nil, nil, nil
	f.wake()
}

func (f *feed) wake() {
	select {
	case f.ready <- struct{}{}:
	default:
	}
}

// statusesLocked is every route rib holds for the producer, or for all of
// them if p is empty, by table, prefix and distance.
func (r *RIB) statusesLocked(p Producer) []RouteStatus {
	var out []RouteStatus
	for key, held := range r.routes {
		for holder := range held {
			if p == "" || holder == p {
				out = append(out, r.statusLocked(key, holder))
			}
		}
	}
	slices.SortFunc(out, func(a, b RouteStatus) int {
		return cmp.Or(
			cmp.Compare(a.Route.Table, b.Route.Table),
			a.Route.Prefix.Addr().Compare(b.Route.Prefix.Addr()),
			cmp.Compare(a.Route.Prefix.Bits(), b.Route.Prefix.Bits()),
			cmp.Compare(a.metric(), b.metric()))
	})
	return out
}

func (s RouteStatus) key() RouteKey {
	return RouteKey{Table: s.Route.Table, Prefix: s.Route.Prefix}
}

func (s RouteStatus) equal(o RouteStatus) bool {
	return s.Producer == o.Producer && s.Installed == o.Installed && s.Stale == o.Stale && s.Reason == o.Reason &&
		s.key() == o.key() && s.Route.Internal == o.Route.Internal && slices.Equal(s.Route.NextHops, o.Route.NextHops)
}
