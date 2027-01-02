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
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// An address family of a producer is preserved when no kernel route behind a
// prefix the producer had advertised in it was written or removed from the
// producer's loss to its registration. rib can say so only if it read every
// notification of the kernel in between, so the evidence lives in memory and
// ends with the process. Every doubt makes a family not preserved.

// Family is an address family.
type Family string

const (
	IPv4 Family = "ipv4"
	IPv6 Family = "ipv6"
)

var families = []Family{IPv4, IPv6}

func addressFamily(prefix netip.Prefix) Family {
	if prefix.Addr().Is4() {
		return IPv4
	}
	return IPv6
}

// lossMargin is how long before its loss a change counts: rib learns of the
// end of a producer's connection a moment after the producer is gone.
const lossMargin = time.Second

// Session is what rib answers to a registration.
type Session struct {
	// Preserved are the families whose kernel routes stayed untouched since
	// the producer's loss. The loss of one later on is a message of the feed.
	Preserved []Family
	// Deadline is the CLOCK_BOOTTIME instant by which the producer has to
	// end its sync.
	Deadline time.Duration
}

// evidence is what rib saw since a producer's loss in sync. It ends when the
// producer is in sync again. RIB.mu guards it.
type evidence struct {
	// preserved are the families without a change so far.
	preserved map[Family]bool
	// learned are the places of the producer's advertised routes. The watch of
	// one ends when the producer gives the route up.
	learned map[RouteKey]struct{}
	// originated are the places behind the prefixes the producer originates,
	// watched until the evidence ends.
	originated map[RouteKey]struct{}
	// resent are the places the producer has sent again since, or gives up.
	// Its own writes there are no evidence, everything else is.
	resent map[RouteKey]bool
	// protocol is the number the producer's routes carry in the kernel.
	protocol int
	// carriers are the links and the source addresses of those routes: with
	// one of them the kernel removes a route without a message about it.
	carriers map[carrier]struct{}
	// answered: the producer was told the preserved families.
	answered bool
	// lost are the families lost since then, which every feed tells.
	lost []Family
}

// carrier is a link or a source address that a route of the family needs.
type carrier struct {
	family Family
	link   int
	source netip.Addr
}

// ownWrite names a route that rib wrote or deleted in the kernel.
type ownWrite struct {
	key      kernelKey
	protocol int
}

// ownDeleteLocked notes that rib deleted a route of the producer and left
// another one of it in its place. Without one the place has changed, and the
// notification says so.
func (r *RIB) ownDeleteLocked(key RouteKey, metric int, p Producer) {
	for other, holder := range r.installed[key] {
		if other != metric && holder == p {
			r.ownDeletes[ownWrite{kernelKey{RouteKey: key, metric: metric}, p.protocol()}]++
			return
		}
	}
}

// isOwnLocked reports whether the notice is about a write of rib itself. Each
// delete has one notification, so one more is another program's. A write can
// have none, if it changes nothing, or several, one for each next hop.
func (r *RIB) isOwnLocked(n *kernelNotice) bool {
	if n.linkLost {
		return false
	}
	write := ownWrite{n.key, n.protocol}
	if !n.deleted {
		_, own := r.ownPuts[write]
		return own
	}
	if r.ownDeletes[write] == 0 {
		return false
	}
	r.ownDeletes[write]--
	return true
}

// watches reports whether a change at key is evidence.
func (ev *evidence) watches(key RouteKey) bool {
	_, learned := ev.learned[key]
	_, originated := ev.originated[key]
	return learned || originated
}

// touchedBy reports whether the notice can mean a change of a watched route
// of the family. A lost link that is not named can be any. own tells a write of
// rib, which is no evidence if it is for the producer: wroteLocked has counted
// it where it is one.
func (ev *evidence) touchedBy(n *kernelNotice, family Family, own bool) bool {
	if !n.linkLost {
		if own && n.protocol == ev.protocol {
			return false
		}
		return ev.watches(n.key.RouteKey) && addressFamily(n.key.Prefix) == family
	}
	if n.link == 0 {
		return true
	}
	_, onLink := ev.carriers[carrier{family: family, link: n.link}]
	_, fromSource := ev.carriers[carrier{family: family, source: n.source}]
	return onLink || fromSource && n.source.IsValid()
}

// originPlaces are where a route behind an originated prefix can be: the main
// table, or the local one for an address of the node.
func originPlaces(prefix netip.Prefix) [2]RouteKey {
	return [2]RouteKey{{Table: MainTable, Prefix: prefix}, {Table: unix.RT_TABLE_LOCAL, Prefix: prefix}}
}

// forgetLocked drops what rib knows of the producer's advertised prefixes and
// of their routes.
func (r *RIB) forgetLocked(p Producer) {
	delete(r.evidence, p)
	delete(r.originated, p)
	delete(r.changedAt, p)
}

// openEvidenceLocked starts the evidence at the producer's loss. There is none
// if the producer was not in sync, as rib then does not know all it had
// advertised, or if it never named the prefixes it originates.
func (r *RIB) openEvidenceLocked(p Producer, now time.Duration) {
	originated, named := r.originated[p]
	changedAt := r.changedAt[p]
	r.forgetLocked(p)
	if !named || r.record.entries[p].phase != phaseInSync {
		return
	}
	kernel, err := r.dumpRoutes()
	if err != nil {
		r.logger.Warn("rib: routes not read at the loss of a producer, no family is preserved",
			slog.String("producer", string(p)), slog.Any("error", err))
		return
	}
	ev := &evidence{
		preserved:  map[Family]bool{IPv4: true, IPv6: true},
		learned:    map[RouteKey]struct{}{},
		originated: map[RouteKey]struct{}{},
		resent:     map[RouteKey]bool{},
		protocol:   p.protocol(),
		carriers:   map[carrier]struct{}{},
	}
	for family, at := range changedAt {
		if now-at < lossMargin {
			delete(ev.preserved, family)
		}
	}
	for key, held := range r.routes {
		if e, ok := held[p]; ok && e.route.Advertised {
			ev.learned[key] = struct{}{}
		}
	}
	for _, prefix := range originated {
		for _, key := range originPlaces(prefix) {
			ev.originated[key] = struct{}{}
		}
	}
	found := ev.watchRoutes(kernel)
	for key := range ev.learned {
		if !found[key] {
			delete(ev.preserved, addressFamily(key.Prefix))
		}
	}
	for _, prefix := range originated {
		places := originPlaces(prefix)
		if !found[places[0]] && !found[places[1]] {
			delete(ev.preserved, addressFamily(prefix))
		}
	}
	r.evidence[p] = ev
}

// watchRoutes notes the carriers of the kernel's routes at the watched places
// and returns the places that have a route.
func (ev *evidence) watchRoutes(kernel []netlink.Route) map[RouteKey]bool {
	found := make(map[RouteKey]bool, len(ev.learned)+len(ev.originated))
	for i := range kernel {
		route := &kernel[i]
		key := RouteKey{Table: route.Table, Prefix: prefixOf(route)}
		if !ev.watches(key) {
			continue
		}
		found[key] = true
		family := addressFamily(key.Prefix)
		if route.Type == unix.RTN_UNICAST && route.LinkIndex == 0 && len(route.MultiPath) == 0 {
			// The loss of its link would go unseen.
			delete(ev.preserved, family)
		}
		ev.carriers[carrier{family: family, link: route.LinkIndex}] = struct{}{}
		for _, hop := range route.MultiPath {
			ev.carriers[carrier{family: family, link: hop.LinkIndex}] = struct{}{}
		}
		if source, ok := netip.AddrFromSlice(route.Src); ok {
			ev.carriers[carrier{family: family, source: source.Unmap()}] = struct{}{}
		}
	}
	return found
}

// answerLocked returns the preserved families of a registration. From here on
// the producer is told of each loss.
func (r *RIB) answerLocked(p Producer) []Family {
	ev := r.evidence[p]
	if ev == nil {
		return nil
	}
	ev.answered = true
	var out []Family
	for _, family := range families {
		if ev.preserved[family] {
			out = append(out, family)
		}
	}
	return out
}

// loseFamilyLocked makes the family not preserved, for good.
func (r *RIB) loseFamilyLocked(p Producer, ev *evidence, family Family) {
	if !ev.preserved[family] {
		return
	}
	delete(ev.preserved, family)
	r.logger.Info("rib: the routes of an address family changed since the loss of their producer",
		slog.String("producer", string(p)), slog.String("family", string(family)))
	if !ev.answered {
		return
	}
	ev.lost = append(ev.lost, family)
	for f := range r.feeds {
		if f.producer == p {
			f.changes = append(f.changes, FeedEvent{PreservedLost: family})
			f.wake()
		}
	}
}

// witnessLocked takes notifications as evidence. One that only could mean a
// change counts as one.
func (r *RIB) witnessLocked(notices []kernelNotice) {
	now := r.clock.now()
	for i := range notices {
		n := &notices[i]
		own := r.isOwnLocked(n)
		for _, family := range families {
			for p, ev := range r.evidence {
				if ev.touchedBy(n, family, own) {
					r.loseFamilyLocked(p, ev, family)
				}
			}
			for p := range r.originated {
				if !r.changesAdvertisedLocked(p, n, family, own) {
					continue
				}
				if r.changedAt[p] == nil {
					r.changedAt[p] = map[Family]time.Duration{}
				}
				r.changedAt[p][family] = now
			}
		}
	}
}

// witnessGapLocked says that notifications were lost: any route may have
// changed.
func (r *RIB) witnessGapLocked() { r.witnessLocked([]kernelNotice{{linkLost: true}}) }

// changesAdvertisedLocked reports whether the notice can mean that the route
// behind an advertised prefix of a producer in sync changed. A write with the
// producer's own protocol number is its own, and so is a delete of rib for it.
func (r *RIB) changesAdvertisedLocked(p Producer, n *kernelNotice, family Family, own bool) bool {
	switch {
	case n.linkLost:
		return true
	case addressFamily(n.key.Prefix) != family, (own || !n.deleted) && n.protocol == p.protocol():
		return false
	}
	if e, ok := r.routes[n.key.RouteKey][p]; ok && e.route.Advertised {
		return true
	}
	places := originPlaces(n.key.Prefix)
	return slices.Contains(places[:], n.key.RouteKey) && slices.Contains(r.originated[p], n.key.Prefix)
}

// changedLocked takes a change that rib found itself as evidence, without the
// wait for its notification.
func (r *RIB) changedLocked(key RouteKey) {
	for p, ev := range r.evidence {
		if ev.watches(key) {
			r.loseFamilyLocked(p, ev, addressFamily(key.Prefix))
		}
	}
}

// wroteLocked is changedLocked for a write of rib. At a place the producer has
// sent again, the notification says whose write it was.
func (r *RIB) wroteLocked(key RouteKey) {
	for p, ev := range r.evidence {
		if ev.watches(key) && !ev.resent[key] {
			r.loseFamilyLocked(p, ev, addressFamily(key.Prefix))
		}
	}
}

// sentLocked says that the producer sends routes at the named places now.
func (r *RIB) sentLocked(p Producer, named map[RouteKey]bool) {
	if ev := r.evidence[p]; ev != nil {
		for key := range named {
			ev.resent[key] = true
		}
	}
}

// giveUpLocked is removeLocked for what the producer withdraws itself. That is
// no evidence at the place of a learned route, whose watch ends once the
// kernel has given the route up. Behind a prefix the producer originates it is
// a change like any other.
func (r *RIB) giveUpLocked(p Producer, kernel *kernelView, route func(RouteKey, *entry) bool, rule func(Rule, bool) bool) error {
	ev := r.evidence[p]
	if ev == nil {
		return r.removeLocked(p, kernel, route, rule)
	}
	var given []RouteKey
	err := r.removeLocked(p, kernel, func(key RouteKey, e *entry) bool {
		if !route(key, e) {
			return false
		}
		_, originated := ev.originated[key]
		ev.resent[key] = !originated
		given = append(given, key)
		return true
	}, rule)
	for _, key := range given {
		if _, held := r.routes[key][p]; !held {
			delete(ev.learned, key)
		}
	}
	return err
}
