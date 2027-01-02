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

package ipc

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

// TestRoutePreserved_RegisterNamesFamiliesAndDeadline proves the answer to
// Register arrives whole, and that an unknown family is no answer.
func TestRoutePreserved_RegisterNamesFamiliesAndDeadline(t *testing.T) {
	requirePidfs(t)
	ctx := testContext(t)
	owner := newFakeRoutes()
	client := serveRoutes(t, owner, "routing")
	for _, want := range []rib.Session{
		{Preserved: []rib.Family{rib.IPv4, rib.IPv6}, Deadline: 420*time.Second + time.Microsecond},
		{Preserved: []rib.Family{rib.IPv6}, Deadline: time.Hour},
		{Deadline: time.Hour},
	} {
		owner.session = want
		if got, err := client.StartSession(ctx); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("StartSession = %+v, %v; want %+v", got, err, want)
		}
	}

	owner.session = rib.Session{Preserved: []rib.Family{"ipx"}}
	_, err := client.StartSession(ctx)
	requireCode(t, err, codes.Internal, "a family the wire cannot carry")
	var document *ErrDocument
	_, err = sessionFromWire(&ipcv1.RegisterResponse{Preserved: []ipcv1.AddressFamily{9}})
	if !errors.As(err, &document) {
		t.Fatalf("an unknown family: err = %v, want *ErrDocument", err)
	}
}

// TestRoutePreserved_LossIsAMessageOfTheFeed proves the loss of a family
// arrives with its number, and that an unknown family ends the feed.
func TestRoutePreserved_LossIsAMessageOfTheFeed(t *testing.T) {
	requirePidfs(t)
	ctx := testContext(t)
	want := []rib.FeedEvent{
		{Sequence: 1, SnapshotEnd: true},
		{Sequence: 2, PreservedLost: rib.IPv4},
		{Sequence: 3, PreservedLost: rib.IPv6},
	}
	got, err := readFeed(ctx, feedOf(t, ctx, rib.ErrNotStarted, want...))
	requireCode(t, err, codes.Unavailable, "the end of the feed")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("feed = %+v, want %+v", got, want)
	}

	_, err = readFeed(ctx, feedOf(t, ctx, nil, rib.FeedEvent{Sequence: 1, PreservedLost: "ipx"}))
	requireCode(t, err, codes.Internal, "a family the wire cannot carry")
	var document *ErrDocument
	_, err = feedEventFromWire(&ipcv1.WatchInstalledResponse{Sequence: 1, Event: &ipcv1.WatchInstalledResponse_PreservedLost{}})
	if !errors.As(err, &document) {
		t.Fatalf("no family: err = %v, want *ErrDocument", err)
	}
}

// TestRoutePreserved_EndOfSyncNamesOriginatedPrefixes proves the owner can
// tell an empty set from none, and gets no set it cannot read.
func TestRoutePreserved_EndOfSyncNamesOriginatedPrefixes(t *testing.T) {
	requirePidfs(t)
	ctx := testContext(t)
	owner := newFakeRoutes()
	client := serveRoutes(t, owner, "routing")

	if err := client.EndOfSync(ctx); err != nil || len(owner.ended) != 1 || owner.originated != nil {
		t.Fatalf("EndOfSync = %v, ended %v, originated %v", err, owner.ended, owner.originated)
	}
	for _, want := range [][]netip.Prefix{
		{},
		{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/32")},
	} {
		owner.originated = nil
		if err := client.EndOfSyncOriginating(ctx, want); err != nil || !reflect.DeepEqual(owner.originated, want) {
			t.Fatalf("EndOfSyncOriginating = %v, the owner got %v, want %v", err, owner.originated, want)
		}
	}

	owner.originated = nil
	_, err := client.routes.EndOfSync(ctx, &ipcv1.EndOfSyncRequest{
		Originated: &ipcv1.OriginatedPrefixes{Prefixes: []string{"198.51.100.0/24", "x"}},
	})
	requireCode(t, err, codes.InvalidArgument, "a prefix that is none")
	if len(owner.ended) != 1 || owner.originated != nil {
		t.Fatalf("a refused request reached the owner: ended %v, originated %v", owner.ended, owner.originated)
	}
}
