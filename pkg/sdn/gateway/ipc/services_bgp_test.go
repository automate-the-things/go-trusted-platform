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
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
)

var (
	testPrefix  = netip.MustParsePrefix("198.51.100.0/24")
	testNextHop = netip.MustParseAddr("192.0.2.1")
	testPeers   = []bgp.PeerInfo{{
		Address: netip.MustParseAddr("192.0.2.2"), ASN: 64512, State: bgp.PeerStateEstablished, PrefixesAccepted: 3,
	}}
	testPaths  = []bgp.Path{{Family: bgp.AFamilyIPv4Unicast, Prefix: testPrefix, NextHop: testNextHop, Communities: []uint32{7}}}
	testStatus = bgp.SpeakerStatus{RouterID: netip.MustParseAddr("192.0.2.9"), ASN: 64512, Running: true, PeerCount: 1}
)

// fakeBGP stands in for the routing child's speaker; err, when set, is every
// call's refusal.
type fakeBGP struct {
	err       error
	calls     int
	announced netip.Prefix
	nextHop   netip.Addr
	withdrawn netip.Prefix
}

func (f *fakeBGP) BGPStatus(context.Context) (bgp.SpeakerStatus, error) {
	f.calls++
	if f.err != nil {
		return bgp.SpeakerStatus{}, f.err
	}
	return testStatus, nil
}

func (f *fakeBGP) BGPPeers(context.Context) ([]bgp.PeerInfo, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return testPeers, nil
}

func (f *fakeBGP) BGPPrefixes(context.Context) ([]bgp.Path, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return testPaths, nil
}

func (f *fakeBGP) BGPAnnounce(_ context.Context, prefix netip.Prefix, nextHop netip.Addr) error {
	f.calls++
	f.announced, f.nextHop = prefix, nextHop
	return f.err
}

func (f *fakeBGP) BGPWithdraw(_ context.Context, prefix netip.Prefix) error {
	f.calls++
	f.withdrawn = prefix
	return f.err
}

// serveBGP serves speaker on a socket of its own; nil serves no BGP.
func serveBGP(t *testing.T, speaker BGP, policy Policy) *Client {
	t.Helper()
	srv, client := serve(t, &fakeNode{state: gateway.GatewayStateRunning}, policy)
	srv.SetServices(Services{BGP: speaker})
	return client
}

// everyBGPCall runs the five calls on backend and returns their errors.
func everyBGPCall(ctx context.Context, backend BGP) map[string]error {
	out := map[string]error{}
	_, out["status"] = backend.BGPStatus(ctx)
	_, out["peers"] = backend.BGPPeers(ctx)
	_, out["prefixes"] = backend.BGPPrefixes(ctx)
	out["announce"] = backend.BGPAnnounce(ctx, testPrefix, testNextHop)
	out["withdraw"] = backend.BGPWithdraw(ctx, testPrefix)
	return out
}

func TestBGP_EveryCallRoundTrips(t *testing.T) {
	fake := &fakeBGP{}
	client := serveBGP(t, fake, selfPolicy())
	ctx := testContext(t)

	if got, err := client.BGPStatus(ctx); err != nil || got != testStatus {
		t.Fatalf("BGPStatus = %+v, %v", got, err)
	}
	if got, err := client.BGPPeers(ctx); err != nil || !reflect.DeepEqual(got, testPeers) {
		t.Fatalf("BGPPeers = %+v, %v", got, err)
	}
	if got, err := client.BGPPrefixes(ctx); err != nil || !reflect.DeepEqual(got, testPaths) {
		t.Fatalf("BGPPrefixes = %+v, %v", got, err)
	}
	if err := client.BGPAnnounce(ctx, testPrefix, testNextHop); err != nil {
		t.Fatalf("BGPAnnounce: %v", err)
	}
	if fake.announced != testPrefix || fake.nextHop != testNextHop {
		t.Fatalf("announced %v via %v", fake.announced, fake.nextHop)
	}
	if err := client.BGPAnnounce(ctx, testPrefix, netip.Addr{}); err != nil || fake.nextHop.IsValid() {
		t.Fatalf("BGPAnnounce without a next hop = %v, next hop %v", err, fake.nextHop)
	}
	if err := client.BGPWithdraw(ctx, testPrefix); err != nil || fake.withdrawn != testPrefix {
		t.Fatalf("BGPWithdraw = %v, withdrew %v", err, fake.withdrawn)
	}
}

func TestBGP_RefusalsKeepTheirType(t *testing.T) {
	for name, err := range everyBGPCall(testContext(t), serveBGP(t, &fakeBGP{err: &gateway.ErrBGPNotConfigured{}}, selfPolicy())) {
		var notConfigured *gateway.ErrBGPNotConfigured
		if !errors.As(err, &notConfigured) {
			t.Errorf("%s: %v, want *gateway.ErrBGPNotConfigured", name, err)
		}
	}
	for name, err := range everyBGPCall(testContext(t), serveBGP(t, &fakeBGP{err: &gateway.ErrBGPSpeakerStopped{Reason: "port in use"}}, selfPolicy())) {
		var stopped *gateway.ErrBGPSpeakerStopped
		if !errors.As(err, &stopped) || stopped.Reason != "port in use" {
			t.Errorf("%s: %v, want *gateway.ErrBGPSpeakerStopped with its reason", name, err)
		}
	}
	for name, err := range everyBGPCall(testContext(t), serveBGP(t, nil, selfPolicy())) {
		var notActive *gateway.ErrServiceNotActive
		if !errors.As(err, &notActive) || notActive.Service != gateway.ServiceTransit {
			t.Errorf("%s: %v, want the transit service not active", name, err)
		}
	}
	if err := errorForRefusal(refusalFor(bgp.ErrInvalidPrefix)); !errors.Is(err, bgp.ErrInvalidPrefix) {
		t.Errorf("invalid prefix rebuilt as %v", err)
	}
}

func TestBGP_AMalformedArgumentNeverReachesTheSpeaker(t *testing.T) {
	fake := &fakeBGP{}
	client := serveBGP(t, fake, selfPolicy())
	ctx := testContext(t)

	announce, err := client.services.BGPAnnounce(ctx, &ipcv1.BGPAnnounceRequest{Prefix: "nonsense"})
	if err != nil || !errors.Is(errorForRefusal(announce.GetRefusal()), bgp.ErrInvalidPrefix) {
		t.Errorf("announce a bad prefix = %v, %v", announce, err)
	}
	announce, err = client.services.BGPAnnounce(ctx, &ipcv1.BGPAnnounceRequest{Prefix: testPrefix.String(), NextHop: "nonsense"})
	if err != nil || announce.GetRefusal() == nil {
		t.Errorf("announce a bad next hop = %v, %v", announce, err)
	}
	withdraw, err := client.services.BGPWithdraw(ctx, &ipcv1.BGPWithdrawRequest{Prefix: "nonsense"})
	if err != nil || !errors.Is(errorForRefusal(withdraw.GetRefusal()), bgp.ErrInvalidPrefix) {
		t.Errorf("withdraw a bad prefix = %v, %v", withdraw, err)
	}
	if fake.calls != 0 {
		t.Errorf("the speaker was called %d times", fake.calls)
	}
}

func TestBGP_AnUnlistedUIDCausesNoCall(t *testing.T) {
	fake := &fakeBGP{}
	client := serveBGP(t, fake, Policy{ControlUIDs: []uint32{4294967000}})
	for name, err := range everyBGPCall(testContext(t), client) {
		if err == nil {
			t.Errorf("%s: an unlisted uid was admitted", name)
		}
	}
	if fake.calls != 0 {
		t.Errorf("the speaker was called %d times", fake.calls)
	}
}

// closedClient is a client whose child cannot be reached.
func closedClient(t *testing.T) *Client {
	t.Helper()
	client := serveBGP(t, &fakeBGP{}, selfPolicy())
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return client
}

func TestRoutingClient_AsksTheRoutingChildOnly(t *testing.T) {
	routing, datapath := &fakeBGP{}, &fakeBGP{}
	backend := NewRoutingClient(serveBGP(t, routing, selfPolicy()), serveBGP(t, datapath, selfPolicy()))
	for name, err := range everyBGPCall(testContext(t), backend) {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if routing.calls != 5 || datapath.calls != 0 {
		t.Errorf("routing called %d times, datapath %d", routing.calls, datapath.calls)
	}
}

func TestRoutingClient_ToldNotConfiguredByTheDatapathChild(t *testing.T) {
	backend := NewRoutingClient(closedClient(t), serveBGP(t, &fakeBGP{err: &gateway.ErrBGPNotConfigured{}}, selfPolicy()))
	for name, err := range everyBGPCall(testContext(t), backend) {
		var notConfigured *gateway.ErrBGPNotConfigured
		if !errors.As(err, &notConfigured) {
			t.Errorf("%s: %v, want *gateway.ErrBGPNotConfigured", name, err)
		}
	}
}

func TestRoutingClient_AnUnreachableRoutingChildStaysUnreachable(t *testing.T) {
	configured := serveBGP(t, &fakeBGP{err: &gateway.ErrServiceNotActive{Service: gateway.ServiceTransit}}, selfPolicy())
	for _, datapath := range []*Client{configured, closedClient(t)} {
		for name, err := range everyBGPCall(testContext(t), NewRoutingClient(closedClient(t), datapath)) {
			var unreachable *ErrServiceUnreachable
			if !errors.As(err, &unreachable) || unreachable.Service != gateway.ServiceTransit {
				t.Errorf("%s: %v, want the routing child unreachable", name, err)
			}
		}
	}
}
