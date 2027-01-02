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
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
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
	routing, supervisor := &fakeBGP{}, &fakeBGP{}
	backend := NewRoutingClient(serveBGP(t, routing, selfPolicy()), serveBGP(t, supervisor, selfPolicy()))
	for name, err := range everyBGPCall(testContext(t), backend) {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if routing.calls != 5 || supervisor.calls != 0 {
		t.Errorf("routing called %d times, supervisor %d", routing.calls, supervisor.calls)
	}
}

func TestRoutingClient_ToldNotConfiguredByTheSupervisor(t *testing.T) {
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
	for _, supervisor := range []*Client{configured, closedClient(t)} {
		for name, err := range everyBGPCall(testContext(t), NewRoutingClient(closedClient(t), supervisor)) {
			var unreachable *ErrServiceUnreachable
			if !errors.As(err, &unreachable) || unreachable.Service != gateway.ServiceTransit {
				t.Errorf("%s: %v, want the routing child unreachable", name, err)
			}
		}
	}
}

// stalledBGP accepts every call and answers none until its caller gives up.
type stalledBGP struct{}

func (stalledBGP) BGPStatus(ctx context.Context) (bgp.SpeakerStatus, error) {
	<-ctx.Done()
	return bgp.SpeakerStatus{}, ctx.Err()
}

func (stalledBGP) BGPPeers(ctx context.Context) ([]bgp.PeerInfo, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (stalledBGP) BGPPrefixes(ctx context.Context) ([]bgp.Path, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (stalledBGP) BGPAnnounce(ctx context.Context, _ netip.Prefix, _ netip.Addr) error {
	<-ctx.Done()
	return ctx.Err()
}

func (stalledBGP) BGPWithdraw(ctx context.Context, _ netip.Prefix) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestRoutingClient_AStalledChildIsUnreachable(t *testing.T) {
	stalled := serveBGP(t, stalledBGP{}, selfPolicy())
	configured := serveBGP(t, &fakeBGP{err: &gateway.ErrServiceNotActive{Service: gateway.ServiceTransit}}, selfPolicy())
	for name, supervisor := range map[string]*Client{"routing child": configured, "routing child and supervisor": stalled} {
		t.Run(name, func(t *testing.T) {
			backend := NewRoutingClient(stalled, supervisor)
			if backend.callTimeout <= 0 || backend.configTimeout <= 0 {
				t.Fatalf("no default deadline: %v, %v", backend.callTimeout, backend.configTimeout)
			}
			backend.callTimeout, backend.configTimeout = 50*time.Millisecond, 50*time.Millisecond
			// The caller sets no deadline: only the client's own can end the call.
			for call, err := range everyBGPCall(context.Background(), backend) {
				var unreachable *ErrServiceUnreachable
				if !errors.As(err, &unreachable) || unreachable.Service != gateway.ServiceTransit {
					t.Errorf("%s: %v, want the routing child unreachable", call, err)
				}
			}
		})
	}
}

// overtakenBGP answers a peer list with the refusal of a child that gave up
// on its deadline.
type overtakenBGP struct{ stalledBGP }

func (overtakenBGP) BGPPeers(ctx context.Context) ([]bgp.PeerInfo, error) {
	<-ctx.Done()
	return nil, &ErrRemoteService{Message: ctx.Err().Error()}
}

func TestRoutingClient_ARefusalPastTheDeadlineIsUnreachable(t *testing.T) {
	configured := &fakeBGP{err: &gateway.ErrServiceNotActive{Service: gateway.ServiceTransit}}
	backend := &RoutingClient{
		routing: overtakenBGP{}, routingSocket: "routing.sock", configuration: configured,
		callTimeout: 20 * time.Millisecond, configTimeout: time.Second,
	}
	var unreachable *ErrServiceUnreachable
	if _, err := backend.BGPPeers(testContext(t)); !errors.As(err, &unreachable) || unreachable.Socket != "routing.sock" {
		t.Errorf("%v, want the routing child unreachable", err)
	}
	if configured.calls != 1 {
		t.Errorf("the supervisor was asked %d times, want once", configured.calls)
	}

	backend.routing, backend.callTimeout = &fakeBGP{err: &ErrRemoteService{Message: "no such peer"}}, time.Minute
	if _, err := backend.BGPPeers(testContext(t)); err == nil || errors.As(err, &unreachable) {
		t.Errorf("a refusal in time: %v, want it unchanged", err)
	}
}

func TestRoutingClient_AnEarlierCallerDeadlineEndsTheCall(t *testing.T) {
	stalled := serveBGP(t, stalledBGP{}, selfPolicy())
	backend := NewRoutingClient(stalled, stalled)
	backend.callTimeout, backend.configTimeout = time.Hour, time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	for call, err := range everyBGPCall(ctx, backend) {
		if err == nil {
			t.Errorf("%s: a stalled child answered", call)
		}
	}
}

// longBGP answers with lists that no single gRPC message can hold.
type longBGP struct {
	fakeBGP
	peers []bgp.PeerInfo
	paths []bgp.Path
}

func (l *longBGP) BGPPeers(context.Context) ([]bgp.PeerInfo, error) { return l.peers, nil }
func (l *longBGP) BGPPrefixes(context.Context) ([]bgp.Path, error)  { return l.paths, nil }

func TestBGP_ListsLongerThanAMessageArriveWhole(t *testing.T) {
	const receiveLimit = 4 << 20
	long := &longBGP{}
	for i := range 20000 {
		addr := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		long.peers = append(long.peers, bgp.PeerInfo{Address: addr, ASN: uint32(i), State: bgp.PeerStateEstablished})
		long.paths = append(long.paths, bgp.Path{Family: bgp.AFamilyIPv4Unicast, Prefix: netip.PrefixFrom(addr, 32), NextHop: testNextHop})
	}
	for name, list := range map[string]any{"peers": long.peers, "prefixes": long.paths} {
		if raw, err := json.Marshal(list); err != nil || len(raw) <= receiveLimit {
			t.Fatalf("%s: %d bytes, %v: the list has to exceed the receive limit", name, len(raw), err)
		}
	}
	client := serveBGP(t, long, selfPolicy())
	// The race detector takes seconds to encode the lists on a busy host.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if got, err := client.BGPPeers(ctx); err != nil || !reflect.DeepEqual(got, long.peers) {
		t.Errorf("BGPPeers = %d peers, %v, want %d", len(got), err, len(long.peers))
	}
	if got, err := client.BGPPrefixes(ctx); err != nil || !reflect.DeepEqual(got, long.paths) {
		t.Errorf("BGPPrefixes = %d paths, %v, want %d", len(got), err, len(long.paths))
	}
}

// endlessLists sends list parts for as long as its caller takes them.
type endlessLists struct {
	ipcv1.UnimplementedGatewayServicesServiceServer
	ended chan int
}

// floodParts is twice the limit: a client that never ends the stream gets a
// list of that size and no error, instead of filling the memory.
const floodParts = 2 * maxListBytes / listPartBytes

// flood sends until the stream fails and reports how many parts went out.
func (e *endlessLists) flood(send func(part []byte) error) error {
	part := make([]byte, listPartBytes)
	for sent := range floodParts {
		if err := send(part); err != nil {
			e.ended <- sent
			return err
		}
	}
	e.ended <- floodParts
	return nil
}

func (e *endlessLists) BGPPeers(_ *ipcv1.BGPPeersRequest, stream grpc.ServerStreamingServer[ipcv1.BGPPeersResponse]) error {
	return e.flood(func(part []byte) error { return stream.Send(&ipcv1.BGPPeersResponse{PeersJson: part}) })
}

func (e *endlessLists) BGPPrefixes(_ *ipcv1.BGPPrefixesRequest, stream grpc.ServerStreamingServer[ipcv1.BGPPrefixesResponse]) error {
	return e.flood(func(part []byte) error { return stream.Send(&ipcv1.BGPPrefixesResponse{PathsJson: part}) })
}

func TestBGP_AnOversizedListEndsWithALimitError(t *testing.T) {
	endless := &endlessLists{ended: make(chan int, 1)}
	srv := newServer(nil, selfPolicy())
	ipcv1.RegisterGatewayServicesServiceServer(srv.grpc, endless)
	// The supervisor would call BGP not configured: a child that answered
	// too much is not one that did not answer, so it is not asked.
	supervisor := &fakeBGP{err: &gateway.ErrBGPNotConfigured{}}
	backend := NewRoutingClient(serveOn(t, srv), serveBGP(t, supervisor, selfPolicy()))
	// The limit ends the call, not a deadline: a slow machine needs longer
	// than the default, and than testContext, to stream the whole limit. The
	// deadline of each call is still well below the time limit of the
	// package, so a stalled stream fails here, at its list.
	backend.callTimeout = 5 * time.Minute

	for name, list := range map[string]func(context.Context) error{
		"peers":    func(ctx context.Context) error { _, err := backend.BGPPeers(ctx); return err },
		"prefixes": func(ctx context.Context) error { _, err := backend.BGPPrefixes(ctx); return err },
	} {
		var tooLarge *ErrListTooLarge
		if err := list(t.Context()); !errors.As(err, &tooLarge) || tooLarge.Limit != maxListBytes {
			t.Errorf("%s: %v, want *ErrListTooLarge", name, err)
		}
		select {
		case sent := <-endless.ended:
			if sent < maxListBytes/listPartBytes {
				t.Errorf("%s: ended after %d parts, below the limit", name, sent)
			}
			if sent == floodParts {
				t.Errorf("%s: the client took all %d parts", name, sent)
			}
		case <-time.After(time.Minute):
			t.Fatalf("%s: the stream was left open", name)
		}
	}
	if supervisor.calls != 0 {
		t.Errorf("the supervisor was asked %d times", supervisor.calls)
	}
}

// denseLists answers both lists with body.
type denseLists struct {
	ipcv1.UnimplementedGatewayServicesServiceServer
	body []byte
}

func (d *denseLists) BGPPeers(_ *ipcv1.BGPPeersRequest, stream grpc.ServerStreamingServer[ipcv1.BGPPeersResponse]) error {
	return sendList(d.body, nil, func(part []byte, _ *ipcv1.ServiceRefusal) error {
		return stream.Send(&ipcv1.BGPPeersResponse{PeersJson: part})
	})
}

func (d *denseLists) BGPPrefixes(_ *ipcv1.BGPPrefixesRequest, stream grpc.ServerStreamingServer[ipcv1.BGPPrefixesResponse]) error {
	return sendList(d.body, nil, func(part []byte, _ *ipcv1.ServiceRefusal) error {
		return stream.Send(&ipcv1.BGPPrefixesResponse{PathsJson: part})
	})
}

// denseList is a JSON list of n empty entries.
func denseList(n int) []byte {
	return []byte("[" + strings.TrimSuffix(strings.Repeat("{},", n), ",") + "]")
}

func TestBGP_AListOfTooManyEntriesEndsWithALimitError(t *testing.T) {
	over := denseList(maxListEntries + 1)
	if len(over) >= maxListBytes {
		t.Fatalf("%d bytes: the list has to stay under the byte limit", len(over))
	}
	srv := newServer(nil, selfPolicy())
	ipcv1.RegisterGatewayServicesServiceServer(srv.grpc, &denseLists{body: over})
	client := serveOn(t, srv)
	_, peers := client.BGPPeers(testContext(t))
	_, prefixes := client.BGPPrefixes(testContext(t))
	for name, err := range map[string]error{"peers": peers, "prefixes": prefixes} {
		var tooLarge *ErrListTooLarge
		if !errors.As(err, &tooLarge) || *tooLarge != (ErrListTooLarge{Limit: maxListEntries, Entries: true}) {
			t.Errorf("%s: %v, want *ErrListTooLarge for %d entries", name, err, maxListEntries)
		}
	}

	if got, err := decodeList[bgp.PeerInfo](denseList(maxListEntries), nil, "BGP peers"); err != nil || len(got) != maxListEntries {
		t.Errorf("a list at the limit = %d entries, %v", len(got), err)
	}
}

// The entry limit takes away no list the routing process can write: the byte
// limit ends such a list first.
func TestBGP_TheEntryLimitIsAboveEveryRealList(t *testing.T) {
	for name, entry := range map[string]any{"peer": bgp.PeerInfo{}, "prefix": bgp.Path{}} {
		raw, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw)*maxListEntries < maxListBytes {
			t.Errorf("%s: an empty one takes %d bytes, so %d of them fit in %d bytes", name, len(raw), maxListEntries, maxListBytes)
		}
	}
}

// decodeList reads what json.Unmarshal reads and refuses what it refuses.
func TestDecodeList_MatchesAWholeDecode(t *testing.T) {
	for _, body := range []string{
		`null`, `[]`, ` [ {"ASN": 1} , {"ASN": 2} ] `,
		``, `{}`, `7`, `[`, `[{}`, `[{},`, `[{},]`, `[{} {}]`, `[{"ASN":"x"}]`, `[]]`, `[] []`, `null null`, `[{}]x`,
	} {
		var want []bgp.PeerInfo
		wantErr := json.Unmarshal([]byte(body), &want)
		got, err := decodeList[bgp.PeerInfo]([]byte(body), nil, "BGP peers")
		if wantErr == nil {
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("%q = %#v, %v, want %#v", body, got, err, want)
			}
			continue
		}
		var document *ErrDocument
		if !errors.As(err, &document) || document.Document != "BGP peers" || got != nil {
			t.Errorf("%q = %#v, %v, want *ErrDocument", body, got, err)
		}
	}
}

func TestBGP_TheReservedPrefixRefusalCrossesTheSocket(t *testing.T) {
	want := &gateway.ErrBGPPrefixReserved{Prefix: testPrefix.String(), Anycast: "198.51.100.7/32"}
	client := serveBGP(t, &fakeBGP{err: want}, selfPolicy())
	for name, err := range everyBGPCall(testContext(t), client) {
		var reserved *gateway.ErrBGPPrefixReserved
		if !errors.As(err, &reserved) || *reserved != *want {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
	}
}

// TestConfigurationServer_AnswersOnlyTheConfiguration calls every method of
// every service under a uid the policy admits as the supervisor.
func TestConfigurationServer_AnswersOnlyTheConfiguration(t *testing.T) {
	fake := &fakeBGP{err: &gateway.ErrBGPNotConfigured{}}
	routing := peercred.PidfdIdentity{Dev: 7, Ino: 9}
	client := serveOn(t, NewConfigurationServer(fake, func() peercred.PidfdIdentity { return routing }, selfPolicy()))
	ctx := testContext(t)

	if got, err := client.RoutingProcess(ctx); err != nil || got != routing {
		t.Errorf("RoutingProcess = %+v, %v, want %+v", got, err, routing)
	}
	for method := range methodAdmissions {
		if method == ipcv1.GatewayServicesService_BGPStatus_FullMethodName ||
			method == ipcv1.GatewayServicesService_RoutingProcess_FullMethodName {
			continue
		}
		// An empty message decodes as any request, and a stream's refusal
		// arrives the same way as a unary call's.
		err := client.conn.Invoke(ctx, method, &ipcv1.StatusRequest{}, &ipcv1.StatusRequest{})
		if status.Code(err) != codes.Unimplemented {
			t.Errorf("%s: %v, want Unimplemented", method, err)
		}
	}
	if fake.calls != 0 {
		t.Errorf("the gateway was called %d times", fake.calls)
	}

	var notConfigured *gateway.ErrBGPNotConfigured
	if _, err := client.BGPStatus(ctx); !errors.As(err, &notConfigured) {
		t.Errorf("BGPStatus: %v, want *gateway.ErrBGPNotConfigured", err)
	}
}

// asSupervisor reports the capability only the supervisor keeps, which this
// test's process may lack.
func asSupervisor(int32) (uint64, error) { return 1 << unix.CAP_SETPCAP, nil }

// dialAsSupervisor is DialSupervised for a listener asSupervisor vouches for.
func dialAsSupervisor(t *testing.T, path string) *Client {
	t.Helper()
	client, err := dialSupervised(path, asSupervisor)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// relativeTo names path from this process's working directory.
func relativeTo(t *testing.T, path string) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relative, err := filepath.Rel(wd, path)
	if err != nil {
		t.Fatal(err)
	}
	return relative
}

// A relative name says nothing about which gateway bound it, so the client
// refuses such a listener even when it was given the same name itself. It
// reaches a listener that bound the absolute path by a relative one.
func TestDialSupervised_ComparesAbsolutePathsOnly(t *testing.T) {
	requirePidfs(t)
	dir, own, _ := startGateway(t)
	absolute := filepath.Join(dir, SupervisorSocket)
	if got, err := dialAsSupervisor(t, relativeTo(t, absolute)).RoutingProcess(testContext(t)); err != nil || got != own.identity {
		t.Errorf("RoutingProcess = %+v, %v, want the gateway's own", got, err)
	}

	path := relativeTo(t, filepath.Join(gatewayDir(t), SupervisorSocket))
	srv := NewConfigurationServer(&fakeBGP{}, func() peercred.PidfdIdentity { return own.identity }, selfPolicy())
	if err := srv.Listen(path, 0o600, -1); err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve() }()
	defer func() {
		srv.Stop()
		if err := <-served; err != nil {
			t.Errorf("Serve: %v", err)
		}
	}()
	if got, err := dialAsSupervisor(t, path).RoutingProcess(testContext(t)); err == nil || !strings.Contains(err.Error(), "not absolute") {
		t.Errorf("RoutingProcess = %+v, %v, want the relative listener refused", got, err)
	}
	var untrusted *ErrSocketUntrusted
	if _, err := dialSupervisor(testContext(t), path, asSupervisor); !errors.As(err, &untrusted) {
		t.Errorf("%v, want *ErrSocketUntrusted", err)
	}
}

func TestSocketPath_LongerThanASocketAddressIsRefused(t *testing.T) {
	dir := gatewayDir(t)
	fits := filepath.Join(dir, strings.Repeat("s", maxSocketPath-len(dir)-1))
	srv := NewConfigurationServer(&fakeBGP{}, func() peercred.PidfdIdentity { return peercred.PidfdIdentity{} }, selfPolicy())
	if err := srv.Listen(fits, 0o600, -1); err != nil {
		t.Fatalf("Listen on a path of %d bytes: %v", len(fits), err)
	}
	if err := srv.listener.Close(); err != nil {
		t.Fatal(err)
	}

	long := fits + "s"
	var tooLong *ErrSocketPathTooLong
	if err := srv.Listen(long, 0o600, -1); !errors.As(err, &tooLong) || tooLong.Path != long {
		t.Errorf("Listen: %v, want *ErrSocketPathTooLong for the path", err)
	}
	tooLong = nil
	if _, err := DialSupervised(long); !errors.As(err, &tooLong) || tooLong.Path != long || !strings.Contains(err.Error(), long) {
		t.Errorf("DialSupervised: %v, want *ErrSocketPathTooLong for the path", err)
	}
	if _, err := DialSupervised(""); !errors.Is(err, ErrEmptySocketPath) {
		t.Errorf("DialSupervised without a path: %v", err)
	}
}

func TestDialSupervised_ReachesOnlyAProcessWithTheSupervisorsCapability(t *testing.T) {
	requirePidfs(t)
	path := serveBGP(t, &fakeBGP{}, selfPolicy()).path
	if got, err := dialAsSupervisor(t, path).BGPStatus(testContext(t)); err != nil || got != testStatus {
		t.Errorf("BGPStatus = %+v, %v", got, err)
	}

	// A kernel process keeps the network capabilities at most.
	kernelProcess := func(int32) (uint64, error) {
		return 1<<unix.CAP_NET_ADMIN | 1<<unix.CAP_NET_RAW | 1<<unix.CAP_NET_BIND_SERVICE, nil
	}
	var untrusted *ErrSocketUntrusted
	if _, err := dialSupervisor(testContext(t), path, kernelProcess); !errors.As(err, &untrusted) {
		t.Errorf("a kernel process: %v, want *ErrSocketUntrusted", err)
	}
	unreadable := func(int32) (uint64, error) { return 0, unix.ESRCH }
	if _, err := dialSupervisor(testContext(t), path, unreadable); !errors.Is(err, unix.ESRCH) {
		t.Errorf("a listener whose capabilities cannot be read: %v", err)
	}

	// DialSupervised reads the listener's real capabilities: this process's.
	self, err := effectiveCapabilities(int32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	client, err := DialSupervised(path)
	if err != nil {
		t.Fatalf("DialSupervised: %v", err)
	}
	defer client.Close()
	_, err = client.BGPStatus(testContext(t))
	if holds := self&(1<<unix.CAP_SETPCAP) != 0; holds != (err == nil) {
		t.Errorf("this process holds CAP_SETPCAP: %t, BGPStatus: %v", holds, err)
	}
}

func TestDialSupervised_RefusesAListenerThatExited(t *testing.T) {
	requirePidfs(t)
	path := filepath.Join(gatewayDir(t), SupervisorSocket)
	listener := startRoutingHelper(t, path)
	exits := func(pid int32) (uint64, error) {
		if int(pid) != listener.pid {
			t.Errorf("capabilities of process %d were read, want the listener %d", pid, listener.pid)
		}
		listener.kill()
		return asSupervisor(pid)
	}
	var untrusted *ErrSocketUntrusted
	if _, err := dialSupervisor(testContext(t), path, exits); !errors.As(err, &untrusted) || untrusted.Reason != "its listener has exited" {
		t.Errorf("%v, want the exited listener refused", err)
	}
}

// gatewayDir is a gateway's runtime directory. A socket path holds 107 bytes,
// which t.TempDir under a long TMPDIR exceeds.
func gatewayDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "gwrt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// startGateway runs a routing process and a supervisor that names it, on the
// sockets of a runtime directory of their own. stop ends the supervisor.
func startGateway(t *testing.T) (dir string, routing routingHelper, stop func()) {
	t.Helper()
	dir = gatewayDir(t)
	routing = startRoutingHelper(t, filepath.Join(dir, "routing.sock"))
	srv := NewConfigurationServer(&fakeBGP{}, func() peercred.PidfdIdentity { return routing.identity }, selfPolicy())
	if err := srv.Listen(filepath.Join(dir, SupervisorSocket), 0o600, -1); err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve() }()
	stop = sync.OnceFunc(func() {
		srv.Stop()
		if err := <-served; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	t.Cleanup(stop)
	return dir, routing, stop
}

// Two gateways run under one account. Once both sockets of the first are
// replaced with the second's, the supervisor and the routing process that
// answer there match each other, and neither is the first gateway's.
func TestDialSupervised_RefusesTheSocketsOfAnotherGateway(t *testing.T) {
	requirePidfs(t)
	dir, own, stop := startGateway(t)
	otherDir, other, _ := startGateway(t)
	supervisorPath, routingPath := filepath.Join(dir, SupervisorSocket), filepath.Join(dir, "routing.sock")
	supervisor := dialAsSupervisor(t, supervisorPath)
	if got, err := supervisor.RoutingProcess(testContext(t)); err != nil || got != own.identity {
		t.Fatalf("RoutingProcess = %+v, %v, want the gateway's own", got, err)
	}

	stop()
	for _, name := range []string{SupervisorSocket, "routing.sock"} {
		if err := os.Rename(filepath.Join(otherDir, name), filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}

	// Without the check on the supervisor, the pair is accepted.
	unchecked, err := Dial(supervisorPath)
	if err != nil {
		t.Fatal(err)
	}
	defer unchecked.Close()
	if got, err := unchecked.RoutingProcess(testContext(t)); err != nil || got != other.identity {
		t.Fatalf("RoutingProcess = %+v, %v, want the other gateway's", got, err)
	}
	conn, _, err := dialVerified(testContext(t), routingPath, unchecked)
	if err != nil {
		t.Fatalf("the replaced sockets do not match each other: %v", err)
	}
	_ = conn.Close()

	var untrusted *ErrSocketUntrusted
	if _, err := dialSupervisor(testContext(t), supervisorPath, asSupervisor); !errors.As(err, &untrusted) || !strings.Contains(untrusted.Reason, otherDir) {
		t.Errorf("%v, want the other gateway's supervisor refused", err)
	}
	if got, err := supervisor.RoutingProcess(testContext(t)); err == nil {
		t.Errorf("the client of the first gateway reached another: %+v", got)
	}
	if conn, _, err := dialVerified(testContext(t), routingPath, supervisor); err == nil {
		_ = conn.Close()
		t.Error("the other gateway's routing process was accepted")
	}
}

func TestDialOwned_RefusesASocketAnotherAccountCouldReplace(t *testing.T) {
	path := serveBGP(t, &fakeBGP{}, selfPolicy()).path

	link := filepath.Join(t.TempDir(), "routing.sock")
	if err := os.Symlink(path, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	var untrusted *ErrSocketUntrusted
	if _, _, err := dialOwned(testContext(t), link); !errors.As(err, &untrusted) {
		t.Errorf("a link to the socket: %v, want *ErrSocketUntrusted", err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o777); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if _, _, err := dialOwned(testContext(t), path); !errors.As(err, &untrusted) {
		t.Errorf("a directory anyone may write: %v, want *ErrSocketUntrusted", err)
	}
	if _, _, err := dialOwned(testContext(t), path+".absent"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an absent socket: %v", err)
	}
}

// serveSupervisor serves a supervisor's own socket that names what routing
// returns as the routing process.
func serveSupervisor(t *testing.T, routing func() peercred.PidfdIdentity) *Client {
	t.Helper()
	return serveOn(t, NewConfigurationServer(&fakeBGP{}, routing, selfPolicy()))
}

// A kernel process runs under the supervisor's user ID, as this test's server
// runs under the user ID that owns the directory. It is refused even when the
// supervisor names it.
func TestDialRouting_RefusesAnotherProcessOfTheSupervisorsUID(t *testing.T) {
	requirePidfs(t)
	pidfd, self := pidfdOf(t, os.Getpid())
	defer pidfd.Close()
	supervisor := serveSupervisor(t, func() peercred.PidfdIdentity { return self })
	fake := &fakeBGP{}
	path := serveBGP(t, fake, selfPolicy()).path
	client, err := DialRouting(path, supervisor)
	if err != nil {
		t.Fatalf("DialRouting: %v", err)
	}
	defer client.Close()
	for name, err := range everyBGPCall(testContext(t), client) {
		var unreachable *ErrServiceUnreachable
		if !errors.As(err, &unreachable) {
			t.Errorf("%s: %v, want the routing process unreachable", name, err)
		}
	}
	if fake.calls != 0 {
		t.Errorf("the impostor was called %d times", fake.calls)
	}

	var untrusted *ErrSocketUntrusted
	if _, err := dialRouting(testContext(t), path, supervisor); !errors.As(err, &untrusted) {
		t.Errorf("%v, want *ErrSocketUntrusted", err)
	}
	if _, err := dialRouting(testContext(t), path+".absent", supervisor); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an absent socket: %v", err)
	}
}

// routingHelperEnv makes the test binary a routing process: it serves the BGP
// calls on the socket the variable names until it is killed.
const routingHelperEnv = "GATEWAY_IPC_ROUTING_HELPER_SOCKET"

// TestRoutingHelperProcess is not a test: it is the helper process.
func TestRoutingHelperProcess(t *testing.T) {
	path := os.Getenv(routingHelperEnv)
	if path == "" {
		t.Skip("helper process only")
	}
	// The status names the process that answers.
	srv := NewServer(&fakeNode{state: gateway.GatewayStateRunning}, selfPolicy())
	srv.SetServices(Services{BGP: &pidBGP{}})
	if err := srv.Listen(path, 0o600, -1); err != nil {
		os.Exit(2)
	}
	_ = srv.Serve()
	os.Exit(3)
}

// pidBGP reports its process ID as the speaker's AS number.
type pidBGP struct{ fakeBGP }

func (pidBGP) BGPStatus(context.Context) (bgp.SpeakerStatus, error) {
	return bgp.SpeakerStatus{ASN: uint32(os.Getpid())}, nil
}

// routingHelper is a running routing process of this test's account.
type routingHelper struct {
	pid      int
	identity peercred.PidfdIdentity
	kill     func()
}

// startRoutingHelper runs a routing process that serves path.
func startRoutingHelper(t *testing.T, path string) routingHelper {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run", "^TestRoutingHelperProcess$")
	cmd.Env = append(os.Environ(), routingHelperEnv+"="+path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	kill := sync.OnceFunc(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	t.Cleanup(kill)
	pidfd, identity := pidfdOf(t, cmd.Process.Pid)
	_ = pidfd.Close()

	client, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for ctx := testContext(t); ; time.Sleep(10 * time.Millisecond) {
		if got, err := client.BGPStatus(ctx); err == nil && got.ASN == uint32(cmd.Process.Pid) {
			return routingHelper{pid: cmd.Process.Pid, identity: identity, kill: kill}
		} else if ctx.Err() != nil {
			t.Fatalf("the routing process did not serve: %v, %v", got, err)
		}
	}
}

// Two routing processes of one account listen, each on a socket the
// supervisor's account owns. Only the one the supervisor names is called, and
// after a restart only its successor.
func TestDialRouting_AcceptsOnlyTheProcessTheSupervisorRuns(t *testing.T) {
	requirePidfs(t)
	path := filepath.Join(gatewayDir(t), "routing.sock")
	verified := startRoutingHelper(t, path)
	otherPath := filepath.Join(gatewayDir(t), "routing.sock")
	other := startRoutingHelper(t, otherPath)

	var routing atomic.Pointer[peercred.PidfdIdentity]
	routing.Store(&verified.identity)
	supervisor := serveSupervisor(t, func() peercred.PidfdIdentity { return *routing.Load() })

	// The helpers share this test's user ID, which owns the sockets, so
	// DialRouting refuses both; its reason says which check did.
	refusal := func(path string) string {
		t.Helper()
		var untrusted *ErrSocketUntrusted
		if _, err := dialRouting(testContext(t), path, supervisor); !errors.As(err, &untrusted) {
			t.Fatalf("%v, want *ErrSocketUntrusted", err)
		}
		return untrusted.Reason
	}
	const notTheProcess = "a process listens on it that is not the routing process the supervisor runs"
	if got := refusal(otherPath); got != notTheProcess {
		t.Errorf("another routing process: %s", got)
	}
	if got := refusal(path); got == notTheProcess {
		t.Errorf("the verified routing process: %s", got)
	}

	client, err := dial(path, grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		conn, _, err := dialVerified(ctx, path, supervisor)
		return conn, err
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if got, err := client.BGPStatus(testContext(t)); err != nil || got.ASN != uint32(verified.pid) {
		t.Fatalf("BGPStatus = %+v, %v, want the verified process %d", got, err, verified.pid)
	}

	verified.kill()
	restarted := startRoutingHelper(t, path)
	if _, _, err := dialVerified(testContext(t), path, supervisor); err == nil {
		t.Error("a process the supervisor does not name yet was accepted")
	}
	routing.Store(&restarted.identity)
	for ctx := testContext(t); ; time.Sleep(10 * time.Millisecond) {
		got, err := client.BGPStatus(ctx)
		if err == nil {
			if got.ASN != uint32(restarted.pid) {
				t.Errorf("process %d answered, want the restarted process %d", got.ASN, restarted.pid)
			}
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("the restarted process was never reached: %v", err)
		}
	}

	routing.Store(&peercred.PidfdIdentity{})
	var untrusted *ErrSocketUntrusted
	for _, path := range []string{path, otherPath} {
		if _, _, err := dialVerified(testContext(t), path, supervisor); !errors.As(err, &untrusted) {
			t.Errorf("no routing process runs: %v, want *ErrSocketUntrusted", err)
		}
	}
	other.kill()
	if _, _, err := dialVerified(testContext(t), path, closedClient(t)); err == nil {
		t.Error("a listener was accepted without the supervisor's answer")
	}
}

func TestRoutingListener_IsTheServiceAccounts(t *testing.T) {
	const supervisor, parser = 0, 990
	if err := routingListener("routing.sock", supervisor, parser); err != nil {
		t.Errorf("the routing process the supervisor verified: %v", err)
	}
	var untrusted *ErrSocketUntrusted
	if err := routingListener("routing.sock", supervisor, supervisor); !errors.As(err, &untrusted) {
		t.Errorf("a kernel process: %v, want *ErrSocketUntrusted", err)
	}
}

func TestOwnedSocket_RefusesASiblingsSocket(t *testing.T) {
	const supervisor, parser = 0, 990
	runtimeDir := unix.Stat_t{Mode: unix.S_IFDIR | unix.S_ISVTX | unix.S_ISGID | 0o770, Uid: supervisor}
	if err := ownedSocket("routing.sock", runtimeDir, unix.Stat_t{Mode: unix.S_IFSOCK | 0o660, Uid: supervisor}); err != nil {
		t.Errorf("the supervisor's socket: %v", err)
	}
	var untrusted *ErrSocketUntrusted
	if err := ownedSocket("routing.sock", runtimeDir, unix.Stat_t{Mode: unix.S_IFSOCK | 0o660, Uid: parser}); !errors.As(err, &untrusted) {
		t.Errorf("a socket of the parsers' account: %v, want *ErrSocketUntrusted", err)
	}
}
