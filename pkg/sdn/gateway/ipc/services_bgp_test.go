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
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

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
	for i := range 60000 {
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
	if got, err := client.BGPPeers(testContext(t)); err != nil || !reflect.DeepEqual(got, long.peers) {
		t.Errorf("BGPPeers = %d peers, %v, want %d", len(got), err, len(long.peers))
	}
	if got, err := client.BGPPrefixes(testContext(t)); err != nil || !reflect.DeepEqual(got, long.paths) {
		t.Errorf("BGPPrefixes = %d paths, %v, want %d", len(got), err, len(long.paths))
	}
}

// endlessLists sends list parts for as long as its caller takes them.
type endlessLists struct {
	ipcv1.UnimplementedGatewayServicesServiceServer
	ended chan int
}

// flood sends until the stream fails and reports how many parts went out.
func (e *endlessLists) flood(send func(part []byte) error) error {
	part := make([]byte, listPartBytes)
	for sent := 0; ; sent++ {
		if err := send(part); err != nil {
			e.ended <- sent
			return err
		}
	}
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

	for name, list := range map[string]func(context.Context) error{
		"peers":    func(ctx context.Context) error { _, err := backend.BGPPeers(ctx); return err },
		"prefixes": func(ctx context.Context) error { _, err := backend.BGPPrefixes(ctx); return err },
	} {
		var tooLarge *ErrListTooLarge
		if err := list(testContext(t)); !errors.As(err, &tooLarge) || tooLarge.Limit != maxListBytes {
			t.Errorf("%s: %v, want *ErrListTooLarge", name, err)
		}
		select {
		case sent := <-endless.ended:
			if sent < maxListBytes/listPartBytes {
				t.Errorf("%s: ended after %d parts, below the limit", name, sent)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the stream was left open", name)
		}
	}
	if supervisor.calls != 0 {
		t.Errorf("the supervisor was asked %d times", supervisor.calls)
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

// TestConfigurationServer_AnswersOnlyBGPStatus calls every method of every
// service under a uid the policy admits as the supervisor.
func TestConfigurationServer_AnswersOnlyBGPStatus(t *testing.T) {
	fake := &fakeBGP{err: &gateway.ErrBGPNotConfigured{}}
	client := serveOn(t, NewConfigurationServer(fake, selfPolicy()))
	ctx := testContext(t)

	for method := range methodAdmissions {
		if method == ipcv1.GatewayServicesService_BGPStatus_FullMethodName {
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

func TestDialSupervised_ReachesASocketOfTheDirectorysOwner(t *testing.T) {
	path := serveBGP(t, &fakeBGP{}, selfPolicy()).path
	client, err := DialSupervised(path)
	if err != nil {
		t.Fatalf("DialSupervised: %v", err)
	}
	defer client.Close()
	if got, err := client.BGPStatus(testContext(t)); err != nil || got != testStatus {
		t.Errorf("BGPStatus = %+v, %v", got, err)
	}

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

// A kernel process runs under the supervisor's user ID, as this test's server
// runs under the user ID that owns the directory.
func TestDialRouting_RefusesAnotherProcessOfTheSupervisorsUID(t *testing.T) {
	fake := &fakeBGP{}
	path := serveBGP(t, fake, selfPolicy()).path
	client, err := DialRouting(path)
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
	if _, err := dialRouting(testContext(t), path); !errors.As(err, &untrusted) {
		t.Errorf("%v, want *ErrSocketUntrusted", err)
	}
	if _, err := dialRouting(testContext(t), path+".absent"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an absent socket: %v", err)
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
