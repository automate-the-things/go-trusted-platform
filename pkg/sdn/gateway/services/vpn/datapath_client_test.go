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

package vpn

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
)

// hostPeers reaches a PlaneHost in-process, the way the IPC client reaches
// the datapath child's; err stands for an RPC that never got an answer.
type hostPeers struct {
	host *PlaneHost
	err  error
}

func (p *hostPeers) InstallVPNPeer(ctx context.Context, req *ipcv1.InstallVPNPeerRequest) (*ipcv1.InstallVPNPeerResponse, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.host.InstallVPNPeer(ctx, req), nil
}

func (p *hostPeers) RemoveVPNPeer(ctx context.Context, req *ipcv1.RemoveVPNPeerRequest) (*ipcv1.RemoveVPNPeerResponse, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.host.RemoveVPNPeer(ctx, req), nil
}

func (p *hostPeers) ReconcileVPNPeers(ctx context.Context, req *ipcv1.ReconcileVPNPeersRequest) (*ipcv1.ReconcileVPNPeersResponse, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.host.ReconcileVPNPeers(ctx, req), nil
}

func (p *hostPeers) RenewVPNPeer(ctx context.Context, req *ipcv1.RenewVPNPeerRequest) (*ipcv1.RenewVPNPeerResponse, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.host.RenewVPNPeer(ctx, req), nil
}

// refusingPeers answers every RPC with refusal.
type refusingPeers struct{ refusal *ipcv1.VPNPeerRefusal }

func (p *refusingPeers) InstallVPNPeer(context.Context, *ipcv1.InstallVPNPeerRequest) (*ipcv1.InstallVPNPeerResponse, error) {
	return &ipcv1.InstallVPNPeerResponse{Refusal: p.refusal}, nil
}

func (p *refusingPeers) RemoveVPNPeer(context.Context, *ipcv1.RemoveVPNPeerRequest) (*ipcv1.RemoveVPNPeerResponse, error) {
	return &ipcv1.RemoveVPNPeerResponse{Refusal: p.refusal}, nil
}

func (p *refusingPeers) ReconcileVPNPeers(context.Context, *ipcv1.ReconcileVPNPeersRequest) (*ipcv1.ReconcileVPNPeersResponse, error) {
	return &ipcv1.ReconcileVPNPeersResponse{Refusal: p.refusal}, nil
}

func (p *refusingPeers) RenewVPNPeer(context.Context, *ipcv1.RenewVPNPeerRequest) (*ipcv1.RenewVPNPeerResponse, error) {
	return &ipcv1.RenewVPNPeerResponse{Refusal: p.refusal}, nil
}

func clientLease(id LeaseID) *Lease {
	return &Lease{
		ID:        id,
		DataPlane: DataPlaneMASQUE,
		Address:   netip.MustParsePrefix("100.64.0.7/32"),
		Keys:      PeerKeys{ClientCertificateSHA256: bytesOf(0xab, 32)},
	}
}

// datapathOf is a MASQUE DatapathPlane forwarding to a host of plane.
func datapathOf(t *testing.T, plane *managedFakePlane) *DatapathPlane {
	t.Helper()
	p, err := NewDatapathPlane(DataPlaneMASQUE, &hostPeers{host: hostOf(t, plane)})
	require.NoError(t, err)
	return p
}

func TestDatapathPlane_InstallAndRemoveReachTheChildsPlane(t *testing.T) {
	var log []string
	plane := newManagedFakePlane(DataPlaneMASQUE, &log)
	p := datapathOf(t, plane)
	assert.Equal(t, DataPlaneMASQUE, p.Kind())

	require.NoError(t, p.InstallPeer(context.Background(), clientLease("l1")))
	got := plane.installed["l1"]
	require.NotNil(t, got)
	assert.Equal(t, DataPlaneMASQUE, got.DataPlane)
	assert.Equal(t, netip.MustParsePrefix("100.64.0.7/32"), got.Address)
	assert.Equal(t, bytesOf(0xab, 32), got.Keys.ClientCertificateSHA256)

	require.NoError(t, p.RemovePeer(context.Background(), "l1"))
	assert.Equal(t, []LeaseID{"l1"}, plane.removed)
}

// TestDatapathPlane_ReconcileReachesTheChildsPlane covers the vpn child's
// restart reconcile over the datapath RPC: the child's plane drops every peer
// whose lease the request does not keep.
func TestDatapathPlane_ReconcileReachesTheChildsPlane(t *testing.T) {
	var log []string
	plane := newManagedFakePlane(DataPlaneMASQUE, &log)
	p := datapathOf(t, plane)
	require.NoError(t, p.InstallPeer(context.Background(), clientLease("l1")))
	require.NoError(t, p.InstallPeer(context.Background(), clientLease("l2")))

	require.NoError(t, p.ReconcilePeers(context.Background(), []LeaseID{"l1"}))
	assert.Contains(t, plane.installed, LeaseID("l1"))
	assert.NotContains(t, plane.installed, LeaseID("l2"))
	assert.Equal(t, []LeaseID{"l2"}, plane.removed)

	unreachable, err := NewDatapathPlane(DataPlaneMASQUE, &hostPeers{host: hostOf(t, plane), err: errors.New("socket closed")})
	require.NoError(t, err)
	var unavailable *ErrDataPlaneUnavailable
	require.ErrorAs(t, unreachable.ReconcilePeers(context.Background(), nil), &unavailable)
}

func TestDatapathPlane_RefusesANilLeaseWithoutAnRPC(t *testing.T) {
	p, err := NewDatapathPlane(DataPlaneMASQUE, &hostPeers{err: errors.New("must not be called")})
	require.NoError(t, err)

	var invalid *ErrInvalidRequest
	require.ErrorAs(t, p.InstallPeer(context.Background(), nil), &invalid)
	assert.Equal(t, "lease", invalid.Field)
}

func TestDatapathPlane_UnreachableChildIsUnavailable(t *testing.T) {
	cause := errors.New("connection refused")
	p, err := NewDatapathPlane(DataPlaneMASQUE, &hostPeers{err: cause})
	require.NoError(t, err)

	for name, call := range map[string]func() error{
		"install": func() error { return p.InstallPeer(context.Background(), clientLease("l1")) },
		"remove":  func() error { return p.RemovePeer(context.Background(), "l1") },
	} {
		err := call()
		var unavailable *ErrDataPlaneUnavailable
		require.ErrorAs(t, err, &unavailable, name)
		assert.Equal(t, DataPlaneMASQUE, unavailable.Kind, name)
		assert.ErrorIs(t, err, cause, name)
	}
}

// Every plane error the child sends back is the same typed error here.
func TestDatapathPlane_RebuildsEveryPlaneErrorTyped(t *testing.T) {
	cases := map[string]struct {
		planeErr error
		want     error
	}{
		"invalid request": {
			&ErrInvalidRequest{Field: "address", Reason: "required"},
			&ErrInvalidRequest{Field: "address", Reason: "required"},
		},
		"peer key invalid": {
			&ErrPeerKeyInvalid{Kind: DataPlaneMASQUE, Reason: "no fingerprint"},
			&ErrPeerKeyInvalid{Kind: DataPlaneMASQUE, Reason: "no fingerprint"},
		},
		"peer conflict": {
			&ErrPeerConflict{Kind: DataPlaneMASQUE, LeaseID: "l1", Existing: "l0", Reason: "the address is already bound"},
			&ErrPeerConflict{Kind: DataPlaneMASQUE, LeaseID: "l1", Existing: "l0", Reason: "the address is already bound"},
		},
		"not started": {
			&ErrDataPlaneNotStarted{Kind: DataPlaneMASQUE},
			&ErrDataPlaneNotStarted{Kind: DataPlaneMASQUE},
		},
		"lease not found": {
			&ErrLeaseNotFound{LeaseID: "l1"},
			&ErrLeaseNotFound{LeaseID: "l1"},
		},
		"unavailable": {
			&ErrDataPlaneUnavailable{Kind: DataPlaneMASQUE, Reason: "draining"},
			&ErrDataPlaneUnavailable{Kind: DataPlaneMASQUE, Reason: "draining"},
		},
		"untyped kernel error": {
			errors.New("netlink: operation not permitted"),
			&ErrDataPlaneUnavailable{Kind: DataPlaneMASQUE, Reason: "netlink: operation not permitted"},
		},
	}
	for name, c := range cases {
		var log []string
		plane := newManagedFakePlane(DataPlaneMASQUE, &log)
		plane.installErr = c.planeErr
		plane.removeErr = c.planeErr
		p := datapathOf(t, plane)

		assert.Equal(t, c.want, p.InstallPeer(context.Background(), clientLease("l1")), name)
		assert.Equal(t, c.want, p.RemovePeer(context.Background(), "l1"), name)
	}
}

func TestDatapathPlane_UnknownRefusalClassFailsClosed(t *testing.T) {
	for _, class := range []ipcv1.VPNPeerRefusalClass{
		ipcv1.VPNPeerRefusalClass_VPN_PEER_REFUSAL_CLASS_UNSPECIFIED,
		ipcv1.VPNPeerRefusalClass(99),
	} {
		p, err := NewDatapathPlane(DataPlaneMASQUE, &refusingPeers{refusal: &ipcv1.VPNPeerRefusal{Class: class, Reason: "newer child"}})
		require.NoError(t, err)

		want := &ErrDataPlaneUnavailable{Kind: DataPlaneMASQUE, Reason: "newer child"}
		assert.Equal(t, want, p.InstallPeer(context.Background(), clientLease("l1")), class.String())
		assert.Equal(t, want, p.RemovePeer(context.Background(), "l1"), class.String())
	}
}

func TestNewDatapathPlane_Refusals(t *testing.T) {
	_, err := NewDatapathPlane("ipsec", &refusingPeers{})
	var unavailable *ErrDataPlaneUnavailable
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, DataPlaneKind("ipsec"), unavailable.Kind)

	_, err = NewDatapathPlane(DataPlaneMASQUE, nil)
	var missing *ErrDepsMissing
	require.ErrorAs(t, err, &missing)
	assert.Equal(t, "DatapathPeers", missing.Dep)
}

func TestPeerOf_CarriesTheLease(t *testing.T) {
	lease := clientLease("l1")
	lease.Keys.WireGuardPublicKey = bytesOf(0x01, 32)
	peer := peerOf(DataPlaneMASQUE, lease)
	assert.Equal(t, "l1", peer.GetLeaseId())
	assert.Equal(t, "masque", peer.GetDataPlane())
	assert.Equal(t, "100.64.0.7/32", peer.GetAddress())
	assert.Equal(t, bytesOf(0x01, 32), peer.GetWireguardPublicKey())
	assert.Equal(t, bytesOf(0xab, 32), peer.GetClientCertificateSha256())
}

// A lease without an address goes out without one, for the plane to refuse.
func TestPeerOf_LeavesAnInvalidAddressEmpty(t *testing.T) {
	lease := clientLease("l1")
	lease.Address = netip.Prefix{}
	assert.Empty(t, peerOf(DataPlaneMASQUE, lease).GetAddress())
}

// The lease zones cross the datapath IPC: the hub's forward filter opens
// only a lease's zones, so a peer installed in the child must keep them.
func TestPeerOf_CarriesTheLeaseZonesOverTheWire(t *testing.T) {
	roundTrip := func(t *testing.T, lease *Lease) (*ipcv1.VPNPeer, *Lease) {
		t.Helper()
		b, err := proto.Marshal(peerOf(DataPlaneMASQUE, lease))
		require.NoError(t, err)
		var got ipcv1.VPNPeer
		require.NoError(t, proto.Unmarshal(b, &got))
		back, err := leaseFromPeer(&got)
		require.NoError(t, err)
		return &got, back
	}

	t.Run("zones", func(t *testing.T) {
		lease := clientLease("l1")
		lease.Zones = []string{"management", "services"}
		got, back := roundTrip(t, lease)
		assert.Equal(t, []string{"management", "services"}, got.GetZones())
		assert.Equal(t, []string{"management", "services"}, back.Zones)
	})

	t.Run("no zones", func(t *testing.T) {
		lease := clientLease("l1")
		lease.Zones = nil
		got, back := roundTrip(t, lease)
		assert.Empty(t, got.GetZones())
		assert.Empty(t, back.Zones)
	})
}

// restartablePeers reaches the PlaneHost of a process that restarts: each
// restart is a new host, holding no peer, behind a new connection.
type restartablePeers struct {
	mu       sync.Mutex
	host     *PlaneHost
	number   uint64
	changed  chan struct{}
	waiting  uint64 // the connection the service waits past
	installs int
	failing  map[LeaseID]error
	// onInstall runs before an install reaches the host.
	onInstall func(id LeaseID)
}

func (p *restartablePeers) current() *hostPeers {
	p.mu.Lock()
	defer p.mu.Unlock()
	return &hostPeers{host: p.host}
}

func (p *restartablePeers) InstallVPNPeer(ctx context.Context, req *ipcv1.InstallVPNPeerRequest) (*ipcv1.InstallVPNPeerResponse, error) {
	id := LeaseID(req.GetPeer().GetLeaseId())
	p.mu.Lock()
	p.installs++
	err, hook := p.failing[id], p.onInstall
	p.mu.Unlock()
	if hook != nil {
		hook(id)
	}
	if err != nil {
		return nil, err
	}
	return p.current().InstallVPNPeer(ctx, req)
}

func (p *restartablePeers) RemoveVPNPeer(ctx context.Context, req *ipcv1.RemoveVPNPeerRequest) (*ipcv1.RemoveVPNPeerResponse, error) {
	return p.current().RemoveVPNPeer(ctx, req)
}

func (p *restartablePeers) ReconcileVPNPeers(ctx context.Context, req *ipcv1.ReconcileVPNPeersRequest) (*ipcv1.ReconcileVPNPeersResponse, error) {
	return p.current().ReconcileVPNPeers(ctx, req)
}

func (p *restartablePeers) RenewVPNPeer(ctx context.Context, req *ipcv1.RenewVPNPeerRequest) (*ipcv1.RenewVPNPeerResponse, error) {
	return p.current().RenewVPNPeer(ctx, req)
}

func (p *restartablePeers) WaitPeerConnection(ctx context.Context, after uint64) (uint64, error) {
	for {
		p.mu.Lock()
		number, changed := p.number, p.changed
		if number <= after {
			p.waiting = after
		}
		p.mu.Unlock()
		if number > after {
			return number, nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

func (p *restartablePeers) fail(id LeaseID, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failing[id] = err
}

func (p *restartablePeers) installCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.installs
}

// restartHarness is a service whose plane lives in a process that restarts.
type restartHarness struct {
	*harness
	peers *restartablePeers
	plane *managedFakePlane // the plane of the running process
}

func newRestartHarness(t *testing.T) *restartHarness {
	t.Helper()
	r := &restartHarness{peers: &restartablePeers{
		number: firstPeerConnection, changed: make(chan struct{}), failing: map[LeaseID]error{},
	}}
	r.plane = newManagedFakePlane(DataPlaneMASQUE, new([]string))
	r.peers.host = hostOf(t, r.plane)
	dp, err := NewDatapathPlane(DataPlaneMASQUE, r.peers)
	require.NoError(t, err)
	r.harness = newHarnessWith(t, testConfig(), func(d *Deps) { d.DataPlanes[DataPlaneMASQUE] = dp })
	r.peers.host.now = r.clock.Now
	return r
}

// restartProcess replaces the process holding the plane and its connection.
func (r *restartHarness) restartProcess(t *testing.T) {
	t.Helper()
	r.plane = newManagedFakePlane(DataPlaneMASQUE, new([]string))
	host := hostOf(t, r.plane)
	host.now = r.clock.Now
	r.peers.mu.Lock()
	defer r.peers.mu.Unlock()
	r.peers.host = host
	r.peers.number++
	close(r.peers.changed)
	r.peers.changed = make(chan struct{})
}

// settle waits until the service has handled the current connection: it then
// waits for the next one.
func (r *restartHarness) settle(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool {
		r.peers.mu.Lock()
		defer r.peers.mu.Unlock()
		return r.peers.waiting == r.peers.number
	}, 5*time.Second, time.Millisecond)
}

// admitted stores a lease of device that ends after ttl, with its address
// allocated and its peer installed, as Admit leaves it.
func (r *restartHarness) admitted(t *testing.T, id LeaseID, device, address string, ttl time.Duration) *Lease {
	t.Helper()
	ctx := context.Background()
	lease := &Lease{
		ID: id, DeviceID: device, TenantID: "tenant-a", DataPlane: DataPlaneMASQUE,
		Address: netip.MustParsePrefix(address), Zones: []string{"management"},
		Keys:      PeerKeys{ClientCertificateSHA256: bytesOf(0xab, 32)},
		ExpiresAt: r.clock.Now().Add(ttl),
	}
	r.ipam.mu.Lock()
	r.ipam.allocated[lease.Address.Addr()] = device
	r.ipam.mu.Unlock()
	require.NoError(t, r.svc.deps.DataPlanes[DataPlaneMASQUE].InstallPeer(ctx, lease))
	require.NoError(t, r.store.Put(ctx, lease))
	return lease
}

func TestDatapathPlane_NewConnectionReinstallsLivePeers(t *testing.T) {
	r := newRestartHarness(t)
	l1 := r.admitted(t, "l1", "mini-1", "100.64.0.7/32", time.Hour)
	r.admitted(t, "l2", "mini-2", "100.64.0.8/32", time.Hour)
	before := r.peers.installCount()

	r.restartProcess(t)
	r.settle(t)
	assert.Equal(t, 2, r.plane.count())
	got := r.plane.installed["l1"]
	require.NotNil(t, got)
	assert.Equal(t, l1.Address, got.Address)
	assert.Equal(t, l1.Zones, got.Zones)
	assert.Equal(t, l1.Keys.ClientCertificateSHA256, got.Keys.ClientCertificateSHA256)
	assert.True(t, l1.ExpiresAt.Equal(got.ExpiresAt), "the peer keeps the lease's deadline")
	assert.Equal(t, before+2, r.peers.installCount(), "one install per live lease")
	assert.Len(t, r.logs.events("vpn.reinstall"), 2)
}

// The first connection and an unchanged one replace nothing.
func TestDatapathPlane_AnUnchangedConnectionReinstallsNothing(t *testing.T) {
	r := newRestartHarness(t)
	r.admitted(t, "l1", "mini-1", "100.64.0.7/32", time.Hour)
	r.settle(t)
	before := r.peers.installCount()
	r.svc.Sweep(context.Background())
	assert.Equal(t, before, r.peers.installCount())

	r.restartProcess(t)
	r.settle(t)
	r.svc.Sweep(context.Background())
	assert.Equal(t, before+1, r.peers.installCount(), "a replaced connection is handled once")
}

func TestDatapathPlane_TwoQuickReplacementsLeaveTheLivePeers(t *testing.T) {
	r := newRestartHarness(t)
	r.admitted(t, "l1", "mini-1", "100.64.0.7/32", time.Hour)
	r.admitted(t, "l2", "mini-2", "100.64.0.8/32", time.Hour)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	r.peers.mu.Lock()
	r.peers.onInstall = func(LeaseID) {
		once.Do(func() { close(entered); <-release })
	}
	r.peers.mu.Unlock()

	r.restartProcess(t)
	<-entered // the first reinstall is running
	r.restartProcess(t)
	close(release)
	r.settle(t)
	assert.Equal(t, 2, r.plane.count())
	assert.True(t, r.plane.hosts("l1"))
	assert.True(t, r.plane.hosts("l2"))
}

func TestDatapathPlane_ExpiredLeaseIsNotReinstalled(t *testing.T) {
	r := newRestartHarness(t)
	r.admitted(t, "expired", "mini-1", "100.64.0.7/32", time.Minute)
	r.admitted(t, "live", "mini-2", "100.64.0.8/32", time.Hour)
	r.clock.Advance(time.Minute)

	r.restartProcess(t)
	r.settle(t)
	assert.True(t, r.plane.hosts("live"))
	assert.False(t, r.plane.hosts("expired"))
	assert.Empty(t, r.logs.events("vpn: peer reinstall failed; owed to the sweep"))
}

// A lease that ends after the reinstall listed it is not installed.
func TestDatapathPlane_ALeaseEndingDuringTheReinstallIsNotInstalled(t *testing.T) {
	for name, end := range map[string]func(t *testing.T, r *restartHarness, id LeaseID){
		"expired": func(_ *testing.T, r *restartHarness, _ LeaseID) { r.clock.Advance(time.Minute) },
		"removed": func(t *testing.T, r *restartHarness, id LeaseID) {
			require.NoError(t, r.store.Delete(context.Background(), id))
		},
		"revoked": func(t *testing.T, r *restartHarness, id LeaseID) {
			require.NoError(t, r.svc.Revoke(context.Background(), id, RevokeOperator))
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRestartHarness(t)
			r.admitted(t, "l1", "mini-1", "100.64.0.7/32", time.Minute)
			r.admitted(t, "l2", "mini-2", "100.64.0.8/32", time.Minute)
			first := make(chan LeaseID, 1)
			release := make(chan struct{})
			var once sync.Once
			r.peers.mu.Lock()
			r.peers.onInstall = func(id LeaseID) {
				once.Do(func() { first <- id; <-release })
			}
			r.peers.mu.Unlock()

			r.restartProcess(t)
			other := LeaseID("l1")
			if <-first == "l1" {
				other = "l2"
			}
			end(t, r, other)
			close(release)
			r.settle(t)
			assert.False(t, r.plane.hosts(other))
			assert.Equal(t, 1, r.plane.count())
		})
	}
}

func TestErrorOfRefusal_NoRefusalIsSuccess(t *testing.T) {
	assert.NoError(t, errorOfRefusal(DataPlaneMASQUE, "l1", nil))
}
