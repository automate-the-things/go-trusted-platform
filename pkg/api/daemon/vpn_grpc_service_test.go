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

package daemon

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vpn"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vpn/vpntest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// vpnTestPolicy is a posture policy module that compiles.
const vpnTestPolicy = `package vpn.posture

import rego.v1

default allow := false

allow if input.posture.agent_version == "9.9.9"
`

// vpnTestSnapshots is an in-memory gateway telemetry store.
type vpnTestSnapshots struct {
	snaps map[string]*gwstate.Snapshot
	err   error
}

func (s *vpnTestSnapshots) Put(snap *gwstate.Snapshot) error {
	s.snaps[snap.GatewayID] = snap
	return nil
}

func (s *vpnTestSnapshots) Get(id string) (*gwstate.Snapshot, error) {
	if s.err != nil {
		return nil, s.err
	}
	snap, ok := s.snaps[id]
	if !ok {
		return nil, gwstate.ErrSnapshotNotFound{GatewayID: id}
	}
	return snap, nil
}

func (s *vpnTestSnapshots) List() ([]*gwstate.Snapshot, error) {
	if s.err != nil {
		return nil, s.err
	}
	out := make([]*gwstate.Snapshot, 0, len(s.snaps))
	for _, snap := range s.snaps {
		out = append(out, snap)
	}
	return out, nil
}

func (s *vpnTestSnapshots) Delete(id string) error {
	delete(s.snaps, id)
	return nil
}

// newVPNTestServer builds the gRPC service over a real VPN control plane on
// in-memory storage, with a telemetry store holding one VPN gateway and one
// gateway that runs no VPN service.
func newVPNTestServer(t *testing.T) (*VPNGRPCService, *vpntest.Faults) {
	t.Helper()
	store, faults := vpntest.NewKVStore()
	controlPlane, err := vpn.NewService(store, logging.DefaultLogger())
	require.NoError(t, err)

	reported := time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)
	controlPlane.SetGatewaySnapshotStore(&vpnTestSnapshots{snaps: map[string]*gwstate.Snapshot{
		"gw-1": {
			GatewayID:  "gw-1",
			ReportedAt: reported,
			VPN: &gwstate.VPNState{
				Running:           true,
				Admissions:        7,
				Refusals:          2,
				LastRefusal:       "peer not enrolled",
				EnrolledPeers:     3,
				LeasesByDataPlane: map[string]int{"masque": 1},
				Leases: []gwstate.VPNLeaseState{{
					ID: "lease-1", TenantID: "acme", DeviceID: "laptop-1", Address: "10.99.0.2",
					DataPlane: "masque", Zones: []string{"management"},
					IssuedAt: reported, ExpiresAt: reported.Add(time.Hour), Renewals: 4,
				}},
				PosturePolicyErrors: []string{"globex/corp: compile failed"},
				RejectedPeers: []gwstate.VPNRejectedPeer{
					{TenantID: "acme", DeviceID: "laptop-9", Reason: `zone "storage" is not reachable`},
				},
				Revocations:       map[string]uint64{"expired": 5},
				PostureViolations: map[string]uint64{"secure-boot": 2},
				Reattest: &gwstate.DurationHistogram{Count: 2, SumSeconds: 0.3, Buckets: []gwstate.HistogramBucket{
					{UpperBoundSeconds: 0.25, Count: 1},
				}},
			},
		},
		"gw-2": {GatewayID: "gw-2", ReportedAt: reported},
	}})
	return NewVPNGRPCService(logging.DefaultLogger(), controlPlane), faults
}

func TestVPNGRPCService_PeerLifecycle(t *testing.T) {
	server, _ := newVPNTestServer(t)
	ctx := operatorContext()

	enrolled, err := server.EnrolPeer(ctx, &platformv1.EnrolVPNPeerRequest{
		Peer: &platformv1.VPNPeer{TenantId: "acme", DeviceId: "laptop-1", Zones: []string{"management"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "laptop-1", enrolled.GetPeer().GetDeviceId())
	assert.Equal(t, []string{"management"}, enrolled.GetPeer().GetZones())
	assert.NotZero(t, enrolled.GetPeer().GetEnrolledAtUnix())

	_, err = server.EnrolPeer(ctx, &platformv1.EnrolVPNPeerRequest{
		Peer: &platformv1.VPNPeer{TenantId: "globex", DeviceId: "phone-1"},
	})
	require.NoError(t, err)

	listed, err := server.ListPeers(ctx, &platformv1.ListVPNPeersRequest{TenantId: "acme"})
	require.NoError(t, err)
	require.Len(t, listed.GetPeers(), 1, "the tenant filter must hide other tenants' peers")

	_, err = server.RevokePeer(ctx, &platformv1.RevokeVPNPeerRequest{TenantId: "acme", DeviceId: "laptop-1"})
	require.NoError(t, err)

	_, err = server.RevokePeer(ctx, &platformv1.RevokeVPNPeerRequest{TenantId: "acme", DeviceId: "laptop-1"})
	assert.Equal(t, codes.NotFound, status.Code(err))
}

// TestVPNGRPCService_RefusesCrossTenantCaller proves a tenant-bound caller
// reaches only its own tenant: a request naming another tenant, or no tenant
// (which would list every tenant), is PermissionDenied and reaches no store.
func TestVPNGRPCService_RefusesCrossTenantCaller(t *testing.T) {
	server, _ := newVPNTestServer(t)
	_, err := server.EnrolPeer(operatorContext(), &platformv1.EnrolVPNPeerRequest{
		Peer: &platformv1.VPNPeer{TenantId: "globex", DeviceId: "phone-1"},
	})
	require.NoError(t, err)

	acme := context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{ID: "op", TenantID: "acme"})

	calls := map[string]func(tenant string) error{
		"EnrolPeer": func(tenant string) error {
			_, err := server.EnrolPeer(acme, &platformv1.EnrolVPNPeerRequest{
				Peer: &platformv1.VPNPeer{TenantId: tenant, DeviceId: "laptop-1"},
			})
			return err
		},
		"ListPeers": func(tenant string) error {
			_, err := server.ListPeers(acme, &platformv1.ListVPNPeersRequest{TenantId: tenant})
			return err
		},
		"RevokePeer": func(tenant string) error {
			_, err := server.RevokePeer(acme, &platformv1.RevokeVPNPeerRequest{TenantId: tenant, DeviceId: "phone-1"})
			return err
		},
		"GetPosturePolicy": func(tenant string) error {
			_, err := server.GetPosturePolicy(acme, &platformv1.GetVPNPosturePolicyRequest{TenantId: tenant, Name: "corp"})
			return err
		},
		"SetPosturePolicy": func(tenant string) error {
			_, err := server.SetPosturePolicy(acme, &platformv1.SetVPNPosturePolicyRequest{
				Policy: &platformv1.VPNPosturePolicy{TenantId: tenant, Name: "corp", Module: vpnTestPolicy},
			})
			return err
		},
		"DeletePosturePolicy": func(tenant string) error {
			_, err := server.DeletePosturePolicy(acme, &platformv1.DeleteVPNPosturePolicyRequest{TenantId: tenant, Name: "corp"})
			return err
		},
		"ListPosturePolicies": func(tenant string) error {
			_, err := server.ListPosturePolicies(acme, &platformv1.ListVPNPosturePoliciesRequest{TenantId: tenant})
			return err
		},
	}
	for name, call := range calls {
		for _, tenant := range []string{"globex", ""} {
			t.Run(name+"/tenant="+tenant, func(t *testing.T) {
				assert.Equal(t, codes.PermissionDenied, status.Code(call(tenant)))
			})
		}
	}

	// The globex peer survived the refused revocation.
	listed, err := server.ListPeers(operatorContext(), &platformv1.ListVPNPeersRequest{TenantId: "globex"})
	require.NoError(t, err)
	assert.Len(t, listed.GetPeers(), 1)

	// The caller's own tenant is admitted.
	_, err = server.ListPeers(acme, &platformv1.ListVPNPeersRequest{TenantId: "acme"})
	require.NoError(t, err)
}

// TestVPNGRPC_TenantlessCallerCannotListAllTenants proves an authenticated
// caller with no tenant cannot list every tenant's peers or posture policies
// by omitting tenant_id: the empty request tenant reads as "all tenants" in
// the backend, so the refusal must come before the backend is reached.
func TestVPNGRPC_TenantlessCallerCannotListAllTenants(t *testing.T) {
	server, faults := newVPNTestServer(t)
	_, err := server.EnrolPeer(operatorContext(), &platformv1.EnrolVPNPeerRequest{
		Peer: &platformv1.VPNPeer{TenantId: "globex", DeviceId: "phone-1"},
	})
	require.NoError(t, err)

	tenantless := context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{ID: "op"})

	// A store failure makes any backend call Unavailable, so PermissionDenied
	// proves the backend was never called.
	faults.Set(nil, nil, nil, errors.New("backend must not be called"))
	peers, err := server.ListPeers(tenantless, &platformv1.ListVPNPeersRequest{TenantId: ""})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Nil(t, peers)
	policies, err := server.ListPosturePolicies(tenantless, &platformv1.ListVPNPosturePoliciesRequest{TenantId: ""})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Nil(t, policies)
	faults.Set(nil, nil, nil, nil)

	// A tenant-bound caller naming its own tenant still lists.
	globex := context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{ID: "op", TenantID: "globex"})
	listed, err := server.ListPeers(globex, &platformv1.ListVPNPeersRequest{TenantId: "globex"})
	require.NoError(t, err)
	assert.Len(t, listed.GetPeers(), 1)
	_, err = server.ListPosturePolicies(globex, &platformv1.ListVPNPosturePoliciesRequest{TenantId: "globex"})
	require.NoError(t, err)
}

// The unbound local operator cannot list every tenant with an empty tenant:
// the list routes refuse it (InvalidArgument), and naming a tenant lists that
// tenant only (#2421).
func TestVPNGRPCService_OperatorEmptyTenantDoesNotListEveryTenant(t *testing.T) {
	server, _ := newVPNTestServer(t)
	ctx := operatorContext()
	for _, tenant := range []string{"acme", "globex"} {
		_, err := server.EnrolPeer(ctx, &platformv1.EnrolVPNPeerRequest{
			Peer: &platformv1.VPNPeer{TenantId: tenant, DeviceId: "laptop-1"},
		})
		require.NoError(t, err)
	}

	// #2421: an empty tenant is refused even for the unbound local operator;
	// no tenant-scoped API reaches the every-tenant read.
	listed, err := server.ListPeers(ctx, &platformv1.ListVPNPeersRequest{TenantId: ""})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Nil(t, listed)
	policies, err := server.ListPosturePolicies(ctx, &platformv1.ListVPNPosturePoliciesRequest{TenantId: ""})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Nil(t, policies)

	// Naming a tenant lists that tenant only.
	listed, err = server.ListPeers(ctx, &platformv1.ListVPNPeersRequest{TenantId: "acme"})
	require.NoError(t, err)
	require.Len(t, listed.GetPeers(), 1)
	assert.Equal(t, "acme", listed.GetPeers()[0].GetTenantId())
}

func TestVPNGRPCService_StoreFailureIsUnavailable(t *testing.T) {
	server, faults := newVPNTestServer(t)
	faults.Set(nil, nil, nil, errors.New("raft leader lost"))

	_, err := server.ListPeers(operatorContext(), &platformv1.ListVPNPeersRequest{TenantId: "acme"})
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

func TestVPNGRPCService_GetStatusReportsGatewayTelemetry(t *testing.T) {
	server, _ := newVPNTestServer(t)
	ctx := operatorContext()

	resp, err := server.GetStatus(ctx, &platformv1.GetVPNStatusRequest{})
	require.NoError(t, err)
	require.Len(t, resp.GetGateways(), 2)

	vpnGateway := resp.GetGateways()[0]
	assert.Equal(t, "gw-1", vpnGateway.GetGatewayId())
	assert.True(t, vpnGateway.GetReporting())
	assert.True(t, vpnGateway.GetRunning())
	assert.Equal(t, uint64(7), vpnGateway.GetAdmissions())
	assert.Equal(t, uint64(2), vpnGateway.GetRefusals())
	assert.Equal(t, uint32(3), vpnGateway.GetEnrolledPeers())
	assert.Equal(t, map[string]uint32{"masque": 1}, vpnGateway.GetLeasesByDataPlane())
	require.Len(t, vpnGateway.GetLeases(), 1)
	assert.Equal(t, "10.99.0.2", vpnGateway.GetLeases()[0].GetAddress())
	assert.Equal(t, uint32(4), vpnGateway.GetLeases()[0].GetRenewals())
	assert.Equal(t, []string{"globex/corp: compile failed"}, vpnGateway.GetPosturePolicyErrors())
	require.Len(t, vpnGateway.GetRejectedPeers(), 1, "a refused peer is reported with its gateway")
	assert.Equal(t, "acme", vpnGateway.GetRejectedPeers()[0].GetTenantId())
	assert.Equal(t, "laptop-9", vpnGateway.GetRejectedPeers()[0].GetDeviceId())
	assert.Equal(t, `zone "storage" is not reachable`, vpnGateway.GetRejectedPeers()[0].GetReason())
	assert.Equal(t, map[string]uint64{"expired": 5}, vpnGateway.GetRevocations())
	assert.Equal(t, map[string]uint64{"secure-boot": 2}, vpnGateway.GetPostureViolations())
	reattest := vpnGateway.GetReattest()
	require.NotNil(t, reattest)
	assert.Equal(t, uint64(2), reattest.GetCount())
	assert.InDelta(t, 0.3, reattest.GetSumSeconds(), 1e-9)
	require.Len(t, reattest.GetBuckets(), 1)
	assert.Equal(t, 0.25, reattest.GetBuckets()[0].GetUpperBoundSeconds())
	assert.Equal(t, uint64(1), reattest.GetBuckets()[0].GetCount())

	plainGateway := resp.GetGateways()[1]
	assert.False(t, plainGateway.GetReporting(), "a gateway without a VPN section is not reporting")
	assert.Empty(t, plainGateway.GetLeases())
	assert.Nil(t, plainGateway.GetReattest())

	_, err = server.GetStatus(ctx, &platformv1.GetVPNStatusRequest{GatewayId: "gw-missing"})
	assert.Equal(t, codes.NotFound, status.Code(err))
}

func TestVPNGRPCService_GetStatusWithoutTelemetryIsUnavailable(t *testing.T) {
	server, _ := newVPNTestServer(t)
	server.Backend().(*vpn.Service).SetGatewaySnapshotStore(nil)

	_, err := server.GetStatus(operatorContext(), &platformv1.GetVPNStatusRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

func TestVPNGRPCService_WithoutBackendEveryRPCIsUnavailable(t *testing.T) {
	server := NewVPNGRPCService(nil, nil)
	ctx := operatorContext()

	calls := map[string]func() error{
		"EnrolPeer": func() error {
			_, err := server.EnrolPeer(ctx, &platformv1.EnrolVPNPeerRequest{})
			return err
		},
		"ListPeers": func() error {
			_, err := server.ListPeers(ctx, &platformv1.ListVPNPeersRequest{})
			return err
		},
		"RevokePeer": func() error {
			_, err := server.RevokePeer(ctx, &platformv1.RevokeVPNPeerRequest{})
			return err
		},
		"GetStatus": func() error {
			_, err := server.GetStatus(ctx, &platformv1.GetVPNStatusRequest{})
			return err
		},
		"GetPosturePolicy": func() error {
			_, err := server.GetPosturePolicy(ctx, &platformv1.GetVPNPosturePolicyRequest{})
			return err
		},
		"SetPosturePolicy": func() error {
			_, err := server.SetPosturePolicy(ctx, &platformv1.SetVPNPosturePolicyRequest{})
			return err
		},
		"DeletePosturePolicy": func() error {
			_, err := server.DeletePosturePolicy(ctx, &platformv1.DeleteVPNPosturePolicyRequest{})
			return err
		},
		"ListPosturePolicies": func() error {
			_, err := server.ListPosturePolicies(ctx, &platformv1.ListVPNPosturePoliciesRequest{})
			return err
		},
	}
	for name, call := range calls {
		assert.Equal(t, codes.Unavailable, status.Code(call()), name)
	}
}

// vpnServiceErrorCases pins the failure class each pkg/vpn error takes on
// the gRPC surface and on the QUIC wire, so the two cannot drift apart. A
// cancelled call has no QUIC status of its own: its caller has gone, and
// nothing reads the answer.
var vpnServiceErrorCases = []struct {
	err  error
	grpc codes.Code
	quic byte
}{
	{&vpn.ErrInvalidArgument{Field: "tenant_id", Reason: "required"}, codes.InvalidArgument, quicwire.StatusInvalidArgument},
	{&vpn.ErrInvalidPosturePolicy{TenantID: "acme", Name: "corp", Reason: "parse"}, codes.InvalidArgument, quicwire.StatusInvalidArgument},
	{&vpn.ErrPeerNotFound{TenantID: "acme", DeviceID: "d"}, codes.NotFound, quicwire.StatusNotFound},
	{&vpn.ErrPosturePolicyNotFound{TenantID: "acme", Name: "corp"}, codes.NotFound, quicwire.StatusNotFound},
	{&vpn.ErrGatewayNotFound{GatewayID: "gw"}, codes.NotFound, quicwire.StatusNotFound},
	{&vpn.ErrKeyCollision{Kind: "peer", Key: "a", Stored: "b"}, codes.Aborted, quicwire.StatusAlreadyExists},
	{&vpn.ErrStoreUnavailable{Op: "list", Cause: errors.New("down")}, codes.Unavailable, quicwire.StatusUnavailable},
	{&vpn.ErrPolicyEngineUnavailable{Cause: errors.New("down")}, codes.Unavailable, quicwire.StatusUnavailable},
	{&vpn.ErrStatusUnavailable{Reason: "no store"}, codes.Unavailable, quicwire.StatusUnavailable},
	{context.Canceled, codes.Canceled, quicwire.StatusInternalError},
	{context.DeadlineExceeded, codes.DeadlineExceeded, quicwire.StatusTimeout},
	{errors.New("unexpected"), codes.Internal, quicwire.StatusInternalError},
}

func TestVPNErrToGRPC_MapsEveryTypedError(t *testing.T) {
	for _, tc := range vpnServiceErrorCases {
		assert.Equal(t, tc.grpc, status.Code(vpnErrToGRPC(tc.err)), "%T", tc.err)
	}
}

func TestClampUint32(t *testing.T) {
	assert.Equal(t, uint32(5), clampUint32(5))
	assert.Equal(t, uint32(0), clampUint32(-1), "a negative count clamps to zero")
	assert.Equal(t, uint32(math.MaxUint32), clampUint32(math.MaxInt), "an overflowing count saturates")
}

func TestBuildVPNControlPlane(t *testing.T) {
	assert.Nil(t, buildVPNControlPlane(nil, logging.DefaultLogger()), "no config means no control plane")
	assert.Nil(t, buildVPNControlPlane(&Config{}, logging.DefaultLogger()), "no platform storage means no control plane")
}

// vpnSDKStorage is a platform store that hands out an SDK client, as
// *quicbaas.Client does.
type vpnSDKStorage struct {
	*quicbaas.MockStorage
	sdk quicbaassdk.Client
}

func (s *vpnSDKStorage) SDK() quicbaassdk.Client { return s.sdk }

// vpnFakeSDK is an SDK client whose DataStore returns store or err; every
// other method is the nil embedded interface and is never called.
type vpnFakeSDK struct {
	quicbaassdk.Client
	store quicbaassdk.QRDBKVStore
	err   error
}

func (c *vpnFakeSDK) DataStore() (quicbaassdk.QRDBKVStore, error) { return c.store, c.err }

func newVPNSDKStorage(t *testing.T, sdk quicbaassdk.Client) *vpnSDKStorage {
	t.Helper()
	old := quicbaas.NewMockStorage()
	require.NoError(t, old.Start(context.Background()))
	return &vpnSDKStorage{MockStorage: old, sdk: sdk}
}

func TestBuildVPNControlPlaneOn(t *testing.T) {
	ctx := context.Background()
	logger := logging.DefaultLogger()

	t.Run("store without an SDK client", func(t *testing.T) {
		old := quicbaas.NewMockStorage()
		require.NoError(t, old.Start(ctx))
		assert.Nil(t, buildVPNControlPlaneOn(ctx, old, logger))
	})

	t.Run("nil SDK client", func(t *testing.T) {
		assert.Nil(t, buildVPNControlPlaneOn(ctx, newVPNSDKStorage(t, nil), logger))
	})

	t.Run("DataStore error", func(t *testing.T) {
		sdk := &vpnFakeSDK{err: errors.New("qrdb transport down")}
		assert.Nil(t, buildVPNControlPlaneOn(ctx, newVPNSDKStorage(t, sdk), logger))
	})

	t.Run("read-back of the old store fails", func(t *testing.T) {
		store, _ := vpntest.NewKVStore()
		old := newVPNSDKStorage(t, &vpnFakeSDK{store: store})
		old.ListError = errors.New("raft leader lost")
		assert.Nil(t, buildVPNControlPlaneOn(ctx, old, logger))
	})

	t.Run("read-back marker cannot be written", func(t *testing.T) {
		store, faults := vpntest.NewKVStore()
		faults.Set(errors.New("put refused"), nil, nil, nil)
		assert.Nil(t, buildVPNControlPlaneOn(ctx, newVPNSDKStorage(t, &vpnFakeSDK{store: store}), logger))
	})

	t.Run("re-index of the DAO store fails", func(t *testing.T) {
		store, faults := vpntest.NewKVStore()
		require.NoError(t, store.Put(ctx, "VPNPeer/43", []byte(`{"id":43,"tenant_id":"acme","device_id":"laptop-2"}`)))
		faults.Set(nil, nil, nil, errors.New("raft leader lost"))
		assert.Nil(t, buildVPNControlPlaneOn(ctx, newVPNSDKStorage(t, &vpnFakeSDK{store: store}), logger))
	})

	t.Run("working store", func(t *testing.T) {
		store, faults := vpntest.NewKVStore()
		old := newVPNSDKStorage(t, &vpnFakeSDK{store: store})
		// A peer written through the platform Storage before the indexed DAO.
		old.SetData("VPNPeer", 42, []byte(`{"id":42,"tenant_id":"acme","device_id":"laptop-1"}`))
		// A peer the DAO store holds from before the TenantID index.
		faults.SetUnindexed(true)
		require.NoError(t, store.Put(ctx, "VPNPeer/43", []byte(`{"id":43,"tenant_id":"acme","device_id":"laptop-2"}`)))
		faults.SetUnindexed(false)
		controlPlane := buildVPNControlPlaneOn(ctx, old, logger)
		require.NotNil(t, controlPlane)
		peers, err := controlPlane.ListPeers(ctx, "acme")
		require.NoError(t, err)
		require.Len(t, peers, 2, "the read-back and the re-index make both old peers listable by their tenant index")
		assert.ElementsMatch(t, []string{"laptop-1", "laptop-2"}, []string{peers[0].DeviceID, peers[1].DeviceID})

		// The marker written by the first build makes the next build skip
		// the read-back, so a failing old store no longer matters.
		old.ListError = errors.New("old store gone")
		assert.NotNil(t, buildVPNControlPlaneOn(ctx, old, logger))
	})
}

// stalledVPNStorage is an old platform store whose List waits until its
// context ends, as a partitioned store does.
type stalledVPNStorage struct {
	*vpnSDKStorage
}

func (s *stalledVPNStorage) List(ctx context.Context, _ string, _ uint64, _ string, _ uint64) ([]*service.Entity, string, error) {
	<-ctx.Done()
	return nil, "", ctx.Err()
}

func TestBuildVPNControlPlaneOn_BoundsTheReadBack(t *testing.T) {
	saved := vpnReadBackTimeout
	vpnReadBackTimeout = 50 * time.Millisecond
	t.Cleanup(func() { vpnReadBackTimeout = saved })
	store, _ := vpntest.NewKVStore()
	old := &stalledVPNStorage{newVPNSDKStorage(t, &vpnFakeSDK{store: store})}

	done := make(chan *vpn.Service, 1)
	go func() { done <- buildVPNControlPlaneOn(context.Background(), old, logging.DefaultLogger()) }()
	select {
	case controlPlane := <-done:
		assert.Nil(t, controlPlane, "a read-back that runs out of time leaves the control plane off")
	case <-time.After(10 * time.Second):
		t.Fatal("the read-back of a stalled store hung the build")
	}
}

func TestBuildVPNControlPlaneOn_OldLeasesSharingAWireGuardKey(t *testing.T) {
	ctx := context.Background()
	store, _ := vpntest.NewKVStore()
	old := newVPNSDKStorage(t, &vpnFakeSDK{store: store})
	// Two leases of one device with one key (a reconnect under a new lease
	// ID before the old lease expired), written before the indexed DAO.
	key := `"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="`
	for id, lease := range map[uint64]string{
		71: `{"id":71,"lease_id":"l-1","gateway_id":"gw-1","tenant_id":"acme","device_id":"laptop-1","address":"100.64.0.7/32","data_plane":"wireguard","wireguard_public_key":` + key + `,"issued_at":"2026-12-01T00:00:00Z","expires_at":"2026-12-01T08:00:00Z"}`,
		72: `{"id":72,"lease_id":"l-2","gateway_id":"gw-1","tenant_id":"acme","device_id":"laptop-1","address":"100.64.0.8/32","data_plane":"wireguard","wireguard_public_key":` + key + `,"issued_at":"2026-12-01T01:00:00Z","expires_at":"2026-12-01T09:00:00Z"}`,
	} {
		old.SetData("VPNLease", id, []byte(lease))
	}

	controlPlane := buildVPNControlPlaneOn(ctx, old, logging.DefaultLogger())
	require.NotNil(t, controlPlane, "leases that share a key never turn the control plane off")
	for _, k := range []string{"VPNLease/71", "VPNLease/72"} {
		_, err := store.Get(ctx, k)
		assert.NoError(t, err, "%s is read back", k)
	}
	assert.NotNil(t, buildVPNControlPlaneOn(ctx, old, logging.DefaultLogger()), "and the next start builds too")
}
