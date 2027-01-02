//go:build raft

// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// embeddedVPNConfig is a daemon configuration whose App has started its own
// quicbaas factory with the embedded transport, the default deployment.
func embeddedVPNConfig(t *testing.T) *Config {
	t.Helper()
	platform := &app.App{QuicBaaSConfig: quicbaas.TestConfig(t), Logger: logging.DefaultLogger()}
	_, err := platform.ServiceRegistry()
	t.Cleanup(func() {
		factory, ok := platform.DAOFactory().(*quicbaas.Factory)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		assert.NoError(t, factory.Stop(ctx))
	})
	require.NoError(t, err)
	config := DefaultConfig()
	config.App = platform
	return config
}

// TestBuildVPNControlPlane_EmbeddedFactory: the default embedded deployment
// starts the VPN control plane and serves it one tenant at a time, a second
// start serves the same records, and a database export shows the live
// records: a revoked peer is gone from it and a new one is in it. The caller
// is the local root operator, who is bound to no tenant.
func TestBuildVPNControlPlane_EmbeddedFactory(t *testing.T) {
	ctx := peercred.ContextWithUnixCredentials(context.Background(), peercred.UnixCredentials{UID: 0})
	logger := logging.DefaultLogger()
	config := embeddedVPNConfig(t)

	controlPlane := buildVPNControlPlane(config, logger)
	require.NotNil(t, controlPlane, "the embedded store starts the vpn control plane")
	server := NewVPNGRPCService(logger, controlPlane)

	enrol := func(tenant, device string) {
		t.Helper()
		_, err := server.EnrolPeer(ctx, &platformv1.EnrolVPNPeerRequest{Peer: &platformv1.VPNPeer{TenantId: tenant, DeviceId: device}})
		require.NoError(t, err)
	}
	enrol("acme", "laptop-2")
	enrol("acme", "laptop-1")
	enrol("globex", "desk-1")
	_, err := server.RevokePeer(ctx, &platformv1.RevokeVPNPeerRequest{TenantId: "acme", DeviceId: "laptop-1"})
	require.NoError(t, err)
	enrol("acme", "laptop-3")

	restarted := buildVPNControlPlane(config, logger)
	require.NotNil(t, restarted, "a later start over the stored records")
	server = NewVPNGRPCService(logger, restarted)
	for tenant, want := range map[string][]string{"acme": {"laptop-2", "laptop-3"}, "globex": {"desk-1"}, "initech": {}} {
		resp, err := server.ListPeers(ctx, &platformv1.ListVPNPeersRequest{TenantId: tenant})
		require.NoError(t, err)
		devices := make([]string, 0, len(resp.GetPeers()))
		for _, p := range resp.GetPeers() {
			assert.Equal(t, tenant, p.GetTenantId())
			devices = append(devices, p.GetDeviceId())
		}
		assert.Equal(t, want, devices, "tenant %s", tenant)
	}
	_, err = server.ListPeers(ctx, &platformv1.ListVPNPeersRequest{})
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "no tenant never means every tenant, got %v", err)
	_, err = server.ListPosturePolicies(ctx, &platformv1.ListVPNPosturePoliciesRequest{})
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "no tenant never means every tenant, got %v", err)

	const peerType = "VPNPeer"
	daemonService, err := NewService(config)
	require.NoError(t, err)
	types, err := daemonService.ListEntityTypes(ctx, &platformv1.ListEntityTypesRequest{})
	require.NoError(t, err)
	counts := map[string]uint64{}
	for _, info := range types.GetEntityTypes() {
		counts[info.GetName()] = info.GetEntityCount()
	}
	assert.Equal(t, uint64(3), counts[peerType], "the export lists the live peers, got %v", counts)

	dump := newMockDumpEntityTypeServerStream()
	require.NoError(t, daemonService.DumpEntityType(&platformv1.DumpEntityTypeRequest{EntityType: peerType}, dump))
	exported := make([]string, 0, len(dump.responses))
	for _, r := range dump.responses {
		var record struct {
			TenantID string `json:"tenant_id"`
			DeviceID string `json:"device_id"`
		}
		require.NoError(t, json.Unmarshal(r.GetData(), &record))
		exported = append(exported, record.TenantID+"/"+record.DeviceID)
	}
	assert.ElementsMatch(t, []string{"acme/laptop-2", "acme/laptop-3", "globex/desk-1"}, exported,
		"the export holds the new peer and not the revoked one")
}
