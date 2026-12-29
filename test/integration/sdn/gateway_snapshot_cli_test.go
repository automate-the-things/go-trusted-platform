//go:build integration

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

package sdn

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestGatewaySnapshotCLI drives `platformctl sdn gateway snapshot` against the
// running platformd: a gateway that reported its telemetry is read back by its
// id and in the list of every gateway, with the values it reported.
func TestGatewaySnapshotCLI(t *testing.T) {
	ctx, cancel := LongRunningTestContext()
	t.Cleanup(cancel)

	cli := NewCLIAdapter()
	require.NoError(t, cli.Setup(ctx), "CLI setup")
	t.Cleanup(func() {
		if err := cli.Teardown(); err != nil {
			t.Errorf("CLI teardown: %v", err)
		}
	})

	gatewayID := gatewayTelemetryPrincipal(t)
	vteps := []gwstate.AdmittedVTEPState{admittedVTEPFixture()}
	seededAt := time.Now()
	seedGatewayOverlayTelemetry(t, ctx, gatewayID, vteps)
	t.Cleanup(func() { seedGatewayOverlayTelemetry(t, ctx, gatewayID, nil) })
	want := gatewayOverlayTelemetrySnapshot(gatewayID, vteps)

	t.Run("GatewayID", func(t *testing.T) {
		out, err := cli.runCommand(ctx, "sdn", "gateway", "snapshot", "--gateway-id", gatewayID)
		require.NoError(t, err, "snapshot --gateway-id")
		var got platformv1.GatewaySnapshot
		require.NoError(t, cli.parseJSONOutput(out, &got))
		assertSeededGatewaySnapshot(t, want, seededAt, &got)
	})

	t.Run("All", func(t *testing.T) {
		out, err := cli.runCommand(ctx, "sdn", "gateway", "snapshot", "--all")
		require.NoError(t, err, "snapshot --all")
		var list []*platformv1.GatewaySnapshot
		require.NoError(t, cli.parseJSONOutput(out, &list))

		var matches []*platformv1.GatewaySnapshot
		for _, snap := range list {
			if snap.GetGatewayId() == gatewayID {
				matches = append(matches, snap)
			}
		}
		require.Len(t, matches, 1, "snapshot --all must list gateway %s once", gatewayID)
		assertSeededGatewaySnapshot(t, want, seededAt, matches[0])
	})

	t.Run("UnknownGatewayID", func(t *testing.T) {
		unknown := gatewayID + "-never-reported"
		requireSnapshotCLIError(t, ctx, cli, "no gateway named "+unknown+" has reported",
			"--gateway-id", unknown)
	})

	t.Run("AllWithGatewayID", func(t *testing.T) {
		requireSnapshotCLIError(t, ctx, cli, "--all and --gateway-id name different reads",
			"--all", "--gateway-id", gatewayID)
	})
}

// requireSnapshotCLIError runs the snapshot command with args and requires it
// to exit non-zero, print no snapshot and name the reason on stderr.
func requireSnapshotCLIError(t *testing.T, ctx context.Context, cli *CLIAdapter, reason string, args ...string) {
	t.Helper()
	_, err := cli.runCommand(ctx, append([]string{"sdn", "gateway", "snapshot"}, args...)...)
	var failed ErrCLIExecutionFailed
	require.ErrorAs(t, err, &failed, "snapshot %v must fail", args)
	require.Contains(t, failed.Stderr, reason)
	require.Empty(t, failed.Stdout, "a refused read must print no snapshot")
}

// assertSeededGatewaySnapshot compares a snapshot the CLI printed with the
// telemetry the gateway posted at or after seededAt.
func assertSeededGatewaySnapshot(t *testing.T, want *gwstate.Snapshot, seededAt time.Time, got *platformv1.GatewaySnapshot) {
	t.Helper()
	require.Equal(t, want.GatewayID, got.GetGatewayId())
	require.Equal(t, want.Hostname, got.GetHostname())
	require.Equal(t, want.Mode, got.GetMode())
	require.Equal(t, want.Health.Status, got.GetHealth().GetStatus())
	require.NotNil(t, got.GetReportedAt(), "the report time must be printed")
	require.False(t, got.GetReportedAt().AsTime().Before(seededAt),
		"snapshot reported at %s is older than the seeded one (%s)", got.GetReportedAt().AsTime(), seededAt)

	require.Len(t, got.GetServices(), len(want.Services))
	for i, svc := range want.Services {
		require.Equal(t, svc.Name, got.GetServices()[i].GetName())
		require.Equal(t, svc.Active, got.GetServices()[i].GetActive())
		require.Equal(t, svc.Healthy, got.GetServices()[i].GetHealthy())
	}

	overlay := got.GetOverlay()
	require.NotNil(t, overlay, "the overlay section must be printed")
	require.Equal(t, want.Overlay.Running, overlay.GetRunning())
	require.Equal(t, want.Overlay.LocalVTEP, overlay.GetLocalVtep())
	require.EqualValues(t, want.Overlay.VNICount, overlay.GetVniCount())
	require.EqualValues(t, want.Overlay.RemoteVTEPCount, overlay.GetRemoteVtepCount())

	counters := overlay.GetNdCounters()
	require.Equal(t, want.Overlay.NDCounters.Punted, counters.GetPunted())
	require.Equal(t, want.Overlay.NDCounters.Answered, counters.GetAnswered())
	require.Equal(t, want.Overlay.NDCounters.MeterDropped, counters.GetMeterDropped())
	require.Equal(t, want.Overlay.NDCounters.QueueDropped, counters.GetQueueDropped())
	require.Equal(t, want.Overlay.NDCounters.FellThrough, counters.GetFellThrough())

	require.Len(t, overlay.GetAdmittedVteps(), len(want.Overlay.AdmittedVTEPs))
	for i, vtep := range want.Overlay.AdmittedVTEPs {
		admitted := overlay.GetAdmittedVteps()[i]
		require.Equal(t, vtep.VTEP, admitted.GetVtep())
		require.Equal(t, vtep.DeviceID, admitted.GetDeviceId())
		require.Equal(t, vtep.HostID, admitted.GetHostId())
		require.Equal(t, vtep.Serial, admitted.GetSerial())
		require.Equal(t, vtep.Hostname, admitted.GetHostname())
		require.Equal(t, vtep.AllocationID, admitted.GetAllocationId())
		require.Equal(t, vtep.BaselineSource, admitted.GetBaselineSource())
		require.EqualValues(t, vtep.ProfileID, admitted.GetProfileId())
	}
}
