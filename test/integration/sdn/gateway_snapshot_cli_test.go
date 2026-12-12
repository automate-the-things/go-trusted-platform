//go:build integration

package sdn

import (
	"math/rand/v2"
	"strconv"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestGatewaySnapshotCLI drives `platformctl sdn gateway snapshot` against the
// running platformd: a snapshot the gateway reported is read back by its id
// (GetGatewaySnapshot) and is among the snapshots --all lists
// (ListGatewaySnapshots); an id no gateway reported is refused.
func TestGatewaySnapshotCLI(t *testing.T) {
	ctx, cancel := LongRunningTestContext()
	t.Cleanup(cancel)

	cli := NewOverlayCLIAdapter()
	if err := cli.Setup(ctx); err != nil {
		t.Fatalf("CLI setup failed: %v", err)
	}
	t.Cleanup(func() {
		if err := cli.Teardown(); err != nil {
			t.Errorf("CLI teardown failed: %v", err)
		}
	})

	gatewayID := gatewayTelemetryPrincipal(t)
	seedGatewayOverlayTelemetry(t, ctx, gatewayID, nil)

	t.Run("GetByGatewayID", func(t *testing.T) {
		out, err := cli.runCommand(ctx, "sdn", "gateway", "snapshot", "--gateway-id", gatewayID)
		if err != nil {
			t.Fatalf("snapshot --gateway-id %s failed: %v", gatewayID, err)
		}
		var snap platformv1.GatewaySnapshot
		if err := cli.parseJSONOutput(out, &snap); err != nil {
			t.Fatalf("parse snapshot: %v", err)
		}
		if snap.GetGatewayId() != gatewayID {
			t.Fatalf("snapshot gateway id = %q, want %q", snap.GetGatewayId(), gatewayID)
		}
		if snap.GetMode() != "overlay" {
			t.Fatalf("snapshot mode = %q, want overlay", snap.GetMode())
		}
	})

	t.Run("ListAll", func(t *testing.T) {
		out, err := cli.runCommand(ctx, "sdn", "gateway", "snapshot", "--all")
		if err != nil {
			t.Fatalf("snapshot --all failed: %v", err)
		}
		var snaps []*platformv1.GatewaySnapshot
		if err := cli.parseJSONOutput(out, &snaps); err != nil {
			t.Fatalf("parse snapshot list: %v", err)
		}
		for _, snap := range snaps {
			if snap.GetGatewayId() == gatewayID {
				return
			}
		}
		t.Fatalf("snapshot --all does not list gateway %q: %d snapshots", gatewayID, len(snaps))
	})

	t.Run("UnknownGatewayIsRefused", func(t *testing.T) {
		unknown := "no-such-gateway-" + strconv.FormatUint(rand.Uint64(), 36)
		if _, err := cli.runCommand(ctx, "sdn", "gateway", "snapshot", "--gateway-id", unknown); err == nil {
			t.Fatalf("snapshot --gateway-id %s succeeded for a gateway that never reported", unknown)
		}
	})
}
