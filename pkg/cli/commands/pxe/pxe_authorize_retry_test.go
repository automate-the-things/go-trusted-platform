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

package pxe

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	computepxe "github.com/jeremyhahn/go-trusted-platform/pkg/compute/pxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/ipxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// An enrolled device on a daemon with no VLAN integration cannot be
// authorized: the command reports the refusal and leaves the device
// enrolled, not moved to authorizing by a retry that fails again.
func TestAuthorize_EnrolledDevice_NoEnforcementLeavesEnrolled(t *testing.T) {
	ctx := context.Background()
	plan, err := netplan.New(netplan.Environment{ID: 4}, zone.Defaults())
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	cfg, err := computepxe.NewServiceConfig(plan)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	cfg.BridgeName = "br-test"
	svc := computepxe.NewService(computepxe.WithIPXEServer(&ipxe.Server{}))
	if err := svc.Initialize(ctx, cfg); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	dev, err := svc.RegisterDevice(ctx, "00:11:22:33:44:57", "port-7")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	for _, s := range []computepxe.ProvisioningState{
		computepxe.StateBooting, computepxe.StateInstalling, computepxe.StateInstallComplete, computepxe.StateEnrolling,
	} {
		if err := svc.UpdateDeviceState(ctx, dev.ID, s, string(s)); err != nil {
			t.Fatalf("to %s: %v", s, err)
		}
	}
	if err := svc.SetDeviceEnrolled(ctx, dev.ID, "0a1b2c"); err != nil {
		t.Fatalf("enroll: %v", err)
	}

	out, err := runReal(t, svc, "authorize", dev.ID, "--target-vlan", "406")
	if err == nil {
		t.Fatalf("authorize without enforcement succeeded:\n%s", out)
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("code = %s, want FailedPrecondition (err %v)", status.Code(err), err)
	}
	got, err := svc.GetDevice(ctx, dev.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.State != computepxe.StateEnrolled {
		t.Errorf("state = %s, want enrolled (unchanged)", got.State)
	}
}

// Only the daemon's refusal of an enrolled device triggers the retry; any
// other FailedPrecondition is returned as is.
func TestRefusedAsEnrolled(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"enrolled", status.Error(codes.FailedPrecondition, "invalid state transition from enrolled to authorized: device must be in authorizing state"), true},
		{"other state", status.Error(codes.FailedPrecondition, "invalid state transition from enrolling to authorized: device must be in authorizing state"), false},
		{"not running", status.Error(codes.FailedPrecondition, "PXE service not running"), false},
		{"enforcement", status.Error(codes.FailedPrecondition, "network enforcement required"), false},
		{"other code", status.Error(codes.Internal, "invalid state transition from enrolled to authorized"), false},
	}
	for _, c := range cases {
		if got := refusedAsEnrolled(c.err); got != c.want {
			t.Errorf("%s: refusedAsEnrolled = %v, want %v", c.name, got, c.want)
		}
	}
}
