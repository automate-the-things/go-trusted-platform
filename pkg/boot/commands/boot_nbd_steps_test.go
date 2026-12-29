package commands

import (
	"testing"

	platforminitrd "github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
)

// TestDisklessNBDSteps_ConfigFetchUsesEnrollIdentity proves boot wires the
// enroll-01 step and the device configuration step together: the
// configuration is fetched with the IDevID that same enroll step keeps.
func TestDisklessNBDSteps_ConfigFetchUsesEnrollIdentity(t *testing.T) {
	steps := disklessNBDSteps()
	if _, ok := steps.Network.(*platforminitrd.CommandProvisioningNetwork); !ok {
		t.Errorf("Network = %T, want *CommandProvisioningNetwork", steps.Network)
	}
	enroll, ok := steps.Enroll.(*platforminitrd.ACMEIdentityEnroll)
	if !ok {
		t.Fatalf("Enroll = %T, want *ACMEIdentityEnroll", steps.Enroll)
	}
	cfg, ok := steps.Config.(*platforminitrd.DeliveredDeviceConfig)
	if !ok {
		t.Fatalf("Config = %T, want *DeliveredDeviceConfig", steps.Config)
	}
	if cfg.Identity != enroll {
		t.Errorf("device configuration step does not use the enroll-01 step's identity")
	}
	if _, ok := cfg.Fetcher.(*platforminitrd.HTTPDeviceConfigFetcher); !ok {
		t.Errorf("Config.Fetcher = %T, want the IDevID mTLS *HTTPDeviceConfigFetcher", cfg.Fetcher)
	}
}

// TestDisklessNBDSteps_OverlayIsKernelWireGuard proves boot wires the overlay
// step to the kernel WireGuard tunnel, so the attach no longer stops at an
// unwired overlay.
func TestDisklessNBDSteps_OverlayIsKernelWireGuard(t *testing.T) {
	steps := disklessNBDSteps()
	if _, ok := steps.Overlay.(*platforminitrd.WireGuardOverlayTunnel); !ok {
		t.Fatalf("Overlay = %T, want *WireGuardOverlayTunnel", steps.Overlay)
	}
}

// TestDisklessNBDSteps_NBDIsKernelDriver proves boot wires the last step,
// plain kernel NBD inside the overlay, so every step of the attach is set.
func TestDisklessNBDSteps_NBDIsKernelDriver(t *testing.T) {
	steps := disklessNBDSteps()
	if _, ok := steps.NBD.(*platforminitrd.KernelNBDAttacher); !ok {
		t.Fatalf("NBD = %T, want *KernelNBDAttacher", steps.NBD)
	}
}
