//go:build nbd && fips

package installer

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
)

// realAttachNBDOverlay is the build's own attach, which refuses in FIPS.
var realAttachNBDOverlay = attachNBDOverlay

// A FIPS build has no WireGuard overlay, so initrd.AttachNBDOverlay refuses
// before any step. The installer's attach tests exercise the installer's own
// wiring (enroll step, device check, no disk touched on failure), so in this
// build they run through driveNBDOverlaySteps, which runs the steps in the
// same order and stops at the first failure.
func init() { attachNBDOverlay = driveNBDOverlaySteps }

func driveNBDOverlaySteps(ctx context.Context, steps initrd.NBDOverlaySteps) (string, error) {
	if err := steps.Network.Up(ctx); err != nil {
		return "", &initrd.NBDOverlayStepError{Step: initrd.NBDOverlayStepNetwork, Err: err}
	}
	if err := steps.Enroll.Enroll(ctx); err != nil {
		return "", &initrd.NBDOverlayStepError{Step: initrd.NBDOverlayStepEnroll, Err: err}
	}
	cfg, err := steps.Config.Fetch(ctx)
	if err != nil {
		return "", &initrd.NBDOverlayStepError{Step: initrd.NBDOverlayStepConfig, Err: err}
	}
	if err := steps.Overlay.Up(cfg.Tunnel); err != nil {
		return "", &initrd.NBDOverlayStepError{Step: initrd.NBDOverlayStepOverlay, Err: err}
	}
	dev, err := steps.NBD.Attach(ctx, cfg.Tunnel.Name, cfg.NBDServer, cfg.Export)
	if err != nil {
		return "", &initrd.NBDOverlayStepError{Step: initrd.NBDOverlayStepNBD, Err: err}
	}
	return dev, nil
}

// TestInstall_DisklessNBD_FIPSAttachRefused proves the installer's attach in
// a FIPS build is the refusing one: no step runs.
func TestInstall_DisklessNBD_FIPSAttachRefused(t *testing.T) {
	steps := &overlaySteps{device: nbdTargetDevice}
	s := steps.steps()
	s.Enroll = &initrd.ACMEIdentityEnroll{}
	if _, err := realAttachNBDOverlay(context.Background(), s); !errors.Is(err, initrd.ErrNBDOverlayUnavailable) {
		t.Fatalf("error = %v, want initrd.ErrNBDOverlayUnavailable", err)
	}
	if len(steps.order) != 0 {
		t.Errorf("ran %v in a FIPS build, want nothing", steps.order)
	}
}
