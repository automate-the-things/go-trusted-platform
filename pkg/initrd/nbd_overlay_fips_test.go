//go:build fips

package initrd

import (
	"context"
	"errors"
	"testing"
)

// TestNBDOverlayAttach_FIPSRefused proves a FIPS build refuses the
// diskless-nbd attach with a typed error and runs no step: there is no
// WireGuard overlay, and plain NBD outside it would be cleartext.
func TestNBDOverlayAttach_FIPSRefused(t *testing.T) {
	r, steps := newOverlayRecorder("")
	_, err := AttachNBDOverlay(context.Background(), steps)
	if !errors.Is(err, ErrNBDOverlayUnavailable) {
		t.Fatalf("error = %v, want ErrNBDOverlayUnavailable", err)
	}
	if len(r.calls) != 0 {
		t.Errorf("ran %v in a FIPS build, want nothing", r.calls)
	}
}
