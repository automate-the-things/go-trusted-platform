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

package backends

import (
	"context"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2/transport"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	luks "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/luks"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

var errNoTPMDevice = errors.New("no tpm device")

// stubPlatformTPM is a luks.TPMSealUnsealer standing in for the platform
// TPM. Every operation answers err (errNoTPMDevice by default) and records
// that it was reached; it never touches a real TPM.
type stubPlatformTPM struct {
	err     error
	reached int
}

var _ luks.TPMSealUnsealer = (*stubPlatformTPM)(nil)

func (s *stubPlatformTPM) fail() error {
	s.reached++
	if s.err != nil {
		return s.err
	}
	return errNoTPMDevice
}

func (s *stubPlatformTPM) Seal(context.Context, []byte, *xkmssdk.SealOptions) (*xkmssdk.SealedData, error) {
	return nil, s.fail()
}

func (s *stubPlatformTPM) Unseal(context.Context, *xkmssdk.SealedData, *xkmssdk.UnsealOptions) ([]byte, error) {
	return nil, s.fail()
}

func (s *stubPlatformTPM) PlatformSRKAttributes() (*xkmssdk.KeyAttributes, error) {
	return nil, s.fail()
}

func (s *stubPlatformTPM) SSRKAttributes() (*xkmssdk.KeyAttributes, error) {
	return nil, s.fail()
}

func (s *stubPlatformTPM) Transport() transport.TPM { return nil }

func TestWithPlatformLUKSTPMHandler_WiresTheSealerOnThePlatformTPM(t *testing.T) {
	tpm := &stubPlatformTPM{}
	b := NewLUKSBackend(logging.DefaultLogger(), WithPlatformLUKSTPMHandler(tpm))
	if b.tpm == nil {
		t.Fatal("TPM handler unset, want the platform sealer")
	}
	if _, _, err := b.tpm.Seal(context.Background(), "", []int32{7}); err == nil {
		t.Error("Seal on a TPM that refuses every operation succeeded, want an error")
	}
	if tpm.reached == 0 {
		t.Error("Seal never reached the platform TPM")
	}
}

func TestWithPlatformLUKSTPMHandler_NilTPMLeavesItUnwired(t *testing.T) {
	b := NewLUKSBackend(logging.DefaultLogger(), WithPlatformLUKSTPMHandler(nil))
	if b.tpm != nil {
		t.Errorf("TPM handler = %T, want unset", b.tpm)
	}
	_, err := b.EnrollTPM(context.Background(), &daemon.LUKSEnrollTPMRequest{Device: "/dev/null"})
	if !errors.Is(err, ErrLUKSTPMNotWired) {
		t.Errorf("EnrollTPM error = %v, want ErrLUKSTPMNotWired", err)
	}
}

func TestWithPlatformLUKSTPMHandler_KeepsAnEarlierHandler(t *testing.T) {
	own := &stubTPMSealer{}
	tpm := &stubPlatformTPM{}
	b := NewLUKSBackend(nil, WithLUKSTPMHandler(own), WithPlatformLUKSTPMHandler(tpm))
	if b.tpm != LUKSTPMHandler(own) {
		t.Errorf("TPM handler = %T, want the earlier handler", b.tpm)
	}
}

func TestWireSDKBackends_PlatformTPMHandlerThroughLUKSOptions(t *testing.T) {
	swapDefaultLUKSFIDO2Handler(t, func(*logging.Logger) (LUKSFIDO2EnrollingHandler, error) {
		return nil, errNoTPMDevice
	})
	wire := func(t *testing.T, tpm luks.TPMSealUnsealer) *LUKSBackend {
		t.Helper()
		src := SDKBackendSources{
			SDK:         &fakeQuicbaasClient{},
			LUKSOptions: []LUKSBackendOption{WithPlatformLUKSTPMHandler(tpm)},
		}
		target := &recordingSDKTarget{}
		if err := WireSDKBackends(target, src, logging.DefaultLogger()); err != nil {
			t.Fatalf("WireSDKBackends: %v", err)
		}
		b, ok := target.luks.(*LUKSBackend)
		if !ok || b == nil {
			t.Fatalf("LUKS backend = %T, want *LUKSBackend", target.luks)
		}
		return b
	}
	t.Run("platform TPM wires the sealer", func(t *testing.T) {
		if b := wire(t, &stubPlatformTPM{}); b.tpm == nil {
			t.Fatal("LUKS backend has no TPM handler, want the platform sealer")
		}
	})
	t.Run("no platform TPM keeps the default", func(t *testing.T) {
		if b := wire(t, nil); b.tpm != nil {
			t.Fatalf("TPM handler = %T, want unset", b.tpm)
		}
	})
}
