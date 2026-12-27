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

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

var errNoTPMDevice = errors.New("no tpm device")

// swapOpenLinuxTPM replaces the device open for one test and records the
// paths it was asked to open.
func swapOpenLinuxTPM(t *testing.T) *[]string {
	t.Helper()
	orig := openLinuxTPM
	var paths []string
	openLinuxTPM = func(path string) (transport.TPMCloser, error) {
		paths = append(paths, path)
		return nil, errNoTPMDevice
	}
	t.Cleanup(func() { openLinuxTPM = orig })
	return &paths
}

func TestPlatformLUKSTPMOpener_NonDeviceIsNil(t *testing.T) {
	for _, dev := range []string{"", "auto", "/run/swtpm/sock", "simulator", "dev/tpmrm0"} {
		if o := PlatformLUKSTPMOpener(dev); o != nil {
			t.Errorf("PlatformLUKSTPMOpener(%q) = %T, want nil", dev, o)
		}
	}
}

func TestPlatformLUKSTPMOpener_OpensThePlatformDevice(t *testing.T) {
	paths := swapOpenLinuxTPM(t)
	o := PlatformLUKSTPMOpener("/dev/tpmrm0")
	if o == nil {
		t.Fatal("PlatformLUKSTPMOpener(/dev/tpmrm0) = nil, want an opener")
	}
	_, err := o.Open(context.Background())
	if !errors.Is(err, ErrLUKSTPMNoTransport) || !errors.Is(err, errNoTPMDevice) {
		t.Errorf("Open error = %v, want ErrLUKSTPMNoTransport wrapping the device error", err)
	}
	if len(*paths) != 1 || (*paths)[0] != "/dev/tpmrm0" {
		t.Errorf("opened %v, want [/dev/tpmrm0]", *paths)
	}
}

func TestPlatformTPMDevicePath(t *testing.T) {
	cases := map[string]string{
		"/dev/tpmrm0":          "/dev/tpmrm0",
		"/dev/tpm-no-such-999": "/dev/tpm-no-such-999",
		"/run/swtpm/sock":      "",
		"":                     "",
	}
	for in, want := range cases {
		if got := platformTPMDevicePath(in); got != want {
			t.Errorf("platformTPMDevicePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWithPlatformLUKSTPMHandler_WiresTheSealerOnTheDevice(t *testing.T) {
	paths := swapOpenLinuxTPM(t)
	b := NewLUKSBackend(logging.DefaultLogger(), WithPlatformLUKSTPMHandler("/dev/tpmrm0"))
	if b.tpm == nil {
		t.Fatal("TPM handler unset, want the platform sealer")
	}
	if _, _, err := b.tpm.Seal(context.Background(), "0x81000100", []int32{7}); err == nil {
		t.Error("Seal on a device that fails to open succeeded, want an error")
	}
	if len(*paths) == 0 || (*paths)[0] != "/dev/tpmrm0" {
		t.Errorf("Seal opened %v, want /dev/tpmrm0", *paths)
	}
}

func TestWithPlatformLUKSTPMHandler_NonDeviceLeavesItUnwired(t *testing.T) {
	b := NewLUKSBackend(logging.DefaultLogger(), WithPlatformLUKSTPMHandler("/run/swtpm/sock"))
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
	b := NewLUKSBackend(nil, WithLUKSTPMHandler(own), WithPlatformLUKSTPMHandler("/dev/tpmrm0"))
	if b.tpm != LUKSTPMHandler(own) {
		t.Errorf("TPM handler = %T, want the earlier handler", b.tpm)
	}
}

func TestWireSDKBackends_PlatformTPMHandlerThroughLUKSOptions(t *testing.T) {
	swapDefaultLUKSFIDO2Handler(t, func(*logging.Logger) (LUKSFIDO2EnrollingHandler, error) {
		return nil, errNoTPMDevice
	})
	src := SDKBackendSources{
		SDK:         &fakeQuicbaasClient{},
		LUKSOptions: []LUKSBackendOption{WithPlatformLUKSTPMHandler("/dev/tpmrm0")},
	}
	target := &recordingSDKTarget{}
	if err := WireSDKBackends(target, src, logging.DefaultLogger()); err != nil {
		t.Fatalf("WireSDKBackends: %v", err)
	}
	b, ok := target.luks.(*LUKSBackend)
	if !ok || b == nil || b.tpm == nil {
		t.Fatalf("LUKS backend %T has no TPM handler, want the platform sealer", target.luks)
	}
}
