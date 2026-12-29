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

package app

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// ipmiPortConfig is the IPMI service on a UDP port of its own at
// sharedBMCHost, with an account named after that port.
func ipmiPortConfig(port int) *bmc.Config {
	return &bmc.Config{
		Address: sharedBMCHost, Port: port, Protocol: bmc.ProtocolIPMI,
		Username: fmt.Sprintf("udp-%d", port), Password: enrollTestPassword,
	}
}

// ipmiEnrolledAt is a device enrolled at the IPMI service on a UDP port of
// its own.
func ipmiEnrolledAt(id uint64, host string, port int) *entities.Device {
	dev := enrolledAt(id, host, port)
	dev.BMCEnrollment.IPMIPort = true
	return dev
}

// An IPMI service on a UDP port and a Redfish service on the TCP port of the
// same number are two controllers: each enrollment records a device of its
// own and stores an account of its own.
func TestEnrollBMC_IPMIAndRedfishOnOnePortNumber(t *testing.T) {
	ctx := context.Background()
	for _, port := range []int{8443, 443} {
		t.Run(fmt.Sprint(port), func(t *testing.T) {
			a := sharedHostHarness(t)
			if err := enrollShared(a, port, 1); err != nil {
				t.Fatalf("enroll Redfish: %v", err)
			}
			off := false
			opts := func(id uint64) *BMCEnrollOptions {
				return &BMCEnrollOptions{DeviceID: id, DNSRegister: &off, DANEPublish: &off}
			}
			_, err := a.EnrollBMC(ctx, 99, ipmiPortConfig(port), opts(1))
			var mismatch bmc.ErrEnrollDeviceHostMismatch
			if !errors.As(err, &mismatch) || mismatch.Host != fmt.Sprintf("%s:udp-%d", sharedBMCHost, port) {
				t.Fatalf("enroll IPMI on the Redfish device: err = %v, want ErrEnrollDeviceHostMismatch", err)
			}
			// The second time the device is found by its controller.
			for _, id := range []uint64{2, 0} {
				if _, err := a.EnrollBMC(ctx, 99, ipmiPortConfig(port), opts(id)); err != nil {
					t.Fatalf("enroll IPMI on device %d: %v", id, err)
				}
			}
			for id, ipmi := range map[uint64]bool{1: false, 2: true} {
				dev, err := a.loadDeviceForEnroll(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				if e := dev.BMCEnrollment; e == nil || e.Port != port || e.IPMIPort != ipmi {
					t.Errorf("device %d enrollment = %+v, want port %d, IPMI %t", id, e, port, ipmi)
				}
			}

			store := a.BMCCredentialStore()
			assertAccount(t, store, port)
			creds, err := store.Get(ctx, bmc.ConfigCredentialName(ipmiPortConfig(port)))
			if err != nil {
				t.Fatalf("IPMI account: %v", err)
			}
			defer creds.Destroy()
			if want := fmt.Sprintf("udp-%d", port); creds.Username != want {
				t.Errorf("IPMI account = %q, want %q", creds.Username, want)
			}
			if want := fmt.Sprintf("%s:udp-%d", sharedBMCHost, port); creds.Controller != want {
				t.Errorf("IPMI account owner = %q, want %q", creds.Controller, want)
			}
		})
	}
}

// The lookups that go from a controller to its device or account keep an
// IPMI port and an HTTPS port of the same number apart.
func TestBMCControllers_IPMIPortIsNotTheHTTPSPort(t *testing.T) {
	ctx := context.Background()
	for _, port := range []int{8443, 443} {
		redfish := bmcControllerPort(&bmc.Config{Address: sharedBMCHost, Port: port, Protocol: bmc.ProtocolRedfish})
		ipmi := bmcControllerPort(ipmiPortConfig(port))
		both := fixedControllers([]*entities.Device{
			enrolledAt(1, sharedBMCHost, port), ipmiEnrolledAt(2, sharedBMCHost, port),
		}, nil)
		for controller, want := range map[int]uint64{redfish: 1, ipmi: 2} {
			dev, err := both.enrolledDevice(ctx, sharedBMCHost, controller)
			if err != nil || dev == nil || dev.ID != want {
				t.Errorf("port %s: device = %v, %v; want %d", bmcPortName(controller), dev, err, want)
			}
		}

		profile := ipmiProfile(1, sharedBMCHost)
		profile.BMC.Port = port
		for name, controllers := range map[string]bmcControllers{
			"profile":    fixedControllers(nil, []*entities.DeviceProfile{profile}),
			"enrollment": fixedControllers([]*entities.Device{ipmiEnrolledAt(2, sharedBMCHost, port)}, nil),
		} {
			if err := controllers.checkBareAccount(ctx, sharedBMCHost, nil); !errors.As(err, new(errBMCAccountOwnerUnknown)) {
				t.Errorf("%s of IPMI on %d: err = %v, want errBMCAccountOwnerUnknown", name, port, err)
			}
		}
	}
	// IPMI on the standard port shares the controller on 443.
	if got := bmcControllerPort(ipmiPortConfig(623)); got != bmcHTTPSPort {
		t.Errorf("IPMI on 623: controller port = %d, want %d", got, bmcHTTPSPort)
	}
}

// No HTTPS service is known for an IPMI service on a UDP port of its own, so
// each operation on its web certificate is refused before anything is
// stored, issued, published or changed.
func TestBMCCertificate_IPMIOnItsOwnPortRefused(t *testing.T) {
	ctx := context.Background()
	assertPortRefused := func(t *testing.T, err error) {
		t.Helper()
		var invalid bmc.ErrInvalidConfig
		if !errors.As(err, &invalid) || invalid.Field != "port" {
			t.Fatalf("err = %v, want ErrInvalidConfig on the port", err)
		}
	}
	certConfig := func() *bmc.Config {
		cfg := ipmiPortConfig(8443)
		with := minimalCertConfig("bmc01.internal")
		cfg.Certificate, cfg.Key = with.Certificate, with.Key
		return cfg
	}

	t.Run("issue", func(t *testing.T) {
		ca := &fakeLocalCA{}
		published := false
		_, err := issueBMCCertificateCore(ctx, "1", certConfig(), issueBMCCertificateOptions{
			LocalCAIssuer: ca,
			OnCertIssued:  func(context.Context, *x509.Certificate) error { published = true; return nil },
		})
		assertPortRefused(t, err)
		if ca.callCnt != 0 || published {
			t.Errorf("certificates issued = %d, published = %t; want none", ca.callCnt, published)
		}
	})
	t.Run("enroll", func(t *testing.T) {
		a := sharedHostHarness(t)
		_, err := a.EnrollBMC(ctx, 99, certConfig(), &BMCEnrollOptions{DeviceID: 1})
		assertPortRefused(t, err)
		if _, err := a.BMCCredentialStore().Get(ctx, bmc.ConfigCredentialName(certConfig())); !errors.As(err, new(bmc.ErrCredentialsNotFound)) {
			t.Errorf("account after the refusal: err = %v, want ErrCredentialsNotFound", err)
		}
		if dev, err := a.loadDeviceForEnroll(ctx, 1); err != nil || dev.BMCEnrollment != nil {
			t.Errorf("device = %+v, %v; want no enrollment", dev, err)
		}
	})
	t.Run("restore", func(t *testing.T) {
		a := sharedHostHarness(t)
		if err := a.saveDeviceForEnroll(ctx, ipmiEnrolledAt(1, sharedBMCHost, 8443)); err != nil {
			t.Fatal(err)
		}
		_, err := a.RestoreBMC(ctx, 99, ipmiPortConfig(8443))
		assertPortRefused(t, err)
		if dev, err := a.loadDeviceForEnroll(ctx, 1); err != nil || dev.BMCEnrollment == nil || !dev.BMCEnrollment.IPMIPort {
			t.Errorf("device = %+v, %v; want its enrollment unchanged", dev, err)
		}
	})
}
