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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/trust"
)

// enrolledCore returns a core whose device already carries record and whose
// BMC serves served, and the device the ceremony stamps.
func enrolledCore(t *testing.T, record *entities.BMCEnrollment, served *x509.Certificate) (*enrollCore, *entities.Device) {
	t.Helper()
	dev := &entities.Device{ID: 1, BMCEnrollment: record}
	core := minimalCore(t)
	core.deviceLoader = func(context.Context, uint64) (*entities.Device, error) { return dev, nil }
	core.certFetcher = &fakeCertFetcher{cert: served}
	return core, dev
}

// platformRecord is the record of an enrollment that deployed cert.
func platformRecord(cert *x509.Certificate) *entities.BMCEnrollment {
	return &entities.BMCEnrollment{
		EnrolledAt:        time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Host:              "192.0.2.5",
		Port:              443,
		PinSPKISHA256:     certSPKISHA256(cert),
		CertSerial:        "4242",
		CertNotAfter:      time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC),
		DNSName:           "node-01-bmc.internal.",
		TLSAPublished:     true,
		FactoryCertSHA256: "factory-fingerprint",
	}
}

// TestRunEnrollCore_ReenrollKeepsRecord proves that a second ceremony that
// skips certificate replacement and DNS keeps what the first one recorded.
func TestRunEnrollCore_ReenrollKeepsRecord(t *testing.T) {
	cert := testIssuedCertificate()
	for _, tc := range []struct {
		name  string
		fetch bool
	}{{"certificate captured", true}, {"no certificate fetcher", false}} {
		t.Run(tc.name, func(t *testing.T) {
			before := platformRecord(cert)
			core, dev := enrolledCore(t, platformRecord(cert), cert)
			if !tc.fetch {
				core.certFetcher = nil
			}
			if _, err := runEnrollCore(context.Background(), 1, "192.0.2.5", "192.0.2.5:443", "internal.", enrollmentFlags{}, core); err != nil {
				t.Fatalf("runEnrollCore: %v", err)
			}
			got := *dev.BMCEnrollment
			if !got.EnrolledAt.After(before.EnrolledAt) {
				t.Errorf("EnrolledAt = %v, want a new time", got.EnrolledAt)
			}
			got.EnrolledAt = before.EnrolledAt
			if got != *before {
				t.Errorf("record = %+v, want %+v", got, *before)
			}
		})
	}
}

// TestRunEnrollCore_ReenrollOtherCertificate proves that the serial, expiry and
// TLSA state of a certificate the BMC no longer serves are not kept.
func TestRunEnrollCore_ReenrollOtherCertificate(t *testing.T) {
	served := testIssuedCertificate()
	core, dev := enrolledCore(t, platformRecord(testIssuedCertificate()), served)
	if _, err := runEnrollCore(context.Background(), 1, "192.0.2.5", "192.0.2.5:443", "internal.", enrollmentFlags{}, core); err != nil {
		t.Fatalf("runEnrollCore: %v", err)
	}
	got := dev.BMCEnrollment
	if got.PinSPKISHA256 != certSPKISHA256(served) || got.FactoryCertSHA256 != bmc.CertDERSHA256Hex(served) {
		t.Errorf("pin = %q, factory = %q, want those of the served certificate", got.PinSPKISHA256, got.FactoryCertSHA256)
	}
	if got.CertSerial != "" || !got.CertNotAfter.IsZero() || got.TLSAPublished {
		t.Errorf("record = %+v, want no serial, expiry or TLSA state", got)
	}
	if got.DNSName != "node-01-bmc.internal." {
		t.Errorf("DNSName = %q, want the registered name", got.DNSName)
	}
}

// TestRunEnrollCore_ReenrollReplacesCertificate proves that a replacement
// records the new certificate and keeps the first factory fingerprint.
func TestRunEnrollCore_ReenrollReplacesCertificate(t *testing.T) {
	old, leaf := testIssuedCertificate(), testIssuedCertificate()
	core, dev := enrolledCore(t, platformRecord(old), old)
	core.certIssuer = func(context.Context) (*x509.Certificate, []byte, []byte, error) {
		return leaf, []byte("leaf"), nil, nil
	}
	if _, err := runEnrollCore(context.Background(), 1, "192.0.2.5", "192.0.2.5:443", "internal.", enrollmentFlags{ReplaceCertificate: true}, core); err != nil {
		t.Fatalf("runEnrollCore: %v", err)
	}
	got := dev.BMCEnrollment
	if got.PinSPKISHA256 != certSPKISHA256(leaf) || got.CertSerial != leaf.SerialNumber.String() || !got.CertNotAfter.Equal(leaf.NotAfter) {
		t.Errorf("record = %+v, want the new certificate", got)
	}
	if got.TLSAPublished {
		t.Error("TLSAPublished = true, want false: no record was published for the new certificate")
	}
	if got.FactoryCertSHA256 != "factory-fingerprint" {
		t.Errorf("FactoryCertSHA256 = %q, want the fingerprint of the first enrollment", got.FactoryCertSHA256)
	}
}

// TestRunEnrollCore_ReenrollOtherDNSName proves that a new DNS name does not
// inherit the TLSA state of the old one.
func TestRunEnrollCore_ReenrollOtherDNSName(t *testing.T) {
	cert := testIssuedCertificate()
	core, dev := enrolledCore(t, platformRecord(cert), cert)
	core.dnsRegister = func(context.Context, string, string, string) (string, error) {
		return "node-02-bmc.internal.", nil
	}
	if _, err := runEnrollCore(context.Background(), 1, "192.0.2.5", "192.0.2.5:443", "internal.", enrollmentFlags{DNSRegister: true}, core); err != nil {
		t.Fatalf("runEnrollCore: %v", err)
	}
	if got := dev.BMCEnrollment; got.DNSName != "node-02-bmc.internal." || got.TLSAPublished || got.CertSerial != "4242" {
		t.Errorf("record = %+v, want the new name, no TLSA state and the kept serial", got)
	}
}

// TestRunEnrollCore_DNSRegisterErrorText proves that a DNS failure is reported
// as one, with the reason a host name cannot be registered.
func TestRunEnrollCore_DNSRegisterErrorText(t *testing.T) {
	cause := errors.New("record refused")
	for _, tc := range []struct {
		host string
		hint bool
	}{{"bmc-1.example.internal", true}, {"192.0.2.5", false}, {"2001:db8::5", false}} {
		t.Run(tc.host, func(t *testing.T) {
			core := minimalCore(t)
			core.dnsRegister = func(context.Context, string, string, string) (string, error) { return "", cause }
			_, err := runEnrollCore(context.Background(), 1, tc.host, "endpoint:443", "internal.", enrollmentFlags{DNSRegister: true}, core)
			if !errors.Is(err, cause) {
				t.Fatalf("err = %v, want it to wrap the cause", err)
			}
			if msg := err.Error(); !strings.Contains(msg, "DNS registration") || strings.Contains(msg, "credential store") {
				t.Errorf("error = %q, want a DNS registration failure", msg)
			}
			if got := strings.Contains(err.Error(), "needs its IP address"); got != tc.hint {
				t.Errorf("host name hint = %v, want %v: %v", got, tc.hint, err)
			}
		})
	}
}

// TestBMCCeremony_UnusableTrustConfig proves that enrollment and restore name
// the setting that stops the trust resolver, here an unreadable pin file of
// the bootstrap class while the BMC class is valid.
func TestBMCCeremony_UnusableTrustConfig(t *testing.T) {
	pinFile := filepath.Join(t.TempDir(), "missing-pin")
	newApp := func() *App {
		return &App{
			Logger: logging.DefaultLogger(),
			TrustConfig: &trust.Config{
				Bootstrap: &trust.ScopeConfig{
					Strategies: []trust.Strategy{trust.StrategySPKI},
					SPKI:       &trust.SPKIConfig{PinFile: pinFile},
				},
				BMC: &trust.ScopeConfig{Strategies: []trust.Strategy{trust.StrategySPKI}},
			},
		}
	}
	for name, run := range map[string]func() error{
		"enroll": func() error {
			_, err := newApp().EnrollBMC(context.Background(), 1, &bmc.Config{Address: "192.0.2.5"}, nil)
			return err
		},
		"restore": func() error {
			_, err := newApp().RestoreBMC(context.Background(), 1, &bmc.Config{Address: "192.0.2.5"})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := run()
			var invalid *trust.ErrInvalidConfig
			if !errors.As(err, &invalid) || invalid.Field != "spki.pin-file" {
				t.Fatalf("err = %v, want the trust configuration error", err)
			}
			if msg := err.Error(); !strings.Contains(msg, pinFile) || strings.Contains(msg, "BootstrapTrust") {
				t.Errorf("error = %q, want it to name %s", msg, pinFile)
			}
			var none ErrBMCEnrollNoTrustResolver
			if !errors.As(err, &none) {
				t.Errorf("err type = %T, want it to match ErrBMCEnrollNoTrustResolver", err)
			}
		})
	}
}
