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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

func trustTestLeaf(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(4242),
		Subject:      pkix.Name{CommonName: "node-01-bmc.internal"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

type trustTestRecorder struct {
	prePublished []string
	pins         []string
	saved        []*entities.Device
}

func newTrustTestCore(rec *trustTestRecorder, devs []*entities.Device) *bmcCertTrust {
	return &bmcCertTrust{
		zone: "internal.",
		prePublish: func(_ context.Context, _ *x509.Certificate, hostname string, port uint16, zone string) error {
			rec.prePublished = append(rec.prePublished, hostname+"|"+zone)
			if port != 443 {
				return errors.New("port")
			}
			return nil
		},
		pinUpdater: func(_ context.Context, host string, port int, spki, _ string) error {
			rec.pins = append(rec.pins, host+"|"+spki)
			return nil
		},
		devices: func(context.Context) ([]*entities.Device, error) { return devs, nil },
		saveDevice: func(_ context.Context, d *entities.Device) error {
			rec.saved = append(rec.saved, d)
			return nil
		},
	}
}

func trustTestDevices() []*entities.Device {
	return []*entities.Device{
		{ID: 1, BMCEnrollment: &entities.BMCEnrollment{Host: "10.0.0.9", DNSName: "other-bmc.internal.", PinSPKISHA256: "keep"}},
		{ID: 2, BMCEnrollment: &entities.BMCEnrollment{Host: "10.0.0.5", DNSName: "node-01-bmc.internal.", PinSPKISHA256: "old"}},
	}
}

func TestBMCCertTrust_BeforeReplacePrePublishesTLSAForTheProfileHost(t *testing.T) {
	rec := &trustTestRecorder{}
	core := newTrustTestCore(rec, trustTestDevices())
	cfg := &bmc.Config{Address: "10.0.0.5"}

	if err := core.BeforeReplace(context.Background(), 7, cfg, trustTestLeaf(t)); err != nil {
		t.Fatalf("BeforeReplace: %v", err)
	}
	if len(rec.prePublished) != 1 || rec.prePublished[0] != "node-01-bmc.internal|internal." {
		t.Fatalf("pre-published = %v", rec.prePublished)
	}
	if len(rec.pins) != 0 || len(rec.saved) != 0 {
		t.Fatalf("BeforeReplace moved the pin or the enrollment: pins=%v saved=%d", rec.pins, len(rec.saved))
	}
}

func TestBMCCertTrust_BeforeReplaceSkipsUnenrolledHost(t *testing.T) {
	rec := &trustTestRecorder{}
	core := newTrustTestCore(rec, trustTestDevices())
	if err := core.BeforeReplace(context.Background(), 7, &bmc.Config{Address: "10.9.9.9"}, trustTestLeaf(t)); err != nil {
		t.Fatalf("BeforeReplace: %v", err)
	}
	if len(rec.prePublished) != 0 {
		t.Fatalf("pre-published for an unenrolled host: %v", rec.prePublished)
	}
}

func TestBMCCertTrust_BeforeReplaceAbortsOnDeviceLookupError(t *testing.T) {
	rec := &trustTestRecorder{}
	core := newTrustTestCore(rec, nil)
	core.devices = func(context.Context) ([]*entities.Device, error) { return nil, errors.New("registry down") }
	if err := core.BeforeReplace(context.Background(), 7, &bmc.Config{Address: "10.0.0.5"}, trustTestLeaf(t)); err == nil {
		t.Fatal("BeforeReplace succeeded with the device registry down")
	}
}

func TestBMCCertTrust_AfterReplaceMovesPinAndEnrollment(t *testing.T) {
	rec := &trustTestRecorder{}
	devs := trustTestDevices()
	core := newTrustTestCore(rec, devs)
	leaf := trustTestLeaf(t)

	if err := core.AfterReplace(context.Background(), 7, &bmc.Config{Address: "10.0.0.5"}, leaf); err != nil {
		t.Fatalf("AfterReplace: %v", err)
	}
	spki := certSPKISHA256(leaf)
	if len(rec.pins) != 1 || rec.pins[0] != "10.0.0.5|"+spki {
		t.Fatalf("pins = %v", rec.pins)
	}
	if len(rec.saved) != 1 || rec.saved[0].ID != 2 {
		t.Fatalf("saved = %v", rec.saved)
	}
	enr := devs[1].BMCEnrollment
	if enr.PinSPKISHA256 != spki || enr.CertSerial != "4242" || !enr.CertNotAfter.Equal(leaf.NotAfter) {
		t.Fatalf("enrollment not moved: %+v", enr)
	}
	if devs[0].BMCEnrollment.PinSPKISHA256 != "keep" {
		t.Fatal("another BMC's enrollment was changed")
	}
}

func TestBMCCertTrust_AfterReplaceReportsPinErrorAndStillMovesEnrollment(t *testing.T) {
	rec := &trustTestRecorder{}
	devs := trustTestDevices()
	core := newTrustTestCore(rec, devs)
	pinErr := errors.New("pin store down")
	core.pinUpdater = func(context.Context, string, int, string, string) error { return pinErr }

	err := core.AfterReplace(context.Background(), 7, &bmc.Config{Address: "10.0.0.5"}, trustTestLeaf(t))
	if !errors.Is(err, pinErr) {
		t.Fatalf("AfterReplace err = %v, want the pin error", err)
	}
	if len(rec.saved) != 1 {
		t.Fatalf("enrollment not saved after a pin failure: saved=%d", len(rec.saved))
	}
}

func TestApp_BMCCertTrustTransitionIsWired(t *testing.T) {
	var tr bmc.CertTrustTransition = (&App{}).BMCCertTrustTransition()
	if tr == nil {
		t.Fatal("BMCCertTrustTransition returned nil")
	}
}
