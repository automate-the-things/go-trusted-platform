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
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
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
		controllers: bmcControllers{devices: func(context.Context) ([]*entities.Device, error) { return devs, nil }},
		saveDevice: func(_ context.Context, d *entities.Device) error {
			rec.saved = append(rec.saved, d)
			return nil
		},
	}
}

func trustTestDevices() []*entities.Device {
	return []*entities.Device{
		{ID: 1, BMCEnrollment: &entities.BMCEnrollment{Host: "192.0.2.9", DNSName: "other-bmc.internal.", PinSPKISHA256: "keep"}},
		{ID: 2, BMCEnrollment: &entities.BMCEnrollment{Host: "192.0.2.5", DNSName: "node-01-bmc.internal.", PinSPKISHA256: "old"}},
	}
}

func TestBMCCertTrust_BeforeReplacePrePublishesTLSAForTheProfileHost(t *testing.T) {
	rec := &trustTestRecorder{}
	core := newTrustTestCore(rec, trustTestDevices())
	cfg := &bmc.Config{Address: "192.0.2.5"}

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
	if err := core.BeforeReplace(context.Background(), 7, &bmc.Config{Address: "203.0.113.9"}, trustTestLeaf(t)); err != nil {
		t.Fatalf("BeforeReplace: %v", err)
	}
	if len(rec.prePublished) != 0 {
		t.Fatalf("pre-published for an unenrolled host: %v", rec.prePublished)
	}
}

func TestBMCCertTrust_BeforeReplaceAbortsOnDeviceLookupError(t *testing.T) {
	rec := &trustTestRecorder{}
	core := newTrustTestCore(rec, nil)
	core.controllers.devices = func(context.Context) ([]*entities.Device, error) { return nil, errors.New("registry down") }
	if err := core.BeforeReplace(context.Background(), 7, &bmc.Config{Address: "192.0.2.5"}, trustTestLeaf(t)); err == nil {
		t.Fatal("BeforeReplace succeeded with the device registry down")
	}
}

func TestBMCCertTrust_AfterReplaceMovesPinAndEnrollment(t *testing.T) {
	rec := &trustTestRecorder{}
	devs := trustTestDevices()
	core := newTrustTestCore(rec, devs)
	leaf := trustTestLeaf(t)

	if err := core.AfterReplace(context.Background(), 7, &bmc.Config{Address: "192.0.2.5"}, leaf); err != nil {
		t.Fatalf("AfterReplace: %v", err)
	}
	spki := certSPKISHA256(leaf)
	if len(rec.pins) != 1 || rec.pins[0] != "192.0.2.5|"+spki {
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

// pagedTrustTestDevices returns a device lister that pages its store the
// way the datastore does (25 a page), with the 192.0.2.5 BMC on page 2.
func pagedTrustTestDevices() (func(context.Context) ([]*entities.Device, error), *entities.Device) {
	var store []*entities.Device
	for i := 1; i <= 30; i++ {
		store = append(store, &entities.Device{ID: uint64(i), BMCEnrollment: &entities.BMCEnrollment{Host: "198.51.100.1", PinSPKISHA256: "keep"}})
	}
	target := store[27]
	target.BMCEnrollment = &entities.BMCEnrollment{Host: "192.0.2.5", DNSName: "node-01-bmc.internal.", PinSPKISHA256: "old"}
	list := func(ctx context.Context) ([]*entities.Device, error) {
		return allPages(ctx, func(_ context.Context, q datastore.PageQuery) ([]*entities.Device, bool, error) {
			start := (q.Page - 1) * q.PageSize
			if start >= len(store) {
				return nil, false, nil
			}
			end := start + q.PageSize
			if end > len(store) {
				end = len(store)
			}
			return store[start:end], end < len(store), nil
		})
	}
	return list, target
}

func TestBMCCertTrust_FindsDevicePastPageOne(t *testing.T) {
	list, target := pagedTrustTestDevices()

	// Restore resolves its device from the same lister.
	dev, err := restoreDeviceForHost(bmcControllers{devices: list}, "192.0.2.5", 443)(context.Background(), 0)
	if err != nil || dev != target {
		t.Fatalf("restore device = %v, %v; want ID %d", dev, err, target.ID)
	}

	rec := &trustTestRecorder{}
	core := newTrustTestCore(rec, nil)
	core.controllers.devices = list
	leaf := trustTestLeaf(t)
	if err := core.AfterReplace(context.Background(), 7, &bmc.Config{Address: "192.0.2.5"}, leaf); err != nil {
		t.Fatalf("AfterReplace: %v", err)
	}
	if len(rec.saved) != 1 || rec.saved[0] != target {
		t.Fatalf("saved = %v", rec.saved)
	}
	enr := target.BMCEnrollment
	if enr.PinSPKISHA256 != certSPKISHA256(leaf) || enr.CertSerial != "4242" || !enr.CertNotAfter.Equal(leaf.NotAfter) {
		t.Fatalf("enrollment not moved: %+v", enr)
	}
}

func TestAllPages_StopsOnEmptyPageAndPropagatesError(t *testing.T) {
	calls := 0
	devs, err := allPages(context.Background(), func(context.Context, datastore.PageQuery) ([]*entities.Device, bool, error) {
		calls++
		return nil, true, nil
	})
	if err != nil || len(devs) != 0 || calls != 1 {
		t.Fatalf("devs=%v err=%v calls=%d", devs, err, calls)
	}
	boom := errors.New("boom")
	if _, err := allPages(context.Background(), func(context.Context, datastore.PageQuery) ([]*entities.Device, bool, error) {
		return nil, false, boom
	}); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
}

func TestBMCCertTrust_AfterReplaceReportsPinErrorAndStillMovesEnrollment(t *testing.T) {
	rec := &trustTestRecorder{}
	devs := trustTestDevices()
	core := newTrustTestCore(rec, devs)
	pinErr := errors.New("pin store down")
	core.pinUpdater = func(context.Context, string, int, string, string) error { return pinErr }

	err := core.AfterReplace(context.Background(), 7, &bmc.Config{Address: "192.0.2.5"}, trustTestLeaf(t))
	if !errors.Is(err, pinErr) {
		t.Fatalf("AfterReplace err = %v, want the pin error", err)
	}
	if len(rec.saved) != 1 {
		t.Fatalf("enrollment not saved after a pin failure: saved=%d", len(rec.saved))
	}
}

func TestApp_BMCCertTrustTransitionIsWired(t *testing.T) {
	tr := (&App{}).BMCCertTrustTransition()
	if tr == nil {
		t.Fatal("BMCCertTrustTransition returned nil")
	}
}
