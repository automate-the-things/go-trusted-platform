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
	"strings"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// bmcCertTrustPort is the BMC web server port the pin and TLSA records are
// keyed on, as the renewal hooks key them.
const bmcCertTrustPort = 443

// bmcCertTrust is the per-profile bmc.CertTrustTransition built from the
// same steps as the BMC certificate renewal hooks (buildBMCRenewalHooks),
// keyed by the profile's BMC host instead of the platform node's own BMC:
// the DANE-EE pre-publish before the BMC gets the new leaf, then the TOFU
// pin and the enrollment record once it serves it.
//
// The full TLSA re-publish of the renewal path needs the issuing CA, which
// an uploaded leaf does not name; the pre-published DANE-EE record already
// covers the new leaf, and the old one is retired by the next renewal.
type bmcCertTrust struct {
	// zone is the internal DNS zone; empty disables the TLSA step.
	zone string
	// prePublish adds the new leaf's DANE-EE record; nil when DANE is off.
	prePublish func(ctx context.Context, leaf *x509.Certificate, hostname string, port uint16, zone string) error
	// pinUpdater stores the TOFU SPKI pin; nil when no pin store is wired.
	pinUpdater func(ctx context.Context, host string, port int, spkiPin, certFP string) error
	// controllers finds the device enrolled at the BMC.
	controllers bmcControllers
	// saveDevice persists a device record after its enrollment moved.
	saveDevice func(ctx context.Context, d *entities.Device) error
}

// BeforeReplace pre-publishes the new leaf's DANE-EE record for the device
// enrolled at cfg's controller. A failure aborts the replace with the BMC
// untouched, and so does an enrollment whose controller is not known, which
// AfterReplace could not move.
func (t *bmcCertTrust) BeforeReplace(ctx context.Context, _ uint64, cfg *bmc.Config, leaf *x509.Certificate) error {
	if cfg == nil {
		return nil
	}
	dev, err := t.controllers.enrolledDevice(ctx, cfg.Address, bmcControllerPort(cfg))
	if err != nil || dev == nil {
		return err
	}
	if t.prePublish == nil || t.zone == "" {
		return nil
	}
	dnsName := strings.TrimSuffix(dev.BMCEnrollment.DNSName, ".")
	if dnsName == "" {
		return nil
	}
	return t.prePublish(ctx, leaf, dnsName, bmcCertTrustPort, t.zone)
}

// AfterReplace moves the TOFU pin and the enrollment record to the leaf the
// BMC now serves. Each step runs even when an earlier one failed, so one
// failure strands as little trust state as possible; the errors are joined.
func (t *bmcCertTrust) AfterReplace(ctx context.Context, _ uint64, cfg *bmc.Config, leaf *x509.Certificate) error {
	if cfg == nil || leaf == nil {
		return nil
	}
	spki := certSPKISHA256(leaf)
	var errs []error
	if t.pinUpdater != nil && cfg.Address != "" {
		if err := t.pinUpdater(ctx, cfg.Address, bmcCertTrustPort, spki, certDERSHA256(leaf)); err != nil {
			errs = append(errs, err)
		}
	}
	dev, err := t.controllers.enrolledDevice(ctx, cfg.Address, bmcControllerPort(cfg))
	switch {
	case err != nil:
		errs = append(errs, err)
	case dev != nil && t.saveDevice != nil:
		dev.BMCEnrollment.PinSPKISHA256 = spki
		dev.BMCEnrollment.CertSerial = leaf.SerialNumber.String()
		dev.BMCEnrollment.CertNotAfter = leaf.NotAfter
		dev.UpdatedAt = time.Now().UTC()
		if err := t.saveDevice(ctx, dev); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// BMCCertTrustTransition returns the trust transition the BMC service runs
// around a web certificate replace, so the replace moves the pin, the TLSA
// record and the enrollment instead of being refused.
func (app *App) BMCCertTrustTransition() bmc.CertTrustTransition {
	t := &bmcCertTrust{
		pinUpdater:  app.bmcPinUpdater(),
		controllers: app.bmcControllers(),
		saveDevice:  app.saveDeviceForEnroll,
	}
	if app.DNSConfig != nil && app.DNSConfig.InternalServer != nil {
		t.zone = app.DNSConfig.InternalServer.Zone.Name
	}
	if app.DNSConfig != nil &&
		app.DNSConfig.DANE != nil &&
		app.DNSConfig.DANE.Enabled &&
		app.DNSService != nil {
		if dp := app.ensureDANEPublisher(); dp != nil {
			t.prePublish = dp.PrePublishRollover
		}
	}
	return t
}

// listDevicesForBMCTrust lists the device records searched for a BMC's
// enrollment. No device service means no enrollments: an empty list.
func (app *App) listDevicesForBMCTrust(ctx context.Context) ([]*entities.Device, error) {
	sr, err := app.ServiceRegistry()
	if err != nil {
		return nil, err
	}
	svc := sr.DeviceService()
	if svc == nil {
		return nil, nil
	}
	return allPages(ctx, func(ctx context.Context, q datastore.PageQuery) ([]*entities.Device, bool, error) {
		page, err := svc.Page(ctx, q)
		if err != nil {
			return nil, false, err
		}
		return page.Entities, page.HasMore, nil
	})
}

// allPages reads every page from page: the record a trust change or an
// enrollment targets can sit past page 1. It stops at an empty page or one
// that reports no more pages.
func allPages[E any](
	ctx context.Context,
	page func(ctx context.Context, q datastore.PageQuery) ([]E, bool, error),
) ([]E, error) {
	var all []E
	q := datastore.NewPageQuery()
	for {
		ents, more, err := page(ctx, q)
		if err != nil {
			return nil, err
		}
		all = append(all, ents...)
		if !more || len(ents) == 0 {
			return all, nil
		}
		q.Page++
	}
}
