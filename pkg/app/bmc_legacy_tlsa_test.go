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
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns"
	dnsentities "github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// legacyTLSAHarness is the controller on 8443 of sharedBMCHost whose device
// was enrolled before the port was recorded, and the zone with the TLSA
// records published under port 443 at that time.
type legacyTLSAHarness struct {
	zone      *memoryZone
	publisher *bootstrap.DANEPublisher
	device    *entities.Device
	others    []*entities.Device
	listErr   error
	// old is the certificate of the first enrollment.
	old *x509.Certificate
}

func newLegacyTLSAHarness(t *testing.T) *legacyTLSAHarness {
	t.Helper()
	h := &legacyTLSAHarness{zone: &memoryZone{}, old: trustTestLeaf(t)}
	h.publisher = bootstrap.NewDANEPublisher(h.zone,
		&dns.DANEConfig{Enabled: true, PublishDANEEE: true, DefaultSelector: 1, DefaultMatchingType: 1}, logging.DefaultLogger())
	h.device = &entities.Device{ID: 1, BMCEnrollment: &entities.BMCEnrollment{
		Host: sharedBMCHost, DNSName: sharedBMCDNSName + ".", TLSAPublished: true, PinSPKISHA256: certSPKISHA256(h.old),
	}}
	h.publish(certSPKISHA256(h.old), 3)
	return h
}

// publish adds a TLSA record under port 443 of the shared name.
func (h *legacyTLSAHarness) publish(data string, usage uint8) {
	h.zone.zone.RecordSet.TLSARecords = append(h.zone.zone.RecordSet.TLSARecords, &dnsentities.TLSARecord{
		Name: "_443._tcp." + sharedBMCDNSName + ".", Usage: usage, Selector: 1, MatchingType: 1, Data: data,
	})
}

// enroll enrolls the controller again, now with its port, and deploys leaf.
func (h *legacyTLSAHarness) enroll(t *testing.T, leaf *x509.Certificate) {
	t.Helper()
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	_, err := runEnrollCore(context.Background(), 1, sharedBMCHost, sharedBMCHost+":8443", "internal.",
		enrollmentFlags{ReplaceCertificate: true, DNSRegister: true, DANEPublish: true}, &enrollCore{
			resolver:     &fakeResolver{},
			certIssuer:   func(context.Context) (*x509.Certificate, []byte, []byte, error) { return leaf, leafPEM, leafPEM, nil },
			dnsRegister:  func(context.Context, string, string, string) (string, error) { return sharedBMCDNSName + ".", nil },
			danePublish:  h.publisher.PublishForCertificate,
			deviceLoader: func(context.Context, uint64) (*entities.Device, error) { return h.device, nil },
			deviceSaver:  func(context.Context, *entities.Device) error { return nil },
		})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
}

// restore restores the factory certificate of the controller and returns the
// step that reports the records under port 443.
func (h *legacyTLSAHarness) restore(t *testing.T, wantOK bool, change func(*restoreCore)) BMCEnrollStep {
	t.Helper()
	controllers := bmcControllers{devices: func(context.Context) ([]*entities.Device, error) {
		return append([]*entities.Device{h.device}, h.others...), h.listErr
	}}
	core := &restoreCore{
		restorer:      &inlineRestorer{cert: trustTestLeaf(t)},
		daneUnpublish: h.publisher.RemoveForHostname,
		legacyTLSARemove: func(ctx context.Context, hostname, zone string, match func(*dnsentities.TLSARecord) bool) ([]*dnsentities.TLSARecord, error) {
			return h.publisher.RemoveMatching(ctx, hostname, bmcHTTPSPort, zone, match)
		},
		otherEnrollments: controllers.otherEnrollments,
		deviceLoader:     func(context.Context, uint64) (*entities.Device, error) { return h.device, nil },
		deviceSaver:      func(context.Context, *entities.Device) error { return nil },
	}
	if change != nil {
		change(core)
	}
	result, err := runRestoreCore(context.Background(), 1, sharedBMCHost, sharedBMCHost+":8443", "internal.", core)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got := h.zone.at(8443); got != "" {
		t.Errorf("TLSA records under 8443 = %q, want none", got)
	}
	if e := h.device.BMCEnrollment; (e.LegacyTLSAName == "") != wantOK || (e.LegacyTLSAPin == "") != wantOK {
		t.Errorf("enrollment = %+v, want the earlier records remembered: %t", e, !wantOK)
	}
	return findRestoreStep(t, result, "dane-unpublish-legacy", wantOK)
}

// The records a controller on 8443 had under port 443 before its port was
// recorded are removed by its restore, with the certificate as the proof. The
// records of the controller on 443, which has the same name, stay.
func TestRestoreBMC_LegacyTLSARemoved(t *testing.T) {
	const issuer, otherPin = "0a", "0b"
	for name, setUp := range map[string]func(h *legacyTLSAHarness) string{
		"alone": func(*legacyTLSAHarness) string { return "" },
		"beside the controller on 443": func(h *legacyTLSAHarness) string {
			h.others = []*entities.Device{nil, {ID: 3}, enrolledAt(4, "192.0.2.11", 443), enrolledAt(2, sharedBMCHost, 443)}
			e := h.others[3].BMCEnrollment
			e.DNSName, e.TLSAPublished, e.PinSPKISHA256 = sharedBMCDNSName+".", true, otherPin
			h.publish(issuer, 2)
			h.publish(otherPin, 3)
			return issuer + "," + otherPin
		},
		"beside another controller with a record of its own there": func(h *legacyTLSAHarness) string {
			h.others = []*entities.Device{enrolledAt(2, sharedBMCHost, 8444)}
			e := h.others[0].BMCEnrollment
			e.LegacyTLSAName, e.LegacyTLSAPin = sharedBMCDNSName+".", otherPin
			h.publish(otherPin, 3)
			return otherPin
		},
		"both controllers have the certificate": func(h *legacyTLSAHarness) string {
			h.others = []*entities.Device{enrolledAt(2, sharedBMCHost, 443)}
			e := h.others[0].BMCEnrollment
			e.DNSName, e.TLSAPublished, e.PinSPKISHA256 = sharedBMCDNSName+".", true, certSPKISHA256(h.old)
			return certSPKISHA256(h.old)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newLegacyTLSAHarness(t)
			h.enroll(t, trustTestLeaf(t))
			// Enrolling once more does not lose the earlier certificate.
			h.enroll(t, trustTestLeaf(t))
			want := setUp(h)
			h.restore(t, true, nil)
			if got := h.zone.at(443); got != want {
				t.Errorf("TLSA records under 443 = %q, want %q", got, want)
			}
		})
	}
}

// A record under port 443 whose owner is not known stays, the restore names
// it, and the next restore looks for it again.
func TestRestoreBMC_LegacyTLSAOfUnknownOwnerReported(t *testing.T) {
	const data = "0c"
	for name, tc := range map[string]struct {
		usage uint8
		other *entities.BMCEnrollment
	}{
		"another certificate":                {usage: 3},
		"a CA, and no controller on 443":     {usage: 2},
		"a CA, and 443 published no records": {usage: 2, other: &entities.BMCEnrollment{Port: 443, DNSName: sharedBMCDNSName}},
		"a CA, and 443 has another name":     {usage: 2, other: &entities.BMCEnrollment{Port: 443, DNSName: "other.internal", TLSAPublished: true}},
		"a CA, and only 8444 is enrolled":    {usage: 2, other: &entities.BMCEnrollment{Port: 8444, DNSName: sharedBMCDNSName, TLSAPublished: true}},
		"a CA, and only IPMI is on 443":      {usage: 2, other: &entities.BMCEnrollment{Port: 443, IPMIPort: true, DNSName: sharedBMCDNSName, TLSAPublished: true}},
		"443 has another certificate":        {usage: 3, other: &entities.BMCEnrollment{Port: 443, DNSName: sharedBMCDNSName, TLSAPublished: true, PinSPKISHA256: "0d"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newLegacyTLSAHarness(t)
			h.enroll(t, trustTestLeaf(t))
			if tc.other != nil {
				tc.other.Host = sharedBMCHost
				h.others = []*entities.Device{{ID: 2, BMCEnrollment: tc.other}}
			}
			h.publish(data, tc.usage)

			for range 2 {
				step := h.restore(t, false, nil)
				if !strings.Contains(step.Detail, "_443._tcp."+sharedBMCDNSName) || !strings.Contains(step.Detail, data) {
					t.Errorf("detail = %q, want it to name the record", step.Detail)
				}
				if got := h.zone.at(443); got != data {
					t.Errorf("TLSA records under 443 = %q, want %q", got, data)
				}
			}

			records := &h.zone.zone.RecordSet.TLSARecords
			*records = slices.DeleteFunc(*records, func(r *dnsentities.TLSARecord) bool { return r.Data == data })
			h.restore(t, true, nil)
		})
	}
}

// While the records under port 443 cannot be checked, the restore says so,
// removes none and remembers them.
func TestRestoreBMC_LegacyTLSANotChecked(t *testing.T) {
	down := errors.New("store down")
	for name, tc := range map[string]struct {
		listErr error
		change  func(*restoreCore)
		detail  string
	}{
		"DANE unavailable": {change: func(c *restoreCore) { c.legacyTLSARemove = nil }, detail: "not checked"},
		"devices not read": {listErr: down, detail: down.Error()},
		"zone not readable": {detail: down.Error(), change: func(c *restoreCore) {
			c.legacyTLSARemove = func(context.Context, string, string, func(*dnsentities.TLSARecord) bool) ([]*dnsentities.TLSARecord, error) {
				return nil, down
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newLegacyTLSAHarness(t)
			h.enroll(t, trustTestLeaf(t))
			h.listErr = tc.listErr
			if step := h.restore(t, false, tc.change); !strings.Contains(step.Detail, tc.detail) {
				t.Errorf("detail = %q, want it to contain %q", step.Detail, tc.detail)
			}
			if got, want := h.zone.at(443), certSPKISHA256(h.old); got != want {
				t.Errorf("TLSA records under 443 = %q, want %q", got, want)
			}
			h.listErr = nil
			h.restore(t, true, nil)
			if got := h.zone.at(443); got != "" {
				t.Errorf("TLSA records under 443 after the next restore = %q, want none", got)
			}
		})
	}
}

// Only an enrollment that recorded no port and had a DNS name can have
// records under port 443 that its controller on another port left behind.
func TestNextBMCEnrollment_LegacyTLSA(t *testing.T) {
	for name, tc := range map[string]struct {
		prev *entities.BMCEnrollment
		port string
		want string
	}{
		"first enrollment":         {port: "8443"},
		"no port, moved to 8443":   {prev: &entities.BMCEnrollment{DNSName: "bmc.internal."}, port: "8443", want: "bmc.internal."},
		"no port, moved to 443":    {prev: &entities.BMCEnrollment{DNSName: "bmc.internal."}, port: "443"},
		"no port and no DNS name":  {prev: &entities.BMCEnrollment{}, port: "8443"},
		"the port was recorded":    {prev: &entities.BMCEnrollment{Port: 8443, DNSName: "bmc.internal."}, port: "8443"},
		"remembered from the last": {prev: &entities.BMCEnrollment{Port: 8443, LegacyTLSAName: "bmc.internal."}, port: "8443", want: "bmc.internal."},
	} {
		got := nextBMCEnrollment(tc.prev, &BMCEnrollResult{Hostname: sharedBMCHost, Endpoint: sharedBMCHost + ":" + tc.port}, nil, false)
		if got.LegacyTLSAName != tc.want {
			t.Errorf("%s: name = %q, want %q", name, got.LegacyTLSAName, tc.want)
		}
	}
}
