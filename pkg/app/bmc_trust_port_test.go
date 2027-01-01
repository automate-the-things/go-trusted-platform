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
	"fmt"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns"
	dnsentities "github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
)

// sharedBMCDNSName is the name both controllers at sharedBMCHost get: the
// name of an enrollment is derived from the address alone.
const sharedBMCDNSName = "192-0-2-10-bmc.internal"

// memoryZone is a bootstrap.DANEDNSService that holds one zone.
type memoryZone struct{ zone dnsentities.Zone }

func (m *memoryZone) AddTLSARecord(_ context.Context, _ string, record *dnsentities.TLSARecord) error {
	m.zone.RecordSet.TLSARecords = append(m.zone.RecordSet.TLSARecords, record)
	return nil
}

func (m *memoryZone) SaveAndSign(context.Context, *dnsentities.Zone) error { return nil }

func (m *memoryZone) Zone(context.Context, string) (*dnsentities.Zone, error) { return &m.zone, nil }

// at returns the TLSA records published for the controller on port.
func (m *memoryZone) at(port int) string {
	var data []string
	for _, r := range m.zone.RecordSet.TLSARecords {
		if strings.HasPrefix(r.Name, fmt.Sprintf("_%d._tcp.", port)) {
			data = append(data, r.Data)
		}
	}
	return strings.Join(data, ",")
}

// Two controllers at one address, on 443 and 8443, share a DNS name and have
// a pin and a TLSA record each. Whatever gives one of them another
// certificate changes its own pin and records and leaves the other's alone.
func TestBMCTrust_EachPortKeepsItsPinAndTLSARecord(t *testing.T) {
	ctx := context.Background()
	a := sharedHostHarness(t)
	zone := &memoryZone{}
	dane := &dns.DANEConfig{Enabled: true, PublishDANEEE: true, DefaultSelector: 1, DefaultMatchingType: 1}
	a.DNSService = &dns.Service{}
	a.DNSConfig = &dns.Config{DANE: dane, InternalServer: &dns.InternalServer{Zone: dnsentities.Zone{Name: "internal."}}}
	a.danePublisher = bootstrap.NewDANEPublisher(zone, dane, a.Logger)

	// The embedded server has no parameter store, which holds the pins.
	pins := map[string]string{}
	pinAt := func(port int) string { return pins[fmt.Sprintf("%s:%d", sharedBMCHost, port)] }
	putPin := func(_ context.Context, host string, port int, spki, _ string) error {
		pins[fmt.Sprintf("%s:%d", host, port)] = spki
		return nil
	}
	deletePin := func(_ context.Context, host string, port int) error {
		delete(pins, fmt.Sprintf("%s:%d", host, port))
		return nil
	}
	devices := map[int]uint64{443: 2, 8443: 1}
	config := func(port int) *bmc.Config {
		return &bmc.Config{Address: sharedBMCHost, Port: port, Protocol: bmc.ProtocolRedfish}
	}
	restore := func(t *testing.T, port int, leaf *x509.Certificate, core *restoreCore) {
		core.restorer = &inlineRestorer{cert: leaf}
		core.daneUnpublish = a.danePublisher.RemoveForHostname
		core.deviceLoader = restoreDeviceForHost(a.bmcControllers(), sharedBMCHost, port)
		core.deviceSaver = a.saveDeviceForEnroll
		result, err := runRestoreCore(ctx, 99, sharedBMCHost, bmc.HTTPSEndpoint(config(port)), "internal.", core)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range result.Steps {
			if !step.OK {
				t.Errorf("step %+v failed", step)
			}
		}
	}

	paths := []struct {
		name string
		run  func(t *testing.T, port int, leaf *x509.Certificate)
		// noPin and noTLSA say that the path removes the controller's.
		noPin, noTLSA bool
	}{
		{name: "replacement", run: func(t *testing.T, port int, leaf *x509.Certificate) {
			tr := a.BMCCertTrustTransition().(*bmcCertTrust)
			tr.pinUpdater = putPin
			if err := tr.BeforeReplace(ctx, 99, config(port), leaf); err != nil {
				t.Fatal(err)
			}
			if err := tr.AfterReplace(ctx, 99, config(port), leaf); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "enrolment", run: func(t *testing.T, port int, leaf *x509.Certificate) {
			leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
			_, err := runEnrollCore(ctx, devices[port], sharedBMCHost, bmc.HTTPSEndpoint(config(port)), "internal.",
				enrollmentFlags{ReplaceCertificate: true, DNSRegister: true, DANEPublish: true}, &enrollCore{
					resolver: &fakeResolver{},
					certIssuer: func(context.Context) (*x509.Certificate, []byte, []byte, error) {
						return leaf, leafPEM, leafPEM, nil
					},
					pinUpdater:   putPin,
					dnsRegister:  func(context.Context, string, string, string) (string, error) { return sharedBMCDNSName, nil },
					danePublish:  a.danePublisher.PublishForCertificate,
					deviceLoader: a.loadDeviceForEnroll,
					deviceSaver:  a.saveDeviceForEnroll,
				})
			if err != nil {
				t.Fatal(err)
			}
		}},
		{name: "renewal", run: func(t *testing.T, port int, leaf *x509.Certificate) {
			a.BMCConfig = config(port)
			onIssued, onDeployed := a.bmcRenewalHooks(putPin)
			if err := onIssued(ctx, leaf); err != nil {
				t.Fatal(err)
			}
			// The new record is there before the certificate is deployed.
			if got := zone.at(port); strings.Count(got, ",") != 1 {
				t.Errorf("TLSA records on %d before the deploy = %q, want the old and the new", port, got)
			}
			if err := onDeployed(ctx, leaf, leaf); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "restore", noTLSA: true, run: func(t *testing.T, port int, leaf *x509.Certificate) {
			restore(t, port, leaf, &restoreCore{pinUpdater: putPin})
		}},
		{name: "restore that removes the pin", noPin: true, noTLSA: true, run: func(t *testing.T, port int, leaf *x509.Certificate) {
			restore(t, port, leaf, &restoreCore{pinDeleter: deletePin})
		}},
	}
	for _, path := range paths {
		for port, other := range map[int]int{443: 8443, 8443: 443} {
			t.Run(fmt.Sprintf("%s on %d", path.name, port), func(t *testing.T) {
				zone.zone.RecordSet.TLSARecords = nil
				for p, id := range devices {
					old := trustTestLeaf(t)
					if err := putPin(ctx, sharedBMCHost, p, certSPKISHA256(old), bmc.CertDERSHA256Hex(old)); err != nil {
						t.Fatal(err)
					}
					if err := a.danePublisher.PrePublishRollover(ctx, old, sharedBMCDNSName, uint16(p), "internal."); err != nil {
						t.Fatal(err)
					}
					if err := a.saveDeviceForEnroll(ctx, &entities.Device{ID: id, BMCEnrollment: &entities.BMCEnrollment{
						Host: sharedBMCHost, Port: p, DNSName: sharedBMCDNSName + ".",
					}}); err != nil {
						t.Fatal(err)
					}
				}
				otherPin, otherTLSA, oldTLSA := pinAt(other), zone.at(other), zone.at(port)
				if otherPin == "" || otherTLSA == "" || oldTLSA == "" {
					t.Fatalf("not set up: pin %q, TLSA %q and %q", otherPin, otherTLSA, oldTLSA)
				}

				leaf := trustTestLeaf(t)
				path.run(t, port, leaf)

				wantPin := certSPKISHA256(leaf)
				if path.noPin {
					wantPin = ""
				}
				if got := pinAt(port); got != wantPin {
					t.Errorf("pin of %d = %q, want %q", port, got, wantPin)
				}
				if got := zone.at(port); (got == "") != path.noTLSA || got == oldTLSA {
					t.Errorf("TLSA records of %d = %q (before: %q), removed: want %v", port, got, oldTLSA, path.noTLSA)
				}
				if got := pinAt(other); got != otherPin {
					t.Errorf("pin of %d changed from %q to %q", other, otherPin, got)
				}
				if got := zone.at(other); got != otherTLSA {
					t.Errorf("TLSA records of %d changed from %q to %q", other, otherTLSA, got)
				}
			})
		}
	}
}

// An endpoint without a port, or with one that is no port, is on 443.
func TestBMCTrustPort(t *testing.T) {
	for endpoint, want := range map[string]uint16{
		"192.0.2.10:8443": 8443, "[2001:db8::1]:8443": 8443, "192.0.2.10:443": 443,
		"192.0.2.10": 443, "": 443, "192.0.2.10:0": 443, "192.0.2.10:70000": 443,
	} {
		if got := bmcTrustPort(endpoint); got != want {
			t.Errorf("bmcTrustPort(%q) = %d, want %d", endpoint, got, want)
		}
	}
}
