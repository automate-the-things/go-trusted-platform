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

package bootstrap

import (
	"context"
	"testing"

	dnsconfig "github.com/jeremyhahn/go-trusted-platform/pkg/dns"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

const meanwhileZone = "example.internal."

// meanwhileDNSService is a DNS service in which another caller adds a record
// each time the publisher has read the zone and not yet saved it.
type meanwhileDNSService struct {
	*dnsconfig.Service
	t *testing.T
}

func (m *meanwhileDNSService) Zone(ctx context.Context, name string) (*entities.Zone, error) {
	zone, err := m.Service.Zone(ctx, name)
	if addErr := m.AddRecord(ctx, "www.example.internal.", "TXT", "added meanwhile", 300); addErr != nil {
		m.t.Errorf("add a record: %v", addErr)
	}
	return zone, err
}

// ChangeZone starts the other caller's add inside the change and returns when
// both are done. The add waits for the change, which holds the service's lock.
func (m *meanwhileDNSService) ChangeZone(
	ctx context.Context, name string, change func(*entities.Zone) error,
) error {
	added := make(chan error, 1)
	err := m.Service.ChangeZone(ctx, name, func(zone *entities.Zone) error {
		go func() { added <- m.AddRecord(ctx, "www.example.internal.", "TXT", "added meanwhile", 300) }()
		return change(zone)
	})
	if addErr := <-added; addErr != nil {
		m.t.Errorf("add a record: %v", addErr)
	}
	return err
}

// TestDANEPublisher_KeepsARecordAddedMeanwhile: a record another caller adds
// while the publisher changes the zone stays in it.
func TestDANEPublisher_KeepsARecordAddedMeanwhile(t *testing.T) {
	ctx := context.Background()
	const host = "www.example.internal"
	leaf, ca := testCert(t, host, false), testCert(t, "ca", true)
	all := func(*entities.TLSARecord) bool { return true }

	calls := map[string]func(*DANEPublisher) error{
		"PublishForCertificate": func(p *DANEPublisher) error {
			return p.PublishForCertificate(ctx, leaf, ca, host, 443, meanwhileZone)
		},
		"PrePublishRollover": func(p *DANEPublisher) error {
			return p.PrePublishRollover(ctx, leaf, host, 443, meanwhileZone)
		},
		"PublishRecords": func(p *DANEPublisher) error {
			return p.PublishRecords(ctx, meanwhileZone, []*entities.TLSARecord{
				{Name: tlsaRecordName(host, 443), Usage: 3, Selector: 1, MatchingType: 1, Data: "abcdef01", TTL: 300},
			})
		},
		"RemoveForHostname": func(p *DANEPublisher) error {
			return p.RemoveForHostname(ctx, host, 8443, meanwhileZone)
		},
		"RemoveMatching": func(p *DANEPublisher) error {
			_, err := p.RemoveMatching(ctx, host, 8443, meanwhileZone, all)
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			storage := quicbaas.NewMockStorage()
			if err := storage.Start(ctx); err != nil {
				t.Fatal(err)
			}
			service, err := dnsconfig.NewService(&dnsconfig.Params{
				TenantID:  "tenant-a",
				Config:    &dnsconfig.Config{Logger: logging.DefaultLogger()},
				Datastore: dnsconfig.NewDatastore(storage, logging.DefaultLogger()),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := service.CreateZoneFrom(ctx, &entities.Zone{
				Name: meanwhileZone, TTL: 3600,
				RecordSet: entities.RecordSet{TLSARecords: []*entities.TLSARecord{
					{Name: tlsaRecordName(host, 8443), Usage: 3, Selector: 1, MatchingType: 1, Data: "abcdef02", TTL: 300},
				}},
			}); err != nil {
				t.Fatal(err)
			}

			publisher := NewDANEPublisher(
				&meanwhileDNSService{Service: service, t: t}, testDANEConfig(true), daneTestLogger())
			if err := call(publisher); err != nil {
				t.Fatal(err)
			}

			zone, err := service.Zone(ctx, meanwhileZone)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(zone.RecordSet.TXTRecords); got != 1 {
				t.Errorf("the zone holds %d TXT records, want the one added meanwhile", got)
			}
		})
	}
}
