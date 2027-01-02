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

package dns

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	serialZone  = "example.internal."
	serialStart = uint32(2026010101)
	serialTLSA  = "_443._tcp.www.example.internal."
)

// serialConfig serves example.internal. as the internal zone, with a webservice
// address and registration allowed.
func serialConfig() *Config {
	return &Config{
		Logger:            logging.DefaultLogger(),
		AllowRegistration: true,
		ZoneSubdomains:    true,
		PrivateIPv4:       "198.18.0.9",
		InternalServer:    &InternalServer{Zone: entities.Zone{Name: serialZone}},
	}
}

// newSerialService returns a service whose store holds each named zone with
// the SOA serial given.
func newSerialService(t *testing.T, serial uint32, names ...string) *Service {
	t.Helper()
	svc, err := NewService(&Params{
		TenantID: "platform", Config: serialConfig(), Datastore: createTestDatastore(t)})
	require.NoError(t, err)
	for _, name := range names {
		require.NoError(t, svc.CreateZoneFrom(context.Background(), serialTestZone(name, serial)))
	}
	return svc
}

func serialTestZone(name string, serial uint32) *entities.Zone {
	return &entities.Zone{
		Name:     name,
		TenantID: "platform",
		TTL:      3600,
		RecordSet: entities.RecordSet{
			SOARecord: entities.SOARecord{
				Name: name, MName: "ns1." + name, RName: "hostmaster." + name, Serial: serial,
				Refresh: 86400, Retry: 7200, Expire: 86400, MinimumTTL: 3600, TTL: 3600,
			},
			ARecords: []*entities.ARecord{{Name: "ns1." + name, Value: "198.18.0.1", TTL: 3600}},
		},
	}
}

func storedSerial(t *testing.T, svc *Service, name string) uint32 {
	t.Helper()
	zone, err := svc.Zone(context.Background(), name)
	require.NoError(t, err)
	return zone.RecordSet.SOARecord.Serial
}

// editZone changes a zone the way a caller of Save does: read, change, Save.
func editZone(t *testing.T, svc *Service, edit func(*entities.Zone)) {
	t.Helper()
	zone, err := svc.Zone(context.Background(), serialZone)
	require.NoError(t, err)
	edit(zone)
	require.NoError(t, svc.Save(context.Background(), zone))
}

// TestSerial_RecordChangeRaisesByOne: each step changes the zone's data and
// raises the stored serial by one.
func TestSerial_RecordChangeRaisesByOne(t *testing.T) {
	ctx := context.Background()
	const subZone = "lab.example.internal."
	svc := newSerialService(t, serialStart, serialZone, subZone)

	steps := []struct {
		name, zone string
		change     func(t *testing.T)
	}{
		{"AddRecord", serialZone, func(t *testing.T) {
			require.NoError(t, svc.AddRecord(ctx, "www.example.internal.", "A", "192.0.2.1", 300))
		}},
		{"AddRecord with another TTL", serialZone, func(t *testing.T) {
			require.NoError(t, svc.AddRecord(ctx, serialTLSA, "TLSA", "2 1 1 abcdef01", 300))
			before := storedSerial(t, svc, serialZone)
			require.NoError(t, svc.AddRecord(ctx, serialTLSA, "TLSA", "2 1 1 abcdef01", 600))
			require.Equal(t, before+1, storedSerial(t, svc, serialZone))
			require.NoError(t, svc.DeleteRecord(ctx, serialTLSA, "TLSA"))
		}},
		{"DeleteRecord", serialZone, func(t *testing.T) {
			require.NoError(t, svc.DeleteRecord(ctx, "www.example.internal.", "A"))
		}},
		{"AddTLSARecord", serialZone, func(t *testing.T) {
			require.NoError(t, svc.AddTLSARecord(ctx, serialZone, NewTLSARecord(serialTLSA, 2, 1, 1, "abcdef01", 3600)))
		}},
		{"record added and saved", serialZone, func(t *testing.T) {
			editZone(t, svc, func(z *entities.Zone) { z.AddTXTRecord(&entities.TXTRecord{Name: "@", Value: "one", TTL: 60}) })
		}},
		{"record changed and saved", serialZone, func(t *testing.T) {
			editZone(t, svc, func(z *entities.Zone) { z.RecordSet.TXTRecords[0].Value = "two" })
		}},
		{"zone TTL changed and saved", serialZone, func(t *testing.T) {
			editZone(t, svc, func(z *entities.Zone) {
				z.TTL = 1800
				z.RecordSet.TXTRecords[0].TTL = 0
			})
		}},
		{"SaveAndSign", serialZone, func(t *testing.T) {
			zone, err := svc.Zone(ctx, serialZone)
			require.NoError(t, err)
			zone.SetTLSARecords(nil)
			require.NoError(t, svc.SaveAndSign(ctx, zone))
		}},
		{"Register", serialZone, func(t *testing.T) {
			_, err := svc.Register(ctx, "device.example.internal", rfc1918TestAddr)
			require.NoError(t, err)
		}},
		{"RegisterWebservice", serialZone, func(t *testing.T) {
			require.NoError(t, svc.RegisterWebservice(ctx, "api.example.internal"))
		}},
		{"RegisterWithNetworkZone", subZone, func(t *testing.T) {
			require.NoError(t, svc.RegisterWithNetworkZone(ctx, "device", "lab", "198.18.0.7"))
		}},
	}
	raises := map[string]uint32{"AddRecord with another TTL": 3}
	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			want := storedSerial(t, svc, step.zone) + max(raises[step.name], 1)
			step.change(t)
			assert.Equal(t, want, storedSerial(t, svc, step.zone))
		})
	}
}

// TestSerial_UnchangedDataKeepsIt: a call that leaves a secondary's data as
// it was, and a call that is refused, keep the serial.
func TestSerial_UnchangedDataKeepsIt(t *testing.T) {
	ctx := context.Background()
	const subZone = "lab.example.internal."
	svc := newSerialService(t, serialStart, serialZone, subZone)
	tlsa := func(data string) *entities.TLSARecord { return NewTLSARecord(serialTLSA, 2, 1, 1, data, 3600) }
	require.NoError(t, svc.AddTLSARecord(ctx, serialZone, tlsa("abcdef01")))
	require.NoError(t, svc.AddRecord(ctx, "www.example.internal.", "A", "192.0.2.1", 300))
	require.NoError(t, svc.RegisterWebservice(ctx, "api.example.internal"))
	require.NoError(t, svc.RegisterWithNetworkZone(ctx, "device", "lab", "198.18.0.7"))
	other := newCreateTestService(t, svc.params.Datastore, "tenant-b")
	other.params.Config.Logger = logging.DefaultLogger()

	steps := map[string]func(t *testing.T){
		"same TLSA record": func(t *testing.T) {
			require.NoError(t, svc.AddTLSARecord(ctx, serialZone, tlsa("ABCDEF01")))
		},
		"same A record": func(t *testing.T) {
			require.NoError(t, svc.AddRecord(ctx, "WWW.example.internal.", "A", "192.0.2.1", 300))
		},
		"same webservice": func(t *testing.T) {
			require.NoError(t, svc.RegisterWebservice(ctx, "api.example.internal"))
		},
		"same device": func(t *testing.T) {
			require.NoError(t, svc.RegisterWithNetworkZone(ctx, "device", "lab", "198.18.0.7"))
		},
		"zone saved as read": func(t *testing.T) { editZone(t, svc, func(*entities.Zone) {}) },
		"description": func(t *testing.T) {
			editZone(t, svc, func(z *entities.Zone) { z.Description = "text no secondary sees" })
		},
		"records in another order": func(t *testing.T) {
			editZone(t, svc, func(z *entities.Zone) {
				a := z.RecordSet.ARecords
				a[0], a[len(a)-1] = a[len(a)-1], a[0]
			})
		},
		"value that does not parse": func(t *testing.T) {
			assert.ErrorIs(t, svc.AddRecord(ctx, serialTLSA, "TLSA", "no", 60), ErrInvalidRecordValue)
		},
		"TTL out of range": func(t *testing.T) {
			assert.ErrorIs(t, svc.AddRecord(ctx, "x.example.internal.", "A", "192.0.2.2", -1), ErrInvalidTTL)
		},
		"record that is not there": func(t *testing.T) {
			assert.ErrorIs(t, svc.DeleteRecord(ctx, "absent.example.internal.", "A"), ErrRecordNotFound)
		},
		"another tenant": func(t *testing.T) {
			zone, err := svc.Zone(ctx, serialZone)
			require.NoError(t, err)
			zone.RecordSet.ARecords = nil
			assert.ErrorIs(t, other.Save(ctx, zone), ErrUnauthorizedZoneAccess)
		},
	}
	for name, step := range steps {
		t.Run(name, func(t *testing.T) {
			want, wantSub := storedSerial(t, svc, serialZone), storedSerial(t, svc, subZone)
			step(t)
			assert.Equal(t, want, storedSerial(t, svc, serialZone))
			assert.Equal(t, wantSub, storedSerial(t, svc, subZone))
		})
	}
}

// TestSerial_CreateKeepsConfigured: a new zone keeps the serial it is given.
func TestSerial_CreateKeepsConfigured(t *testing.T) {
	svc := newSerialService(t, serialStart, serialZone)
	assert.Equal(t, serialStart, storedSerial(t, svc, serialZone))
}

// rebuiltZone is the test zone built anew with serial, as the caller of a save
// has it that took only the creation time from the stored zone.
func rebuiltZone(t *testing.T, zones dao.ZoneDAO, serial uint32) *entities.Zone {
	t.Helper()
	stored, err := zones.GetByName(context.Background(), serialZone)
	require.NoError(t, err)
	zone := serialTestZone(serialZone, serial)
	zone.CreatedAt = stored.CreatedAt
	return zone
}

// TestSerial_NeverGoesDown: a zone saved with an older serial than the stored
// one takes the stored one, raised when the data differs; a newer serial a
// caller sets is kept as it is.
func TestSerial_NeverGoesDown(t *testing.T) {
	ctx := context.Background()
	svc := newSerialService(t, serialStart, serialZone)

	require.NoError(t, svc.Save(ctx, rebuiltZone(t, svc.zoneDAO, 1)))
	assert.Equal(t, serialStart, storedSerial(t, svc, serialZone))

	changed := rebuiltZone(t, svc.zoneDAO, 1)
	changed.RecordSet.ARecords[0].Value = "198.18.0.2"
	require.NoError(t, svc.Save(ctx, changed))
	assert.Equal(t, serialStart+1, storedSerial(t, svc, serialZone))

	editZone(t, svc, func(z *entities.Zone) {
		z.RecordSet.ARecords = nil
		z.RecordSet.SOARecord.Serial = serialStart + 100
	})
	assert.Equal(t, serialStart+100, storedSerial(t, svc, serialZone))
}

// TestSerial_Wraps: after the highest serial comes 1 (RFC 1982, 0 left out),
// and 1 is then the newer of the two.
func TestSerial_Wraps(t *testing.T) {
	ctx := context.Background()
	svc := newSerialService(t, math.MaxUint32, serialZone)

	require.NoError(t, svc.AddRecord(ctx, "www.example.internal.", "A", "192.0.2.1", 300))
	assert.Equal(t, uint32(1), storedSerial(t, svc, serialZone))

	editZone(t, svc, func(z *entities.Zone) { z.RecordSet.SOARecord.Serial = math.MaxUint32 })
	assert.Equal(t, uint32(1), storedSerial(t, svc, serialZone))
}

func TestSerialNewer(t *testing.T) {
	cases := []struct {
		a, b uint32
		want bool
	}{
		{2, 1, true},
		{1, 2, false},
		{1, 1, false},
		{1, math.MaxUint32, true},
		{math.MaxUint32, 1, false},
		{0, math.MaxUint32, false}, // 0 is a serial that was not set
		{1 << 31, 1, true},
		{1<<31 + 1, 1, false}, // RFC 1982 leaves this distance undefined
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, serialNewer(tc.a, tc.b), "%d newer than %d", tc.a, tc.b)
	}
}

// TestSerial_ParallelCallsLoseNoRaise: every parallel change is one raise,
// also those that save a zone they read before another change.
func TestSerial_ParallelCallsLoseNoRaise(t *testing.T) {
	ctx := context.Background()
	const subZone = "lab.example.internal."
	svc := newSerialService(t, serialStart, serialZone, subZone)

	const callers = 12
	errs := make(chan error, 4*callers)
	var wg sync.WaitGroup
	for i := range callers {
		for _, call := range []func() error{
			func() error {
				return svc.AddRecord(ctx, fmt.Sprintf("a%d.example.internal.", i), "A", "192.0.2.1", 300)
			},
			func() error {
				return svc.AddTLSARecord(ctx, serialZone, NewTLSARecord(serialTLSA, 2, 1, 1, fmt.Sprintf("abcd%02x", i), 3600))
			},
			func() error {
				_, err := svc.Register(ctx, fmt.Sprintf("d%d.example.internal", i), rfc1918TestAddr)
				return err
			},
			func() error {
				return svc.RegisterWithNetworkZone(ctx, fmt.Sprintf("d%d", i), "lab", "198.18.0.7")
			},
		} {
			wg.Go(func() { errs <- call() })
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	assert.Equal(t, serialStart+3*callers, storedSerial(t, svc, serialZone))
	assert.Equal(t, serialStart+callers, storedSerial(t, svc, subZone))

	// Two callers that both read the zone before either saved it.
	before := storedSerial(t, svc, serialZone)
	first, err := svc.Zone(ctx, serialZone)
	require.NoError(t, err)
	second, err := svc.Zone(ctx, serialZone)
	require.NoError(t, err)
	first.AddTXTRecord(&entities.TXTRecord{Name: "@", Value: "first", TTL: 60})
	second.AddTXTRecord(&entities.TXTRecord{Name: "@", Value: "second", TTL: 60})
	require.NoError(t, svc.Save(ctx, first))
	require.NoError(t, svc.Save(ctx, second))
	assert.Equal(t, before+2, storedSerial(t, svc, serialZone))
}

// TestSerial_AnswerTransferAndSignature: the SOA answer and the first and last
// record of the transfer have the raised serial, and the zone's signature over
// its SOA record verifies with it.
func TestSerial_AnswerTransferAndSignature(t *testing.T) {
	ctx := context.Background()
	const subZone = "lab.example.internal."
	svc := newSerialService(t, serialStart)
	svc.dnssecSvc, _ = createTestDNSSECServiceWithMock(t)
	for _, name := range []string{serialZone, subZone} {
		require.NoError(t, svc.CreateZoneFrom(ctx, serialTestZone(name, serialStart)))
	}

	require.NoError(t, svc.AddRecord(ctx, "www.example.internal.", "A", "192.0.2.1", 300))
	require.NoError(t, svc.RegisterWithNetworkZone(ctx, "device", "lab", "198.18.0.7"))

	for _, name := range []string{serialZone, subZone} {
		zone, err := svc.Zone(ctx, name)
		require.NoError(t, err)

		answer, err := parseQueriedRecord(dns.TypeSOA, name, zone)
		require.NoError(t, err)
		require.Len(t, answer, 1)
		assert.Equal(t, serialStart+1, answer[0].(*dns.SOA).Serial, name)

		transfer, err := svc.ZoneTransfer(ctx, name)
		require.NoError(t, err)
		require.Greater(t, len(transfer), 2)
		assert.Equal(t, serialStart+1, transfer[0].(*dns.SOA).Serial, name)
		assert.Equal(t, serialStart+1, transfer[len(transfer)-1].(*dns.SOA).Serial, name)

		sigs, err := parseQueriedRecord(dns.TypeRRSIG, name, zone)
		require.NoError(t, err)
		keys, err := parseQueriedRecord(dns.TypeDNSKEY, name, zone)
		require.NoError(t, err)
		verifyRRSIG(t, findRRSIG(t, sigs, dns.TypeSOA), answer, keys)
	}

	// The same record again renews the signatures and keeps the serial.
	require.NoError(t, svc.AddRecord(ctx, "www.example.internal.", "A", "192.0.2.1", 300))
	assert.Equal(t, serialStart+1, storedSerial(t, svc, serialZone))
}

// TestSerial_UnreadableStoreSavesNothing: a stored serial that cannot be read
// may be higher than the one at hand, so the zone is not saved over it.
func TestSerial_UnreadableStoreSavesNothing(t *testing.T) {
	store := &unreadableZoneDAO{}
	svc := &Service{params: &Params{TenantID: "platform", Config: &Config{}}, zoneDAO: store}

	err := svc.Save(context.Background(), serialTestZone(serialZone, 1))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "store unavailable")
	assert.False(t, store.saved)
}

// unsavableZoneDAO refuses every save.
type unsavableZoneDAO struct{ dao.ZoneDAO }

func (unsavableZoneDAO) Save(context.Context, *entities.Zone) error {
	return errors.New("save refused")
}

func TestSerial_FailedSaveKeepsIt(t *testing.T) {
	ctx := context.Background()
	svc := newSerialService(t, serialStart, serialZone)
	stored := svc.zoneDAO
	svc.zoneDAO = unsavableZoneDAO{stored}
	require.Error(t, svc.AddRecord(ctx, "www.example.internal.", "A", "192.0.2.1", 300))

	svc.zoneDAO = stored
	assert.Equal(t, serialStart, storedSerial(t, svc, serialZone))
	require.NoError(t, svc.AddRecord(ctx, "www.example.internal.", "A", "192.0.2.1", 300))
	assert.Equal(t, serialStart+1, storedSerial(t, svc, serialZone))
}

// setupSerialPlugin gives the plugin a store and no DNSSEC, and restores the
// package state when the test ends.
func setupSerialPlugin(t *testing.T) dao.ZoneDAO {
	t.Helper()
	setupPublicAddressZoneTest(t)
	origDAO := zoneDAO
	t.Cleanup(func() { zoneDAO = origDAO })
	Configuration = nil
	zones, err := createTestDatastore(t).ZoneDAO()
	require.NoError(t, err)
	zoneDAO = zones
	return zones
}

// TestSerial_RestartNeverLowersIt: the configured zone, applied again at a
// start or saved through the plugin, leaves the higher stored serial.
func TestSerial_RestartNeverLowersIt(t *testing.T) {
	ctx := context.Background()
	zones := setupSerialPlugin(t)
	serial := func() uint32 {
		zone, err := zones.GetByName(ctx, serialZone)
		require.NoError(t, err)
		return zone.RecordSet.SOARecord.Serial
	}

	require.NoError(t, processZone(*serialTestZone(serialZone, 7), zones, "internal"))
	assert.Equal(t, uint32(7), serial(), "a first start keeps the configured serial")

	zone, err := zones.GetByName(ctx, serialZone)
	require.NoError(t, err)
	zone.RecordSet.SOARecord.Serial = serialStart
	require.NoError(t, zones.Save(ctx, zone))

	require.NoError(t, processZone(*serialTestZone(serialZone, 7), zones, "internal"))
	assert.Equal(t, serialStart, serial())

	require.NoError(t, Save(ctx, rebuiltZone(t, zones, 7)))
	assert.Equal(t, serialStart, serial())

	changed := rebuiltZone(t, zones, 7)
	changed.RecordSet.ARecords[0].Value = "198.18.0.2"
	require.NoError(t, Save(ctx, changed))
	assert.Equal(t, serialStart+1, serial())
}

// TestSerial_RestoredRecordWraps: a start that restores a held-back record
// raises the highest serial to 1, not to 0.
func TestSerial_RestoredRecordWraps(t *testing.T) {
	ctx := context.Background()
	zones := setupSerialPlugin(t)
	template := func() entities.Zone {
		zone := serialTestZone(serialZone, math.MaxUint32)
		zone.AddARecord(&entities.ARecord{Name: "www", Value: "${PUBLIC_IPv4}", TTL: 3600})
		return *zone
	}
	macros["PUBLIC_IPv4"] = ""
	require.NoError(t, processZone(template(), zones, "public"))
	macros["PUBLIC_IPv4"] = "192.0.2.20"
	require.NoError(t, processZone(template(), zones, "public"))

	zone, err := zones.GetByName(ctx, serialZone)
	require.NoError(t, err)
	assert.Len(t, zone.RecordSet.ARecords, 2)
	assert.Equal(t, uint32(1), zone.RecordSet.SOARecord.Serial)
}
