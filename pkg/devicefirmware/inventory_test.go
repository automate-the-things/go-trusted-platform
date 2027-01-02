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

package devicefirmware

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

// fakeReader is a controller client with a fixed answer.
type fakeReader struct {
	bmc.Client
	report *bmc.FirmwareReport
	err    error
}

func (f fakeReader) FirmwareInventory(context.Context) (*bmc.FirmwareReport, error) {
	return f.report, f.err
}

func collect(t *testing.T, client bmc.Client) *Inventory {
	t.Helper()
	inventory, err := Collect(context.Background(), client)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	return inventory
}

func inventoryOf(t *testing.T, records ...bmc.FirmwareRecord) *Inventory {
	t.Helper()
	return collect(t, fakeReader{report: &bmc.FirmwareReport{Records: records}})
}

// serverTLS trusts the certificate of a test server.
type serverTLS struct{ roots *x509.CertPool }

func (s serverTLS) TLSConfig(context.Context, string) (*tls.Config, error) {
	return &tls.Config{RootCAs: s.roots, MinVersion: tls.VersionTLS13}, nil
}

// softwareController serves resources as a Redfish controller over TLS and
// returns the client the platform's factory makes for it.
func softwareController(t *testing.T, resources map[string]string) bmc.Client {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := resources[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	}))
	t.Cleanup(server.Close)
	address, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(address.Port())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := bmc.NewDefaultClientFactory(slog.New(slog.DiscardHandler)).NewClient(&bmc.Config{
		Address: address.Hostname(), Port: port, Username: "admin", Password: "secret",
		Protocol: bmc.ProtocolRedfish, TLS: serverTLS{roots},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

// TestInventory_ListsEachKind reads a software controller that has one device
// of each kind, and one entry that cannot be read.
func TestInventory_ListsEachKind(t *testing.T) {
	const inv = "/redfish/v1/UpdateService/FirmwareInventory"
	client := softwareController(t, map[string]string{
		"/redfish/v1/": `{"@odata.id":"/redfish/v1/","RedfishVersion":"1.15.0","Systems":{"@odata.id":"/redfish/v1/Systems"},
			"Managers":{"@odata.id":"/redfish/v1/Managers"},"UpdateService":{"@odata.id":"/redfish/v1/UpdateService"}}`,
		"/redfish/v1/Systems":       `{"Members":[{"@odata.id":"/redfish/v1/Systems/1"}]}`,
		"/redfish/v1/Systems/1":     `{}`,
		"/redfish/v1/Managers":      `{"Members":[{"@odata.id":"/redfish/v1/Managers/1"}]}`,
		"/redfish/v1/Managers/1":    `{"Name":"BMC","FirmwareVersion":"7.10"}`,
		"/redfish/v1/UpdateService": `{"FirmwareInventory":{"@odata.id":"` + inv + `"}}`,
		inv: `{"Members":[{"@odata.id":"` + inv + `/nic"},{"@odata.id":"` + inv + `/disk"},{"@odata.id":"` + inv + `/gpu"},
			{"@odata.id":"` + inv + `/cpld"},{"@odata.id":"` + inv + `/gone"}]}`,
		inv + "/nic":  `{"Version":"22.41","RelatedItem":[{"@odata.id":"/redfish/v1/nic1"}]}`,
		inv + "/disk": `{"Version":"EDA7","RelatedItem":[{"@odata.id":"/redfish/v1/disk1"}]}`,
		inv + "/gpu":  `{"Version":"96.00","RelatedItem":[{"@odata.id":"/redfish/v1/gpu1"}]}`,
		inv + "/cpld": `{"Version":"1.0.4"}`,

		"/redfish/v1/nic1":  `{"@odata.type":"#NetworkAdapter.v1_9_0.NetworkAdapter"}`,
		"/redfish/v1/disk1": `{"@odata.type":"#Drive.v1_17_0.Drive"}`,
		"/redfish/v1/gpu1":  `{"@odata.type":"#Processor.v1_18_0.Processor","ProcessorType":"GPU"}`,
	})

	got := make(map[string][3]string)
	for _, d := range collect(t, client).Devices {
		if len(d.Firmware) != 1 {
			t.Fatalf("device %s has firmware %+v, want one", d.ID, d.Firmware)
		}
		got[d.ID] = [3]string{string(d.Kind), d.Firmware[0].Revision, string(d.Firmware[0].Reason)}
	}
	want := map[string][3]string{
		"controller":        {"controller", "7.10", ""},
		"/redfish/v1/nic1":  {"network-adapter", "22.41", ""},
		"/redfish/v1/disk1": {"drive", "EDA7", ""},
		"/redfish/v1/gpu1":  {"accelerator", "96.00", ""},
		inv + "/cpld":       {"other", "1.0.4", ""},
		inv + "/gone":       {"other", "", "not-served"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("devices = %v, want %v", got, want)
	}
}

func TestInventory_UnreadableDeviceIsListedAsSuch(t *testing.T) {
	tests := map[string]struct {
		err  error
		want Reason
	}{
		"no revision":          {nil, ReasonNoRevision},
		"no revision reported": {bmc.ErrFirmwareRevisionMissing{Component: "c"}, ReasonNoRevision},
		"not found":            {bmc.ErrRedfishRequest{StatusCode: http.StatusNotFound}, ReasonNotServed},
		"not implemented":      {bmc.ErrRedfishRequest{StatusCode: http.StatusNotImplemented}, ReasonNotServed},
		"unauthorized":         {bmc.ErrRedfishRequest{StatusCode: http.StatusUnauthorized}, ReasonRefused},
		"forbidden":            {bmc.ErrRedfishRequest{StatusCode: http.StatusForbidden}, ReasonRefused},
		"server error":         {bmc.ErrRedfishRequest{StatusCode: http.StatusInternalServerError}, ReasonUnreadable},
		"no answer":            {bmc.ErrRedfishRequest{Cause: errors.New("dial")}, ReasonUnreadable},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			devices := inventoryOf(t, bmc.FirmwareRecord{Device: "d", Component: "c", Err: tt.err}).Devices
			if len(devices) != 1 || len(devices[0].Firmware) != 1 {
				t.Fatalf("devices = %+v, want one with one firmware", devices)
			}
			f := devices[0].Firmware[0]
			if f.Reason != tt.want || f.Revision != "" || f.Detail == "" {
				t.Errorf("firmware = %+v, want reason %s with its detail", f, tt.want)
			}
		})
	}
}

// TestCollect_UnreadableControllerIsListedAsSuch covers a controller that
// gives nothing at all.
func TestCollect_UnreadableControllerIsListedAsSuch(t *testing.T) {
	tests := map[string]struct {
		client bmc.Client
		want   Reason
	}{
		"protocol without revisions": {bmc.NewMockClient(), ReasonNotServed},
		"refused": {fakeReader{err: bmc.ErrInventory{Cause: bmc.ErrRedfishRequest{StatusCode: http.StatusUnauthorized}}},
			ReasonRefused},
		"timeout": {fakeReader{err: bmc.ErrInventory{Cause: context.DeadlineExceeded}}, ReasonUnreadable},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			inventory := collect(t, tt.client)
			if !inventory.Partial || len(inventory.Devices) != 1 {
				t.Fatalf("inventory = %+v, want the controller alone, partial", inventory)
			}
			d := inventory.Devices[0]
			if d.ID != bmc.FirmwareDeviceController || d.Kind != bmc.FirmwareDeviceKindController || d.Firmware[0].Reason != tt.want {
				t.Errorf("device = %+v, want the controller with reason %s", d, tt.want)
			}
		})
	}
}

func TestCollect_StoppedReadIsAnError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	inventory, err := Collect(ctx, fakeReader{err: bmc.ErrInventory{Cause: ctx.Err()}})
	var canceled ErrCanceled
	if inventory != nil || !errors.As(err, &canceled) || !errors.Is(err, context.Canceled) {
		t.Errorf("Collect = %+v, %v, want ErrCanceled", inventory, err)
	}
}

func TestInventory_DeviceIsListedOnce(t *testing.T) {
	got := inventoryOf(t,
		bmc.FirmwareRecord{Device: "nic", Component: "/b", Version: "2"},
		bmc.FirmwareRecord{Device: "disk", Component: "/c", Version: "3"},
		bmc.FirmwareRecord{Device: "nic", DeviceName: "Adapter", Component: "/a", Version: "1"},
		bmc.FirmwareRecord{Device: "nic", Component: "/b", Version: "2"},
	).Devices
	want := []Device{
		{ID: "disk", Firmware: []Firmware{{ID: "/c", Revision: "3"}}},
		{ID: "nic", Name: "Adapter", Firmware: []Firmware{{ID: "/a", Revision: "1"}, {ID: "/b", Revision: "2"}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("devices = %+v, want %+v", got, want)
	}
}

func TestInventory_ChangeIsSeen(t *testing.T) {
	record := func(device, version string) bmc.FirmwareRecord {
		return bmc.FirmwareRecord{Device: device, Component: "/" + device, Version: version}
	}
	failed := func(device, text string) bmc.FirmwareRecord {
		return bmc.FirmwareRecord{Device: device, Component: "/" + device, Err: errors.New(text)}
	}
	before := inventoryOf(t, record("a", "1"), record("b", "1"), failed("c", "port 1"))
	partial := inventoryOf(t, record("a", "1"))
	partial.Partial = true
	second := bmc.FirmwareRecord{Device: "a", Component: "/a2", Version: "1"}
	two := inventoryOf(t, record("a", "1"), second)
	partialChanged := inventoryOf(t, record("a", "2"))
	partialChanged.Partial = true

	tests := map[string]struct {
		previous, current *Inventory
		want              []string
	}{
		"first list":         {nil, before, []string{"new a", "new b", "new c"}},
		"same":               {before, inventoryOf(t, record("a", "1"), record("b", "1"), failed("c", "port 2")), nil},
		"revision":           {before, inventoryOf(t, record("a", "1"), record("b", "2"), failed("c", "port 1")), []string{"changed b"}},
		"became unreadable":  {before, inventoryOf(t, failed("a", "x"), record("b", "1"), failed("c", "x")), []string{"changed a"}},
		"new and gone":       {before, inventoryOf(t, record("aa", "1"), record("b", "1"), failed("c", "x")), []string{"gone a", "new aa"}},
		"missing in partial": {before, partial, nil},

		"firmware gone":               {two, inventoryOf(t, record("a", "1")), []string{"changed a"}},
		"firmware new":                {inventoryOf(t, record("a", "1")), two, []string{"changed a"}},
		"firmware missing in partial": {two, partial, nil},
		"revision in partial":         {two, partialChanged, []string{"changed a"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var got []string
			for _, c := range tt.current.Changes(tt.previous) {
				switch {
				case c.Before == nil:
					got = append(got, "new "+c.After.ID)
				case c.After == nil:
					got = append(got, "gone "+c.Before.ID)
				default:
					got = append(got, "changed "+c.After.ID)
				}
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("changes = %v, want %v", got, tt.want)
			}
		})
	}
}
