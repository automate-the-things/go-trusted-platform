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

package bmc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

const testFirmwareInventory = "/redfish/v1/UpdateService/FirmwareInventory"

// firmwareServer serves the mock controller with resources on top of it, each
// a JSON body by path. An integer is answered as an HTTP status.
func firmwareServer(t *testing.T, resources map[string]any) *redfishClient {
	t.Helper()
	mux, _ := mockRedfishMux(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := resources[r.URL.RequestURI()]
		if !ok {
			mux.ServeHTTP(w, r)
			return
		}
		if status, ok := body.(int); ok {
			http.Error(w, http.StatusText(status), status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	}))
	t.Cleanup(server.Close)
	client := newTestRedfishClient(t, server)
	t.Cleanup(func() { client.Close() })
	return client
}

// firmwareResources is a controller with an update service and its inventory,
// whose members are the given links.
func firmwareResources(members ...string) map[string]any {
	refs := make([]string, len(members))
	for i, m := range members {
		refs[i] = fmt.Sprintf(`{"@odata.id":%q}`, m)
	}
	return map[string]any{
		"/redfish/v1/": `{"@odata.id":"/redfish/v1/","RedfishVersion":"1.15.0",
			"Systems":{"@odata.id":"/redfish/v1/Systems"},"Chassis":{"@odata.id":"/redfish/v1/Chassis"},
			"Managers":{"@odata.id":"/redfish/v1/Managers"},"UpdateService":{"@odata.id":"/redfish/v1/UpdateService"}}`,
		"/redfish/v1/Managers/1":     `{"Name":"Manager","FirmwareVersion":" 7.10.30 "}`,
		"/redfish/v1/UpdateService":  `{"FirmwareInventory":{"@odata.id":"` + testFirmwareInventory + `"}}`,
		testFirmwareInventory:        `{"Members":[` + strings.Join(refs, ",") + `]}`,
		testFirmwareInventory + "/X": `{"Name":"X","Version":"1"}`,
	}
}

func readFirmware(t *testing.T, client *redfishClient) *FirmwareReport {
	t.Helper()
	report, err := client.FirmwareInventory(context.Background())
	if err != nil {
		t.Fatalf("FirmwareInventory: %v", err)
	}
	return report
}

var controllerRecord = FirmwareRecord{
	Device: FirmwareDeviceController, Kind: FirmwareDeviceKindController, DeviceName: "Manager",
	Component: "/redfish/v1/Managers/1", ComponentName: "Manager", Version: "7.10.30",
}

func TestRedfishFirmware_ControllerAndInventory(t *testing.T) {
	inv := testFirmwareInventory
	resources := firmwareResources(inv+"/BMC", inv+"/NIC", inv+"/Disks")
	resources[inv] = `{"Members":[{"@odata.id":"` + inv + `/BMC"},{"@odata.id":"` + inv + `/NIC"},{"@odata.id":"` + inv + `/Disks"}],
		"Members@odata.nextLink":"` + inv + `?$skip=3"}`
	// The second page links the NIC again.
	resources[inv+"?$skip=3"] = `{"Members":[{"@odata.id":"` + inv + `/NIC"},{"@odata.id":"` + inv + `/GPU"},
		{"@odata.id":"` + inv + `/CPU"},{"@odata.id":"` + inv + `/PSU"},{"@odata.id":"` + inv + `/CPLD"}]}`
	resources[inv+"/BMC"] = `{"Name":"BMC","Version":"7.10.30","RelatedItem":[{"@odata.id":"/redfish/v1/Managers/1/"}]}`
	resources[inv+"/NIC"] = `{"Name":"NIC firmware","Version":"22.41","RelatedItem":[{"@odata.id":"/redfish/v1/Chassis/1/NetworkAdapters/1"}]}`
	resources[inv+"/Disks"] = `{"Name":"Disk firmware","Version":"EDA7","RelatedItem":[{"@odata.id":"/redfish/v1/Drives/1"},{"@odata.id":"/redfish/v1/Drives/2"},{"@odata.id":"/redfish/v1/Drives/1/"}]}`
	resources[inv+"/GPU"] = `{"Name":"GPU firmware","Version":"96.00","RelatedItem":[{"@odata.id":"/redfish/v1/Systems/1/Processors/GPU1"}]}`
	resources[inv+"/CPU"] = `{"Name":"Microcode","Version":"0x2b","RelatedItem":[{"@odata.id":"/redfish/v1/Systems/1/Processors/CPU1"}]}`
	resources[inv+"/PSU"] = `{"Name":"PSU firmware","Version":"1.2","RelatedItem":[{"@odata.id":"/redfish/v1/Chassis/1/Power#/PowerSupplies/0"},{"@odata.id":"/redfish/v1/Chassis/1/Power#/PowerSupplies/1"}]}`
	resources[inv+"/CPLD"] = `{"Name":"CPLD","Version":"1.0.4"}`
	resources["/redfish/v1/Chassis/1/NetworkAdapters/1"] = `{"@odata.type":"#NetworkAdapter.v1_9_0.NetworkAdapter","Name":"Adapter 1"}`
	resources["/redfish/v1/Drives/1"] = `{"@odata.type":"#Drive.v1_17_0.Drive","Name":"Drive 1"}`
	resources["/redfish/v1/Drives/2"] = http.StatusInternalServerError
	resources["/redfish/v1/Systems/1/Processors/GPU1"] = `{"@odata.type":"#Processor.v1_18_0.Processor","Name":"GPU 1","ProcessorType":"GPU"}`
	resources["/redfish/v1/Systems/1/Processors/CPU1"] = `{"@odata.type":"#Processor.v1_18_0.Processor","Name":"CPU 1","ProcessorType":"CPU"}`

	report := readFirmware(t, firmwareServer(t, resources))
	if report.Partial {
		t.Error("a full read is marked as partial")
	}
	other := FirmwareDeviceKindOther
	want := []FirmwareRecord{
		controllerRecord,
		{Device: FirmwareDeviceController, Kind: FirmwareDeviceKindController, Component: inv + "/BMC", ComponentName: "BMC", Version: "7.10.30"},
		{Device: "/redfish/v1/Chassis/1/NetworkAdapters/1", Kind: FirmwareDeviceKindNetworkAdapter, DeviceName: "Adapter 1", Component: inv + "/NIC", ComponentName: "NIC firmware", Version: "22.41"},
		{Device: "/redfish/v1/Drives/1", Kind: FirmwareDeviceKindDrive, DeviceName: "Drive 1", Component: inv + "/Disks", ComponentName: "Disk firmware", Version: "EDA7"},
		{Device: "/redfish/v1/Drives/2", Kind: other, Component: inv + "/Disks", ComponentName: "Disk firmware", Version: "EDA7"},
		{Device: "/redfish/v1/Systems/1/Processors/GPU1", Kind: FirmwareDeviceKindAccelerator, DeviceName: "GPU 1", Component: inv + "/GPU", ComponentName: "GPU firmware", Version: "96.00"},
		{Device: "/redfish/v1/Systems/1/Processors/CPU1", Kind: other, DeviceName: "CPU 1", Component: inv + "/CPU", ComponentName: "Microcode", Version: "0x2b"},
		{Device: "/redfish/v1/Chassis/1/Power#/PowerSupplies/0", Kind: other, Component: inv + "/PSU", ComponentName: "PSU firmware", Version: "1.2"},
		{Device: "/redfish/v1/Chassis/1/Power#/PowerSupplies/1", Kind: other, Component: inv + "/PSU", ComponentName: "PSU firmware", Version: "1.2"},
		{Device: inv + "/CPLD", Kind: other, DeviceName: "CPLD", Component: inv + "/CPLD", ComponentName: "CPLD", Version: "1.0.4"},
	}
	if !slices.Equal(report.Records, want) {
		t.Errorf("records =\n%+v\nwant\n%+v", report.Records, want)
	}
}

func TestRedfishFirmware_ControllerWithoutInventoryIsNotAnError(t *testing.T) {
	tests := map[string]func(map[string]any){
		"no update service": func(r map[string]any) { delete(r, "/redfish/v1/") },
		"update service not served": func(r map[string]any) {
			r["/redfish/v1/UpdateService"] = http.StatusNotFound
		},
		"no inventory link":    func(r map[string]any) { r["/redfish/v1/UpdateService"] = `{}` },
		"inventory not served": func(r map[string]any) { r[testFirmwareInventory] = http.StatusNotImplemented },
		"empty inventory":      func(r map[string]any) { r[testFirmwareInventory] = `{"Members":[]}` },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			resources := firmwareResources(testFirmwareInventory + "/X")
			change(resources)
			report := readFirmware(t, firmwareServer(t, resources))
			if want := []FirmwareRecord{controllerRecord}; report.Partial || !slices.Equal(report.Records, want) {
				t.Errorf("report = %+v, want %+v and not partial", report, want)
			}
		})
	}
}

// TestRedfishFirmware_UnreadResourceIsRecorded checks that what could not be
// read is a record with its error, and that the rest is still reported.
func TestRedfishFirmware_UnreadResourceIsRecorded(t *testing.T) {
	inv := testFirmwareInventory
	tests := map[string]struct {
		change    func(map[string]any)
		component string
		partial   bool
		target    any
	}{
		"controller": {func(r map[string]any) { r["/redfish/v1/Managers/1"] = `{"Name":1}` },
			"/redfish/v1/Managers/1", false, new(ErrRedfishRequest)},
		"update service": {func(r map[string]any) { r["/redfish/v1/UpdateService"] = http.StatusForbidden },
			"/redfish/v1/UpdateService", true, new(ErrRedfishRequest)},
		"update service on another host": {func(r map[string]any) {
			r["/redfish/v1/UpdateService"] = `{"FirmwareInventory":{"@odata.id":"https://other.invalid/x"}}`
		}, "/redfish/v1/UpdateService", true, new(ErrRedfishLink)},
		"inventory": {func(r map[string]any) { r[inv] = http.StatusServiceUnavailable }, inv, true, new(ErrRedfishRequest)},
		"pages that do not end": {func(r map[string]any) {
			r[inv] = `{"Members":[{"@odata.id":"` + inv + `/X"}],"Members@odata.nextLink":"` + inv + `"}`
		}, inv, true, new(ErrRedfishPaging)},
		"next page on another host": {func(r map[string]any) {
			r[inv] = `{"Members":[],"Members@odata.nextLink":"https://other.invalid/x"}`
		}, inv, true, new(ErrRedfishLink)},
		"second page not served": {func(r map[string]any) {
			r[inv] = `{"Members":[],"Members@odata.nextLink":"` + inv + `?p=2"}`
			r[inv+"?p=2"] = http.StatusNotFound
		}, inv + "?p=2", true, new(ErrRedfishRequest)},
		"member not served":      {func(r map[string]any) { r[inv+"/X"] = http.StatusNotFound }, inv + "/X", true, new(ErrRedfishRequest)},
		"member without a link":  {func(r map[string]any) { r[inv] = `{"Members":[{}]}` }, inv, true, new(ErrRedfishLink)},
		"member without version": {func(r map[string]any) { r[inv+"/X"] = `{"Name":"X"}` }, inv + "/X", false, new(ErrFirmwareRevisionMissing)},
		"too large a resource": {func(r map[string]any) {
			r[inv+"/X"] = `{"Version":"` + strings.Repeat("1", redfishMaxFirmwareBody) + `"}`
		}, inv + "/X", true, new(ErrRedfishRequest)},
		"too many devices": {func(r map[string]any) {
			items := make([]string, redfishMaxFirmwareRecords+1)
			for i := range items {
				items[i] = fmt.Sprintf(`{"@odata.id":"/redfish/v1/P#/%d"}`, i)
			}
			r[inv+"/X"] = `{"Version":"1","RelatedItem":[` + strings.Join(items, ",") + `]}`
		}, inv + "/X", true, new(ErrRedfishFirmwareBound)},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			resources := firmwareResources(inv + "/X")
			tt.change(resources)
			report := readFirmware(t, firmwareServer(t, resources))
			if report.Partial != tt.partial {
				t.Errorf("partial = %t, want %t", report.Partial, tt.partial)
			}
			var failed []FirmwareRecord
			for _, r := range report.Records {
				if r.Err != nil {
					failed = append(failed, r)
				}
			}
			if len(failed) != 1 || failed[0].Component != tt.component || failed[0].Version != "" {
				t.Fatalf("failed records = %+v, want one for %s", failed, tt.component)
			}
			if !errors.As(failed[0].Err, tt.target) {
				t.Errorf("error = %v, want a %T", failed[0].Err, tt.target)
			}
			if failed[0].Err.Error() == "" {
				t.Error("the error says nothing")
			}
			if name != "controller" && report.Records[0] != controllerRecord {
				t.Errorf("controller = %+v, want %+v", report.Records[0], controllerRecord)
			}
		})
	}
}

// TestRedfishFirmware_RelatedItemOffTheController checks that a link to
// another host is not followed and that the firmware is still listed.
func TestRedfishFirmware_RelatedItemOffTheController(t *testing.T) {
	var asked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Store(true) }))
	t.Cleanup(other.Close)
	path := testFirmwareInventory + "/X"
	resources := firmwareResources(path)
	resources[path] = `{"Name":"X","Version":"1","RelatedItem":[{"@odata.id":"` + other.URL + `/d"}]}`

	report := readFirmware(t, firmwareServer(t, resources))
	want := []FirmwareRecord{controllerRecord,
		{Device: path, Kind: FirmwareDeviceKindOther, DeviceName: "X", Component: path, ComponentName: "X", Version: "1"}}
	if !slices.Equal(report.Records, want) {
		t.Errorf("records = %+v, want %+v", report.Records, want)
	}
	if asked.Load() {
		t.Error("the other host was asked")
	}
}

func TestRedfishFirmware_NothingFromTheControllerIsAnError(t *testing.T) {
	t.Run("no service", func(t *testing.T) {
		client := firmwareServer(t, map[string]any{"/redfish/v1/": http.StatusInternalServerError})
		report, err := client.FirmwareInventory(context.Background())
		var inventory ErrInventory
		if report != nil || !errors.As(err, &inventory) {
			t.Errorf("FirmwareInventory = %+v, %v, want ErrInventory", report, err)
		}
	})
	t.Run("stopped after discovery", func(t *testing.T) {
		client := firmwareServer(t, firmwareResources(testFirmwareInventory+"/X"))
		if err := client.ensureDiscovered(context.Background()); err != nil {
			t.Fatalf("discovery: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		report, err := client.FirmwareInventory(ctx)
		if report != nil || !errors.Is(err, context.Canceled) {
			t.Errorf("FirmwareInventory = %+v, %v, want the cancellation", report, err)
		}
	})
}
