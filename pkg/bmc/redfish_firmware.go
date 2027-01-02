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
	"net/url"
	"strings"
)

// FirmwareDeviceController is the FirmwareRecord.Device of the management
// controller itself, whichever resource of the controller names it.
const FirmwareDeviceController = "controller"

// redfishMaxFirmwarePages bounds a walk of the FirmwareInventory collection
// over Members@odata.nextLink.
const redfishMaxFirmwarePages = 64

// redfishMaxFirmwareRecords bounds the records one read keeps.
const redfishMaxFirmwareRecords = 4096

// redfishMaxFirmwareBody bounds one resource of a firmware read before it is
// decoded.
const redfishMaxFirmwareBody = 1 << 20

// FirmwareDeviceKind says what kind of device runs a firmware.
type FirmwareDeviceKind string

// The kinds of device a controller reports firmware for.
const (
	FirmwareDeviceKindController     FirmwareDeviceKind = "controller"
	FirmwareDeviceKindNetworkAdapter FirmwareDeviceKind = "network-adapter"
	FirmwareDeviceKindDrive          FirmwareDeviceKind = "drive"
	FirmwareDeviceKindAccelerator    FirmwareDeviceKind = "accelerator"
	// FirmwareDeviceKindOther is every other device, and one whose kind the
	// controller does not say.
	FirmwareDeviceKindOther FirmwareDeviceKind = "other"
)

// FirmwareRecord is one firmware of one device, as the controller reports it.
// Either Version is set or Err says why there is none.
type FirmwareRecord struct {
	// Device identifies the device: FirmwareDeviceController, or the Redfish
	// path of the resource. A firmware that names no device is a device of its
	// own, under the path of its inventory entry.
	Device     string
	Kind       FirmwareDeviceKind
	DeviceName string

	// Component is the Redfish path the revision was read from.
	Component     string
	ComponentName string
	Version       string
	Err           error
}

// FirmwareReport is what a controller says about the firmware of its machine.
type FirmwareReport struct {
	Records []FirmwareRecord

	// Partial is set when a read failed that could have named further devices,
	// so a device missing from Records may still be in the machine.
	Partial bool
}

// FirmwareReader is a Client that reads the firmware revisions of its
// controller and of the devices the controller's firmware inventory lists.
// The Redfish client is one.
type FirmwareReader interface {
	// FirmwareInventory reads the revisions. What cannot be read is a record
	// with its error. The error return is for a controller that gives nothing
	// at all, and for a context that ended.
	FirmwareInventory(ctx context.Context) (*FirmwareReport, error)
}

var _ FirmwareReader = (*redfishClient)(nil)

// redfishManagerFirmware is the part of a Manager resource that says what the
// controller runs.
type redfishManagerFirmware struct {
	Name            string `json:"Name"`
	FirmwareVersion string `json:"FirmwareVersion"`
}

// redfishUpdateServiceRoot is the part of the service root that links the
// UpdateService.
type redfishUpdateServiceRoot struct {
	UpdateService redfishRef `json:"UpdateService"`
}

// redfishUpdateService is the part of the UpdateService resource that links
// the firmware inventory.
type redfishUpdateService struct {
	FirmwareInventory redfishRef `json:"FirmwareInventory"`
}

// redfishSoftwareInventory is a SoftwareInventory resource: one firmware, and
// the devices that run it.
type redfishSoftwareInventory struct {
	Name        string       `json:"Name"`
	Version     string       `json:"Version"`
	RelatedItem []redfishRef `json:"RelatedItem"`
}

// redfishFirmwareDevice is the part of a device's resource that says what it
// is.
type redfishFirmwareDevice struct {
	ODataType     string `json:"@odata.type"`
	Name          string `json:"Name"`
	ProcessorType string `json:"ProcessorType"`
}

// redfishFirmwareKinds gives the kind of a device by its Redfish schema.
var redfishFirmwareKinds = map[string]FirmwareDeviceKind{
	"Manager":           FirmwareDeviceKindController,
	"NetworkAdapter":    FirmwareDeviceKindNetworkAdapter,
	"NetworkInterface":  FirmwareDeviceKindNetworkAdapter,
	"EthernetInterface": FirmwareDeviceKindNetworkAdapter,
	"Drive":             FirmwareDeviceKindDrive,
}

// redfishAcceleratorTypes are the ProcessorType values of a Processor that is
// an accelerator and not a CPU.
var redfishAcceleratorTypes = map[string]struct{}{
	"GPU":         {},
	"FPGA":        {},
	"DSP":         {},
	"Accelerator": {},
}

// kind returns the kind of the device. An @odata.type is
// "#Drive.v1_17_0.Drive".
func (d redfishFirmwareDevice) kind() FirmwareDeviceKind {
	schema, _, _ := strings.Cut(strings.TrimPrefix(d.ODataType, "#"), ".")
	if kind, ok := redfishFirmwareKinds[schema]; ok {
		return kind
	}
	if _, ok := redfishAcceleratorTypes[d.ProcessorType]; ok && schema == "Processor" {
		return FirmwareDeviceKindAccelerator
	}
	return FirmwareDeviceKindOther
}

// firmwareSubject is a device that an inventory entry names.
type firmwareSubject struct {
	id   string
	kind FirmwareDeviceKind
	name string
}

// firmwareWalk is one read of a controller's firmware revisions.
type firmwareWalk struct {
	client  *redfishClient
	manager string
	report  FirmwareReport
	// members holds the inventory entries read, so that one linked twice is
	// recorded once.
	members map[string]struct{}
	// subjects holds the devices read, by path, so that each is asked for once.
	subjects map[string]firmwareSubject
}

// FirmwareInventory implements FirmwareReader. The controller's own revision
// is Manager.FirmwareVersion; the others are the SoftwareInventory resources
// under UpdateService.FirmwareInventory, each for the devices its RelatedItem
// links. A controller without that inventory reports itself alone.
func (c *redfishClient) FirmwareInventory(ctx context.Context) (*FirmwareReport, error) {
	if err := c.ensureDiscovered(ctx); err != nil {
		return nil, ErrInventory{Cause: err}
	}
	managerLink, _ := c.managerPath.Load().(string)
	manager, err := c.transport.linkPath(redfishServiceRootPath, managerLink)
	if err != nil {
		return nil, ErrInventory{Cause: err}
	}
	w := &firmwareWalk{
		client:   c,
		manager:  manager,
		members:  make(map[string]struct{}),
		subjects: make(map[string]firmwareSubject),
	}
	w.readController(ctx)
	w.readInventory(ctx)
	// A read cut short by the caller is no statement about the machine.
	if err := ctx.Err(); err != nil {
		return nil, ErrInventory{Cause: err}
	}
	return &w.report, nil
}

// readController records the revision of the controller itself.
func (w *firmwareWalk) readController(ctx context.Context) {
	var mgr redfishManagerFirmware
	err := w.get(ctx, w.manager, &mgr)
	w.record(firmwareSubject{id: FirmwareDeviceController, kind: FirmwareDeviceKindController, name: mgr.Name},
		w.manager, mgr.Name, mgr.FirmwareVersion, err)
}

// readInventory records what the controller's firmware inventory lists.
func (w *firmwareWalk) readInventory(ctx context.Context) {
	page, err := w.inventoryPath(ctx)
	if err != nil {
		w.unlisted(page, err)
		return
	}
	pages := make(map[string]struct{})
	for page != "" && ctx.Err() == nil {
		if _, dup := pages[page]; dup || len(pages) >= redfishMaxFirmwarePages {
			w.unlisted(page, ErrRedfishPaging{Link: page, Pages: len(pages)})
			return
		}
		var collection redfishCollection
		if err := w.get(ctx, page, &collection); err != nil {
			if len(pages) == 0 && collectionAbsent(err) {
				return
			}
			w.unlisted(page, err)
			return
		}
		pages[page] = struct{}{}

		for i := range collection.Members {
			if ctx.Err() != nil {
				return
			}
			if len(w.report.Records) >= redfishMaxFirmwareRecords {
				w.unlisted(page, ErrRedfishFirmwareBound{Limit: redfishMaxFirmwareRecords})
				return
			}
			w.readMember(ctx, page, collection.Members[i].ODataID)
		}

		if collection.NextLink == "" {
			return
		}
		next, err := w.client.transport.linkPath(page, collection.NextLink)
		if err != nil {
			w.unlisted(page, err)
			return
		}
		page = next
	}
}

// inventoryPath returns the path of the firmware inventory, empty when the
// controller has none. With an error it is the path that could not be read.
func (w *firmwareWalk) inventoryPath(ctx context.Context) (string, error) {
	var root redfishUpdateServiceRoot
	if err := w.get(ctx, redfishServiceRootPath, &root); err != nil {
		return redfishServiceRootPath, err
	}
	if root.UpdateService.ODataID == "" {
		return "", nil
	}
	service, err := w.client.transport.linkPath(redfishServiceRootPath, root.UpdateService.ODataID)
	if err != nil {
		return redfishServiceRootPath, err
	}
	var update redfishUpdateService
	if err := w.get(ctx, service, &update); err != nil {
		if collectionAbsent(err) {
			return "", nil
		}
		return service, err
	}
	if update.FirmwareInventory.ODataID == "" {
		return "", nil
	}
	inventory, err := w.client.transport.linkPath(service, update.FirmwareInventory.ODataID)
	if err != nil {
		return service, err
	}
	return inventory, nil
}

// readMember records the inventory entry that page links as link, once for
// each device that runs it.
func (w *firmwareWalk) readMember(ctx context.Context, page, link string) {
	path, err := w.client.transport.linkPath(page, link)
	if err != nil {
		w.unlisted(page, err)
		return
	}
	if _, dup := w.members[path]; dup {
		return
	}
	w.members[path] = struct{}{}

	var entry redfishSoftwareInventory
	if err := w.get(ctx, path, &entry); err != nil {
		w.unlisted(path, err)
		return
	}
	named := make(map[string]struct{}, len(entry.RelatedItem))
	for _, item := range entry.RelatedItem {
		if ctx.Err() != nil {
			return
		}
		if len(w.report.Records) >= redfishMaxFirmwareRecords {
			w.unlisted(path, ErrRedfishFirmwareBound{Limit: redfishMaxFirmwareRecords})
			return
		}
		device, err := w.subject(ctx, path, item.ODataID)
		if err != nil {
			// The link names no device of this controller, so the firmware
			// stands under its own entry.
			device = firmwareSubject{id: path, kind: FirmwareDeviceKindOther, name: entry.Name}
		}
		if _, dup := named[device.id]; dup {
			continue
		}
		named[device.id] = struct{}{}
		w.record(device, path, entry.Name, entry.Version, nil)
	}
	if len(entry.RelatedItem) == 0 {
		w.record(firmwareSubject{id: path, kind: FirmwareDeviceKindOther, name: entry.Name},
			path, entry.Name, entry.Version, nil)
	}
}

// subject returns the device that the inventory entry from links as link. A
// device whose resource cannot be read keeps its path, with its kind unknown.
func (w *firmwareWalk) subject(ctx context.Context, from, link string) (firmwareSubject, error) {
	path, err := w.client.transport.linkPath(from, link)
	if err != nil {
		return firmwareSubject{}, err
	}
	if sameRedfishResource(path, w.manager) {
		return firmwareSubject{id: FirmwareDeviceController, kind: FirmwareDeviceKindController}, nil
	}
	parsed, err := url.Parse(link)
	if err != nil {
		return firmwareSubject{}, ErrRedfishLink{Link: link, Cause: err}
	}
	if parsed.Fragment != "" {
		// A part of a resource, such as one power supply of a Power resource.
		return firmwareSubject{id: path + "#" + parsed.Fragment, kind: FirmwareDeviceKindOther}, nil
	}
	path = strings.TrimSuffix(path, "/")
	if device, ok := w.subjects[path]; ok {
		return device, nil
	}
	device := firmwareSubject{id: path, kind: FirmwareDeviceKindOther}
	var resource redfishFirmwareDevice
	if err := w.get(ctx, path, &resource); err == nil {
		device.kind = resource.kind()
		device.name = resource.Name
	}
	w.subjects[path] = device
	return device, nil
}

// sameRedfishResource reports whether two paths name one resource: DSP0266
// lets a service write a path with or without the trailing slash.
func sameRedfishResource(a, b string) bool {
	return strings.TrimSuffix(a, "/") == strings.TrimSuffix(b, "/")
}

// record adds one firmware of device. A version the controller leaves empty is
// ErrFirmwareRevisionMissing.
func (w *firmwareWalk) record(device firmwareSubject, component, name, version string, err error) {
	version = strings.TrimSpace(version)
	if err != nil {
		version = ""
	} else if version == "" {
		err = ErrFirmwareRevisionMissing{Component: component}
	}
	w.report.Records = append(w.report.Records, FirmwareRecord{
		Device:        device.id,
		Kind:          device.kind,
		DeviceName:    device.name,
		Component:     component,
		ComponentName: name,
		Version:       version,
		Err:           err,
	})
}

// unlisted records a resource that could have named devices and was not read.
func (w *firmwareWalk) unlisted(path string, err error) {
	w.report.Partial = true
	w.record(firmwareSubject{id: path, kind: FirmwareDeviceKindOther}, path, "", "", err)
}

// get reads one resource into out.
func (w *firmwareWalk) get(ctx context.Context, path string, out any) error {
	return w.client.doGETBounded(ctx, path, out, redfishMaxFirmwareBody)
}
