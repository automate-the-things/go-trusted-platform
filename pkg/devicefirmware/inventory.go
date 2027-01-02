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
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

// Reason says why a firmware has no revision. It is a fixed word, so that the
// same failure read twice is not a change.
type Reason string

// The reasons for a firmware without a revision.
const (
	// ReasonNotServed: the controller does not serve the resource, or its
	// protocol reads no revisions.
	ReasonNotServed Reason = "not-served"
	// ReasonRefused: the controller refused the account.
	ReasonRefused Reason = "refused"
	// ReasonNoRevision: the controller lists the firmware without a revision.
	ReasonNoRevision Reason = "no-revision"
	// ReasonUnreadable: the read failed in any other way.
	ReasonUnreadable Reason = "unreadable"
)

// Firmware is one firmware of a device. Either Revision or Reason is set.
type Firmware struct {
	// ID is the resource the revision is read from.
	ID       string
	Name     string
	Revision string
	Reason   Reason
	// Detail is the error behind Reason, for an operator. Its text can differ
	// between two reads of the same failure.
	Detail string
}

// Device is one entry of the list.
type Device struct {
	// ID is bmc.FirmwareDeviceController for the controller, and the path the
	// controller gives the device for every other.
	ID       string
	Kind     bmc.FirmwareDeviceKind
	Name     string
	Firmware []Firmware
}

// Inventory lists the devices of a node with their firmware, each device once,
// ordered by ID.
type Inventory struct {
	Devices []Device
	// Partial is set when the controller could not name all of its devices.
	Partial bool
}

// Change is a device whose firmware differs between two lists. Before is nil
// for a device that is new, and After for one that is gone.
type Change struct {
	Before *Device
	After  *Device
}

// Collect lists the firmware that the management controller behind client
// answers for. A controller that cannot be read is listed with the reason.
// The error is for a caller that stopped the read.
func Collect(ctx context.Context, client bmc.Client) (*Inventory, error) {
	reader, ok := client.(bmc.FirmwareReader)
	if !ok {
		return unreadController(ErrNoFirmwareReader{}), nil
	}
	report, err := reader.FirmwareInventory(ctx)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, ErrCanceled{Cause: err}
		}
		return unreadController(err), nil
	}
	return newInventory(report), nil
}

// unreadController is the list of a node whose controller gave nothing.
func unreadController(err error) *Inventory {
	return newInventory(&bmc.FirmwareReport{
		Partial: true,
		Records: []bmc.FirmwareRecord{{
			Device:    bmc.FirmwareDeviceController,
			Kind:      bmc.FirmwareDeviceKindController,
			Component: bmc.FirmwareDeviceController,
			Err:       err,
		}},
	})
}

// newInventory gathers the records of each device into one entry.
func newInventory(report *bmc.FirmwareReport) *Inventory {
	devices := make(map[string]*Device)
	for i := range report.Records {
		record := &report.Records[i]
		device, ok := devices[record.Device]
		if !ok {
			device = &Device{ID: record.Device, Kind: record.Kind}
			devices[record.Device] = device
		}
		if device.Name == "" {
			device.Name = record.DeviceName
		}
		if slices.ContainsFunc(device.Firmware, func(f Firmware) bool { return f.ID == record.Component }) {
			continue
		}
		device.Firmware = append(device.Firmware, newFirmware(record))
	}

	inventory := &Inventory{Partial: report.Partial, Devices: make([]Device, 0, len(devices))}
	for _, device := range devices {
		slices.SortFunc(device.Firmware, func(a, b Firmware) int { return strings.Compare(a.ID, b.ID) })
		inventory.Devices = append(inventory.Devices, *device)
	}
	slices.SortFunc(inventory.Devices, func(a, b Device) int { return strings.Compare(a.ID, b.ID) })
	return inventory
}

// newFirmware turns a record into the entry of its firmware. A record with
// neither a revision nor an error has no revision.
func newFirmware(record *bmc.FirmwareRecord) Firmware {
	firmware := Firmware{ID: record.Component, Name: record.ComponentName}
	err := record.Err
	if err == nil && record.Version == "" {
		err = bmc.ErrFirmwareRevisionMissing{Component: record.Component}
	}
	if err != nil {
		firmware.Reason = reasonOf(err)
		firmware.Detail = err.Error()
		return firmware
	}
	firmware.Revision = record.Version
	return firmware
}

// reasonsByStatus gives the reason for an HTTP status of the controller. Any
// other status is ReasonUnreadable.
var reasonsByStatus = map[int]Reason{
	http.StatusUnauthorized:   ReasonRefused,
	http.StatusForbidden:      ReasonRefused,
	http.StatusNotFound:       ReasonNotServed,
	http.StatusNotImplemented: ReasonNotServed,
}

// reasonOf returns the reason that err stands for.
func reasonOf(err error) Reason {
	var missing bmc.ErrFirmwareRevisionMissing
	if errors.As(err, &missing) {
		return ReasonNoRevision
	}
	var noReader ErrNoFirmwareReader
	if errors.As(err, &noReader) {
		return ReasonNotServed
	}
	var request bmc.ErrRedfishRequest
	if errors.As(err, &request) {
		if reason, ok := reasonsByStatus[request.StatusCode]; ok {
			return reason
		}
	}
	return ReasonUnreadable
}

// Changes returns the devices whose firmware differs from previous, ordered by
// ID. With no previous list every device is new. A device or a firmware that is
// only missing from a partial list is not a change.
func (i *Inventory) Changes(previous *Inventory) []Change {
	before := make(map[string]*Device)
	if previous != nil {
		for d := range previous.Devices {
			before[previous.Devices[d].ID] = &previous.Devices[d]
		}
	}
	var changes []Change
	for d := range i.Devices {
		device := &i.Devices[d]
		old, known := before[device.ID]
		delete(before, device.ID)
		if known && i.sameDevice(old, device) {
			continue
		}
		changes = append(changes, Change{Before: old, After: device})
	}
	if !i.Partial {
		for _, old := range before {
			changes = append(changes, Change{Before: old})
		}
	}
	slices.SortFunc(changes, func(a, b Change) int { return strings.Compare(a.id(), b.id()) })
	return changes
}

// sameDevice reports whether the entry device of the list says nothing else
// than the earlier entry old.
func (i *Inventory) sameDevice(old, device *Device) bool {
	if !i.Partial && len(old.Firmware) != len(device.Firmware) {
		return false
	}
	return !slices.ContainsFunc(device.Firmware, func(f Firmware) bool {
		return !slices.ContainsFunc(old.Firmware, func(o Firmware) bool { return sameFirmware(o, f) })
	})
}

// id returns the ID of the device that changed.
func (c Change) id() string {
	if c.After != nil {
		return c.After.ID
	}
	return c.Before.ID
}

// sameFirmware reports whether two entries say the same about one firmware.
func sameFirmware(a, b Firmware) bool {
	return a.ID == b.ID && a.Revision == b.Revision && a.Reason == b.Reason
}
