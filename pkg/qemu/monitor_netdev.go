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

package qemu

import (
	"context"
	"encoding/json"
	"path"
	"slices"
	"strings"

	"github.com/digitalocean/go-qemu/qmp"
)

// peripheralPath is where QEMU keeps the devices that were given an id.
const peripheralPath = "/machine/peripheral"

// AddInterface gives the running guest a network interface on the root port
// nic names. The link stays down until SetLink raises it, so nothing passes
// before the host side is ready. When a step fails the back end is taken away
// again and nothing is left of the interface.
func (m *Monitor) AddInterface(ctx context.Context, nic NetworkInterface) error {
	if err := nic.validate(); err != nil {
		return err
	}
	if !m.connected.Load() {
		return ErrMonitorNotConnected{}
	}

	netdev := map[string]interface{}{
		"type":       "tap",
		"id":         netdevID(nic.ID),
		"ifname":     nic.TapDevice,
		"script":     "no",
		"downscript": "no",
		"vnet_hdr":   true,
	}
	if _, err := m.runCommand(qmp.Command{Execute: "netdev_add", Args: netdev}); err != nil {
		return err
	}

	// The first call stops the back end before the guest has the device. A
	// new device starts with its link up whatever its back end says, so the
	// second call is the one the guest sees.
	if err := m.SetLink(ctx, nic.ID, false); err != nil {
		m.removeBackEnd(nic.ID)
		return err
	}
	device := map[string]interface{}{
		"driver":     "virtio-net-pci",
		"id":         nicID(nic.ID),
		"netdev":     netdevID(nic.ID),
		"bus":        nic.RootPort,
		"csum":       false,
		"guest_csum": false,
	}
	if nic.MACAddress != "" {
		device["mac"] = nic.MACAddress
	}
	if _, err := m.runCommand(qmp.Command{Execute: "device_add", Args: device}); err != nil {
		m.removeBackEnd(nic.ID)
		return err
	}
	if err := m.SetLink(ctx, nic.ID, false); err != nil {
		if delErr := m.DeviceDel(ctx, nicID(nic.ID)); delErr != nil {
			m.logger.Warnf("network interface %s: device_del after a failed attach: %v", nic.ID, delErr)
		}
		m.removeBackEnd(nic.ID)
		return err
	}
	return nil
}

// SetLink raises or drops the link of an interface. It names the back end
// because QEMU then changes the guest's device with it; naming the device
// would leave the back end as it was.
func (m *Monitor) SetLink(_ context.Context, interfaceID string, up bool) error {
	if err := checkInterfaceID(interfaceID); err != nil {
		return err
	}
	_, err := m.runCommand(qmp.Command{Execute: "set_link", Args: map[string]interface{}{
		"name": netdevID(interfaceID), "up": up,
	}})
	return err
}

// RemoveInterface takes an interface from the running guest and then removes
// its back end. The guest has to give the device up, so the call waits for
// QEMU to report it gone until ctx ends. ErrInterfaceHeldByGuest means that it
// did not: the device and its back end are still there, and the call can be
// repeated.
func (m *Monitor) RemoveInterface(ctx context.Context, interfaceID string) error {
	if err := checkInterfaceID(interfaceID); err != nil {
		return err
	}
	device := nicID(interfaceID)
	w, ended, err := m.waitForDeletion(device)
	if err != nil {
		return err
	}
	defer m.dropWaiter(w)

	gone := false
	if err := m.DeviceDel(ctx, device); err != nil {
		names, listErr := m.peripherals()
		switch {
		case listErr != nil:
			return err
		case !slices.Contains(names, device):
			// The guest let go after an earlier call had stopped waiting.
			gone = true
		case !strings.Contains(err.Error(), "already in the process of unplug"):
			return err
		}
	}
	if !gone {
		select {
		case <-w.gone:
		case <-ended:
			return ErrMonitorNotConnected{}
		case <-ctx.Done():
			return &SentinelCauseError{Sentinel: ErrInterfaceHeldByGuest, Cause: ctx.Err()}
		}
	}
	_, err = m.runCommand(qmp.Command{Execute: "netdev_del", Args: map[string]interface{}{"id": netdevID(interfaceID)}})
	if gone && err != nil && strings.Contains(err.Error(), "not found") {
		return nil // an earlier call removed the back end as well
	}
	return err
}

// RootPortsInUse returns the root ports that have a device, as QEMU reports
// them. A device whose removal the guest has not finished still counts.
func (m *Monitor) RootPortsInUse(_ context.Context) ([]string, error) {
	names, err := m.peripherals()
	if err != nil {
		return nil, err
	}
	var used []string
	for _, name := range names {
		if isRootPort(name) {
			continue
		}
		raw, err := m.runCommand(qmp.Command{Execute: "qom-get", Args: map[string]interface{}{
			"path": path.Join(peripheralPath, name), "property": "parent_bus",
		}})
		if err != nil {
			return nil, err
		}
		var resp struct {
			Return string `json:"return"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return nil, ErrMonitorInvalidResponse{Command: "qom-get", Cause: err}
		}
		// A root port's bus has the name of the port.
		if port := path.Base(resp.Return); isRootPort(port) {
			used = append(used, port)
		}
	}
	return used, nil
}

// peripherals returns the ids of the machine's devices.
func (m *Monitor) peripherals() ([]string, error) {
	raw, err := m.runCommand(qmp.Command{Execute: "qom-list", Args: map[string]interface{}{"path": peripheralPath}})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Return []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"return"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, ErrMonitorInvalidResponse{Command: "qom-list", Cause: err}
	}
	var names []string
	for _, p := range resp.Return {
		if strings.HasPrefix(p.Type, "child<") {
			names = append(names, p.Name)
		}
	}
	return names, nil
}

// removeBackEnd takes back the back end of an interface whose attach failed.
func (m *Monitor) removeBackEnd(interfaceID string) {
	if _, err := m.runCommand(qmp.Command{Execute: "netdev_del", Args: map[string]interface{}{"id": netdevID(interfaceID)}}); err != nil {
		m.logger.Warnf("network interface %s: netdev_del after a failed attach: %v", interfaceID, err)
	}
}

func checkInterfaceID(id string) error {
	if !interfaceIDPattern.MatchString(id) {
		return &SentinelCauseError{Sentinel: ErrInvalidConfiguration, Cause: &MessageError{Msg: "network interface id \"" + id + "\" is not a QEMU identifier"}}
	}
	return nil
}
