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

package compute

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netlink"
)

const (
	// interfaceDetachWait bounds how long a detach waits for the guest.
	interfaceDetachWait = 10 * time.Second

	// interfacePortCleanupWait bounds the removal of a machine's host ports.
	interfacePortCleanupWait = 10 * time.Second

	// maxInterfaces is the management interface and one interface for each
	// root port.
	maxInterfaces = 1 + qemu.RootPortCount
)

// netMonitorOps is what interface management asks of a running QEMU.
type netMonitorOps interface {
	RootPortsInUse(ctx context.Context) ([]string, error)
	AddInterface(ctx context.Context, nic qemu.NetworkInterface) error
	SetLink(ctx context.Context, id string, up bool) error
	RemoveInterface(ctx context.Context, id string) error
}

var _ netMonitorOps = (*qemu.Monitor)(nil)

func defaultNetMonitorFor(ctx context.Context, inst *qemuInstance) (netMonitorOps, error) {
	mon, err := instanceMonitor(ctx, inst)
	if err != nil {
		return nil, err
	}
	return mon, nil
}

// interfacePort is the host side of an interface: a TAP device on the bridge.
// It is opened closed, so no frame passes it.
type interfacePort interface {
	TAP() string

	// Close stops all traffic and keeps the device QEMU has open.
	Close(ctx context.Context) error

	// Release takes the port off the bridge and removes the device. After an
	// error it can be called again: what an earlier call removed is no error.
	Release(ctx context.Context) error
}

// ovsInterfacePort is an interfacePort on an Open vSwitch bridge.
type ovsInterfacePort struct {
	network *qemu.OVSNetwork
	links   *netlink.Manager
	tap     string

	// releasing is set by the first Release.
	releasing bool
}

// portConfig describes the port of an interface on the orchestrator's bridge.
// Its TAP device is held down.
func (o *QEMUOrchestrator) portConfig(instanceID string, nic InstanceInterface) *qemu.OVSConfig {
	return &qemu.OVSConfig{
		Enable:      true,
		BridgeName:  o.config.bridgeName(),
		SocketPath:  o.config.OVSSocketPath,
		ExternalIDs: map[string]string{"vm-id": instanceID, "interface-id": nic.ID},
		HoldDown:    true,
	}
}

// defaultOpenPort puts a new, closed port on the orchestrator's bridge.
func (o *QEMUOrchestrator) defaultOpenPort(ctx context.Context, instanceID string, nic InstanceInterface) (interfacePort, error) {
	network, err := qemu.NewOVSNetwork(&qemu.Config{OVS: o.portConfig(instanceID, nic)}, o.logger)
	if err != nil {
		return nil, err
	}
	if err := network.Setup(ctx); err != nil {
		return nil, errors.Join(err, network.Close())
	}
	port := &ovsInterfacePort{network: network, links: netlink.NewManager(), tap: network.GetTAPName()}
	if err := port.Close(ctx); err != nil {
		cleanupCtx, cancel := portCleanupContext(ctx)
		defer cancel()
		return nil, errors.Join(err, port.Release(cleanupCtx))
	}
	return port, nil
}

func (p *ovsInterfacePort) TAP() string { return p.tap }

func (p *ovsInterfacePort) Close(context.Context) error {
	err := p.links.SetTAPDown(p.tap)
	var linkErr *netlink.NetlinkError
	if p.releasing && errors.As(err, &linkErr) && linkErr.Type == netlink.ErrorTypeNotFound {
		return nil // a release that failed later on removed the device
	}
	return err
}

func (p *ovsInterfacePort) Release(ctx context.Context) error {
	p.releasing = true
	if err := p.network.Remove(ctx); err != nil {
		return err
	}
	return p.network.Close()
}

// portCleanupContext outlives ctx, so a port is removed when the request that
// opened it has ended.
func portCleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), interfacePortCleanupWait)
}

// interfacePorts are a machine's open ports by interface id.
type interfacePorts map[string]interfacePort

// releasePort removes the port of one interface. A port that could not be
// removed is logged and stays in ports, so a later call finishes the work.
func (o *QEMUOrchestrator) releasePort(ctx context.Context, ports interfacePorts, id string) error {
	port, ok := ports[id]
	if !ok {
		return nil
	}
	cleanupCtx, cancel := portCleanupContext(ctx)
	defer cancel()
	if err := port.Release(cleanupCtx); err != nil {
		o.logger.Errorf("Failed to remove port %s of network interface %s: %v", port.TAP(), id, err)
		return &WrappedError{Msg: "remove port " + port.TAP() + " of network interface " + id, Err: err}
	}
	delete(ports, id)
	return nil
}

// releasePorts removes every port in ports. Those that could not be removed
// are still in ports afterwards.
func (o *QEMUOrchestrator) releasePorts(ctx context.Context, ports interfacePorts) error {
	var errs []error
	for id := range ports {
		errs = append(errs, o.releasePort(ctx, ports, id))
	}
	return errors.Join(errs...)
}

// openPorts opens a port for each interface beside the management interface
// and returns what QEMU starts with. The list is checked before the first port
// is made. A failure removes the ports again and returns those that could not
// be removed.
func (o *QEMUOrchestrator) openPorts(ctx context.Context, instanceID string, list []InstanceInterface) ([]qemu.NetworkInterface, interfacePorts, error) {
	if err := checkSlots(list); err != nil {
		return nil, nil, err
	}
	var nics []qemu.NetworkInterface
	ports := make(interfacePorts)
	for _, nic := range list {
		if nic.Management {
			continue
		}
		port, err := o.openPort(ctx, instanceID, nic)
		if err != nil {
			err = errors.Join(err, o.releasePorts(ctx, ports))
			return nil, ports, &SentinelCauseError{Sentinel: ErrNetworkAttachmentFailed, Cause: err}
		}
		ports[nic.ID] = port
		nics = append(nics, nic.device(port.TAP()))
	}
	return nics, ports, nil
}

// closePorts closes every port in ports. Starting QEMU leaves their TAP
// devices down; a port that cannot be confirmed closed fails the start.
func closePorts(ctx context.Context, ports interfacePorts) error {
	for id, port := range ports {
		if err := port.Close(ctx); err != nil {
			return &SentinelCauseError{Sentinel: ErrNetworkAttachmentFailed, Cause: &WrappedError{Msg: "close the port of network interface " + id, Err: err}}
		}
	}
	return nil
}

// device is the interface as QEMU has it, on the given TAP device.
func (n InstanceInterface) device(tap string) qemu.NetworkInterface {
	return qemu.NetworkInterface{ID: n.ID, TapDevice: tap, MACAddress: n.MACAddress, RootPort: n.RootPort, HoldDown: true}
}

// takeLinksDown takes down the link of every interface QEMU was started with,
// as AddInterface does for one added later. Their ports are closed whether or
// not it succeeds.
func (o *QEMUOrchestrator) takeLinksDown(ctx context.Context, instanceID string, inst *qemuInstance) {
	if len(inst.ports) == 0 {
		return
	}
	mon, err := o.netMonitorFor(ctx, inst)
	if err != nil {
		o.logger.Warnf("Failed to take the links of VM %s down: %v", instanceID, err)
		return
	}
	for id := range inst.ports {
		if err := mon.SetLink(ctx, id, false); err != nil {
			o.logger.Warnf("Failed to take the link of network interface %s of VM %s down: %v", id, instanceID, err)
		}
	}
}

// interfacesExited removes the ports of a machine whose QEMU is gone, and the
// interfaces its guest had not given up. A port that could not be removed
// keeps its interface. The caller holds the instance lock.
func (o *QEMUOrchestrator) interfacesExited(ctx context.Context, inst *qemuInstance) error {
	err := o.releasePorts(ctx, inst.ports)
	if cfg := inst.instance.Config; cfg != nil {
		cfg.Interfaces = slices.DeleteFunc(cfg.Interfaces, func(n InstanceInterface) bool {
			return n.State == InterfaceDetaching && inst.ports[n.ID] == nil
		})
	}
	return err
}

// parseInterfaceMAC returns the canonical form of a guest's unicast address.
func parseInterfaceMAC(address string) (string, error) {
	mac, err := net.ParseMAC(address)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 {
		return "", invalidInterface(fmt.Sprintf("%q is not a unicast MAC address", address))
	}
	return mac.String(), nil
}

func invalidInterface(msg string) error {
	return &SentinelCauseError{Sentinel: ErrInvalidInterface, Cause: &MessageError{Msg: msg}}
}

// generateMAC returns a random address under QEMU's prefix.
func generateMAC() string {
	mac := net.HardwareAddr{0x52, 0x54, 0x00, 0, 0, 0}
	_, _ = rand.Read(mac[3:])
	return mac.String()
}

// addInterface returns list with an interface for req on a root port that is
// neither in list nor in used.
func addInterface(list []InstanceInterface, req InterfaceRequest, used []string) ([]InstanceInterface, error) {
	nic := InstanceInterface{
		ID:          generateDiskID(),
		Network:     req.Network,
		IPAddresses: slices.Clone(req.IPAddresses),
		State:       InterfaceAttached,
	}
	for _, ip := range nic.IPAddresses {
		if _, err := netip.ParseAddr(ip); err != nil {
			return nil, invalidInterface(fmt.Sprintf("%q is not an IP address", ip))
		}
	}
	taken := make(map[string]bool, len(list))
	used = slices.Clone(used)
	for _, other := range list {
		if mac, err := parseInterfaceMAC(other.MACAddress); err == nil {
			taken[mac] = true
		}
		if other.RootPort != "" {
			used = append(used, other.RootPort)
		}
	}
	if req.MACAddress == "" {
		nic.MACAddress = generateMAC()
		for taken[nic.MACAddress] {
			nic.MACAddress = generateMAC()
		}
	} else {
		mac, err := parseInterfaceMAC(req.MACAddress)
		if err != nil {
			return nil, err
		}
		if taken[mac] {
			return nil, invalidInterface("MAC address " + mac + " is already on this machine")
		}
		nic.MACAddress = mac
	}
	port, err := qemu.FreeRootPort(used)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrInvalidState, Cause: err}
	}
	nic.RootPort = port
	return append(list, nic), nil
}

// newInterfaces is the interface list of a new machine: the first request is
// its management interface.
func newInterfaces(reqs []InterfaceRequest) ([]InstanceInterface, error) {
	var list []InstanceInterface
	for i, req := range reqs {
		var err error
		if list, err = addInterface(list, req, nil); err != nil {
			return nil, err
		}
		if i == 0 {
			list[0].ID, list[0].RootPort, list[0].Management = ManagementInterfaceID, "", true
		}
	}
	return list, nil
}

// checkSlots refuses a list whose secondary interfaces do not each have a
// usable id and a root port of their own.
func checkSlots(list []InstanceInterface) error {
	var nics []qemu.NetworkInterface
	for _, nic := range list {
		if !nic.Management {
			nics = append(nics, nic.device(""))
		}
	}
	if err := qemu.ValidateInterfaceSlots(nics); err != nil {
		return &SentinelCauseError{Sentinel: ErrInvalidInterface, Cause: err}
	}
	return nil
}

// checkInterfaces refuses a list another host sent that this host would not
// have made.
func checkInterfaces(list []InstanceInterface) error {
	if len(list) > maxInterfaces {
		return invalidInterface(fmt.Sprintf("a machine has at most %d interfaces", maxInterfaces))
	}
	for i, nic := range list {
		first := i == 0
		if nic.Management != first || (nic.ID == ManagementInterfaceID) != first || (nic.RootPort == "") != first {
			return invalidInterface("the first interface, and no other, is the management interface")
		}
		if nic.State != InterfaceAttached {
			return invalidInterface(fmt.Sprintf("interface %q is not attached", nic.ID))
		}
		for _, ip := range nic.IPAddresses {
			if _, err := netip.ParseAddr(ip); err != nil {
				return invalidInterface(fmt.Sprintf("%q is not an IP address", ip))
			}
		}
		if nic.MACAddress == "" && nic.Management {
			continue
		}
		if _, err := parseInterfaceMAC(nic.MACAddress); err != nil {
			return err
		}
	}
	return checkSlots(list)
}

// managementMAC returns the address of the management interface: the one in the
// interface list, or MACAddress for a configuration that has no list or no
// address in it. It refuses a configuration that has two different ones.
func managementMAC(c *InstanceConfig) (string, error) {
	if len(c.Interfaces) == 0 || c.Interfaces[0].MACAddress == "" {
		return c.MACAddress, nil
	}
	listed, err := parseInterfaceMAC(c.Interfaces[0].MACAddress)
	if err != nil || c.MACAddress == "" {
		return listed, err
	}
	single, err := parseInterfaceMAC(c.MACAddress)
	if err != nil {
		return "", err
	}
	if single != listed {
		return "", invalidInterface(fmt.Sprintf("the management interface has the address %s in the interface list and %s in mac_address", listed, single))
	}
	return listed, nil
}

// lockForInterfaces returns the locked instance and its state. An interface
// changes only while the machine runs or is stopped, and not while it moves
// to another host, which was told the list when the move began.
func (o *QEMUOrchestrator) lockForInterfaces(instanceID string) (*qemuInstance, InstanceState, error) {
	if instanceID == "" {
		return nil, "", ErrInvalidInstanceID
	}
	o.mu.RLock()
	inst, exists := o.instances[instanceID]
	o.mu.RUnlock()
	if !exists {
		return nil, "", ErrInstanceNotFound
	}
	inst.mu.Lock()
	state, err := o.lifecycle.GetState(instanceID)
	if err == nil && state != StateRunning && state != StateStopped {
		err = &SentinelCauseError{Sentinel: ErrInvalidState, Cause: &MessageError{Msg: fmt.Sprintf("network interfaces cannot change in state %s", state)}}
	}
	if err == nil && inst.migrations > 0 {
		err = &SentinelCauseError{Sentinel: ErrInvalidState, Cause: &MessageError{Msg: "network interfaces cannot change during a migration"}}
	}
	if err != nil {
		inst.mu.Unlock()
		return nil, "", err
	}
	return inst, state, nil
}

// ListInterfaces returns the machine's interfaces, the management interface
// first.
func (o *QEMUOrchestrator) ListInterfaces(ctx context.Context, instanceID string) ([]InstanceInterface, error) {
	inst, err := o.Get(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	return inst.Config.NetworkInterfaces(), nil
}

// AttachInterface adds a network interface to a machine. A running machine
// gets the device at once, with its port closed and its link down; a stopped
// one has it at the next start. A failed attach leaves no port behind. A running
// SEV-SNP guest is refused with ErrSNPGuestUnsupported.
func (o *QEMUOrchestrator) AttachInterface(ctx context.Context, instanceID string, req InterfaceRequest) (*InstanceInterface, error) {
	inst, state, err := o.lockForInterfaces(instanceID)
	if err != nil {
		return nil, err
	}
	defer inst.mu.Unlock()

	attached := inst.instance.Config.NetworkInterfaces()
	if len(attached) == 0 {
		return nil, &InterfaceModeError{Mode: inst.instance.Config.NetworkMode}
	}

	// A disk is on a root port too, and a device keeps its port until the
	// guest lets go, so a running machine is asked.
	var mon netMonitorOps
	var used []string
	if state == StateRunning {
		if err := refuseSNPGuest(inst, "add a network interface to running"); err != nil {
			return nil, err
		}
		if mon, err = o.netMonitorFor(ctx, inst); err != nil {
			return nil, err
		}
		if used, err = mon.RootPortsInUse(ctx); err != nil {
			return nil, &WrappedError{Msg: "reading the root ports failed", Err: err}
		}
	}
	list, err := addInterface(attached, req, used)
	if err != nil {
		return nil, err
	}
	nic := list[len(list)-1]

	if state == StateRunning {
		port, err := o.openPort(ctx, instanceID, nic)
		if err != nil {
			return nil, &SentinelCauseError{Sentinel: ErrNetworkAttachmentFailed, Cause: err}
		}
		if inst.ports == nil {
			inst.ports = make(interfacePorts)
		}
		inst.ports[nic.ID] = port
		if err := mon.AddInterface(ctx, nic.device(port.TAP())); err != nil {
			err = errors.Join(err, o.releasePort(ctx, inst.ports, nic.ID))
			return nil, &SentinelCauseError{Sentinel: ErrNetworkAttachmentFailed, Cause: err}
		}
	}

	inst.instance.Config.Interfaces = list
	inst.instance.UpdatedAt = time.Now()
	o.logger.Infof("Attached network interface %s to VM %s", nic.ID, instanceID)
	return &cloneInterfaces(list[len(list)-1:])[0], nil
}

// DetachInterface removes a network interface from a machine. On a running
// machine the port is closed first, then the guest has interfaceDetachWait to
// give the device up. When it does not, or when the port cannot be removed,
// the port stays closed, the interface is listed as detaching, and the call can
// be repeated.
func (o *QEMUOrchestrator) DetachInterface(ctx context.Context, instanceID, interfaceID string) error {
	inst, state, err := o.lockForInterfaces(instanceID)
	if err != nil {
		return err
	}
	defer inst.mu.Unlock()

	list := inst.instance.Config.NetworkInterfaces()
	idx := interfaceIndex(list, interfaceID)
	switch {
	case idx < 0:
		return &SentinelCauseError{Sentinel: ErrInterfaceNotFound, Cause: &MessageError{Msg: interfaceID}}
	case list[idx].Management:
		return ErrManagementInterface
	}

	if state == StateRunning {
		if err := o.unplugInterface(ctx, inst, interfaceID, list, idx); err != nil {
			return err
		}
		// The lock was released during the wait, and the list may be another.
		list = inst.instance.Config.Interfaces
		if idx = interfaceIndex(list, interfaceID); idx < 0 {
			return nil
		}
	} else if err := o.removePort(ctx, inst, interfaceID); err != nil {
		// A stopped machine has a port only when its removal failed.
		return err
	}

	inst.instance.Config.Interfaces = slices.Delete(list, idx, idx+1)
	inst.instance.UpdatedAt = time.Now()
	o.logger.Infof("Detached network interface %s from VM %s", interfaceID, instanceID)
	return nil
}

func interfaceIndex(list []InstanceInterface, id string) int {
	return slices.IndexFunc(list, func(n InstanceInterface) bool { return n.ID == id })
}

// unplugInterface closes the port of list[idx], takes the device from the
// running guest and removes the port. The caller holds the instance lock,
// which is released while the guest is waited for, so that one guest does not
// block every list and get.
func (o *QEMUOrchestrator) unplugInterface(ctx context.Context, inst *qemuInstance, id string, list []InstanceInterface, idx int) error {
	mon, err := o.netMonitorFor(ctx, inst)
	if err != nil {
		return err
	}
	port := inst.ports[id]
	if port != nil {
		if err := port.Close(ctx); err != nil {
			return &SentinelCauseError{Sentinel: ErrNetworkDetachmentFailed, Cause: err}
		}
	}
	list[idx].State = InterfaceDetaching
	inst.instance.Config.Interfaces = list
	inst.instance.UpdatedAt = time.Now()

	inst.mu.Unlock()
	waitCtx, cancel := context.WithTimeout(ctx, interfaceDetachWait)
	err = mon.RemoveInterface(waitCtx, id)
	cancel()
	inst.mu.Lock()

	// A machine that ended during the wait has given up its interfaces.
	if interfaceIndex(inst.instance.Config.Interfaces, id) < 0 {
		return nil
	}
	if errors.Is(err, qemu.ErrInterfaceHeldByGuest) {
		return err
	}
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrNetworkDetachmentFailed, Cause: err}
	}
	return o.removePort(ctx, inst, id)
}

// removePort removes the port of an interface that is being detached.
func (o *QEMUOrchestrator) removePort(ctx context.Context, inst *qemuInstance, id string) error {
	if err := o.releasePort(ctx, inst.ports, id); err != nil {
		return &SentinelCauseError{Sentinel: ErrNetworkDetachmentFailed, Cause: err}
	}
	return nil
}
