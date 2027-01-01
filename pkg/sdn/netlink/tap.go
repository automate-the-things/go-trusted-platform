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

package netlink

import (
	"errors"
	"os"

	vnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// CreateTAP creates a TAP device with the specified configuration
func (m *Manager) CreateTAP(config *TAPConfig) error {
	if err := config.Validate(); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	tapAttrs, err := addTAP(config)
	if err != nil {
		return err
	}

	// The library leaves the queue it opened with the caller. Only one process
	// at a time can hold it, so QEMU cannot open the TAP before it is closed.
	// A TAP that does not persist ends with that descriptor and keeps it.
	created := false
	defer func() {
		if created {
			m.releaseTAPFiles(config, tapAttrs.Fds)
			return
		}
		closeTAPFiles(tapAttrs.Fds)
	}()

	// Set MTU if specified
	if config.MTU > 0 {
		link, err := getOps().LinkByName(config.Name)
		if err != nil {
			// Clean up the created interface
			_ = m.deleteLinkUnsafe(config.Name)
			return ErrSetupFailed(config.Name, "get link after create", err)
		}

		if err := getOps().LinkSetMTU(link, config.MTU); err != nil {
			// Clean up the created interface
			_ = m.deleteLinkUnsafe(config.Name)
			return ErrSetupFailed(config.Name, "set MTU", err)
		}
	}

	created = true
	return nil
}

// CreateTAPWithIndex creates a TAP device as CreateTAP does and returns its
// interface index. The index is that of the created device, also when another
// one has taken the name since: it is checked, and the device is set up and on
// a failure removed, while the queue that created it is open. A multi-queue
// device leaves no such queue and is refused.
func (m *Manager) CreateTAPWithIndex(config *TAPConfig) (int, error) {
	if err := config.Validate(); err != nil {
		return 0, err
	}
	if config.MultiQueue {
		return 0, ErrCreateFailed(config.Name, errNoTAPQueue)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	tap, err := addTAP(config)
	if err != nil {
		return 0, err
	}
	if len(tap.Fds) == 0 {
		return 0, ErrCreateFailed(config.Name, errNoTAPQueue)
	}
	if err := setUpNewTAP(tap, config.MTU); err != nil {
		// The device ends with its queue once it does not persist.
		err = errors.Join(err, dropTAPPersist(tap.Fds[0]))
		closeTAPFiles(tap.Fds)
		return 0, err
	}
	m.releaseTAPFiles(config, tap.Fds)
	return tap.Index, nil
}

// setUpNewTAP checks that the index the library looked up by name is that of
// the device of the open queue, and sets the MTU of the device by that index.
func setUpNewTAP(tap *vnl.Tuntap, mtu int) error {
	// The queue answers only while its device exists. The device was there
	// under this name before the look-up, and it still is.
	name, err := tapQueueName(tap.Fds[0])
	if err != nil {
		return ErrSetupFailed(tap.Name, "identify the device", err)
	}
	if name != tap.Name || tap.Index <= 0 {
		return ErrSetupFailed(tap.Name, "identify the device", errNoLinkIndex)
	}
	if mtu > 0 {
		link := &vnl.Device{LinkAttrs: vnl.LinkAttrs{Index: tap.Index, Name: tap.Name}}
		if err := getOps().LinkSetMTU(link, mtu); err != nil {
			return ErrSetupFailed(tap.Name, "set MTU", err)
		}
	}
	return nil
}

// tapQueueName returns the name of the device an open queue belongs to. The
// kernel refuses once that device is deleted. Tests replace it.
var tapQueueName = func(queue *os.File) (name string, err error) {
	err = controlTAPQueue(queue, func(fd int) error {
		req, err := unix.NewIfreq("")
		if err != nil {
			return err
		}
		if err := unix.IoctlIfreq(fd, unix.TUNGETIFF, req); err != nil {
			return err
		}
		name = req.Name()
		return nil
	})
	return name, err
}

// dropTAPPersist makes the device of an open queue end with its last queue.
// Tests replace it.
var dropTAPPersist = func(queue *os.File) error {
	return controlTAPQueue(queue, func(fd int) error {
		err := unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 0)
		if errors.Is(err, unix.EBADFD) {
			return nil // the device is gone already
		}
		return err
	})
}

// controlTAPQueue calls do with the descriptor of an open queue.
func controlTAPQueue(queue *os.File, do func(fd int) error) error {
	conn, err := queue.SyscallConn()
	if err != nil {
		return err
	}
	var doErr error
	if err := conn.Control(func(fd uintptr) { doErr = do(int(fd)) }); err != nil {
		return err
	}
	return doErr
}

// addTAP creates the TAP device and returns it with its open queues. The
// caller holds m.mu.
func addTAP(config *TAPConfig) (*vnl.Tuntap, error) {
	// Check if interface already exists
	if _, err := getOps().LinkByName(config.Name); err == nil {
		return nil, ErrAlreadyExists(config.Name)
	}

	// Create TAP interface attributes
	tapAttrs := vnl.Tuntap{
		LinkAttrs: vnl.LinkAttrs{
			Name: config.Name,
		},
		Mode:       vnl.TUNTAP_MODE_TAP,
		Flags:      vnl.TUNTAP_DEFAULTS,
		Queues:     1,
		Fds:        nil,
		Owner:      config.Owner,
		Group:      config.Group,
		NonPersist: !config.Persist,
	}

	// Enable multi-queue if requested
	if config.MultiQueue {
		tapAttrs.Flags |= vnl.TUNTAP_MULTI_QUEUE_DEFAULTS
		tapAttrs.Queues = 0 // Let kernel decide
	}

	// Create the TAP device
	if err := getOps().LinkAdd(&tapAttrs); err != nil {
		if isPermissionError(err) {
			return nil, ErrPermission("create TAP device", err)
		}
		if isExistsError(err) {
			return nil, ErrAlreadyExists(config.Name)
		}
		return nil, ErrCreateFailed(config.Name, err)
	}
	return &tapAttrs, nil
}

// releaseTAPFiles closes the queues of a device that is set up, or keeps them
// when it does not persist: such a device ends with them. The caller holds
// m.mu.
func (m *Manager) releaseTAPFiles(config *TAPConfig, files []*os.File) {
	if config.Persist {
		closeTAPFiles(files)
		return
	}
	if m.held == nil {
		m.held = make(map[string][]*os.File)
	}
	m.held[config.Name] = files
}

// closeTAPFile closes one queue of a TAP device. Tests replace it.
var closeTAPFile = (*os.File).Close

// closeTAPFiles closes the queues of a TAP device. The descriptors are gone
// even when Close reports an error, so there is nothing to do about one.
func closeTAPFiles(files []*os.File) {
	for _, f := range files {
		_ = closeTAPFile(f)
	}
}

// closeHeld closes the queues kept open for a TAP device that does not
// persist. The caller holds m.mu.
func (m *Manager) closeHeld(name string) {
	closeTAPFiles(m.held[name])
	delete(m.held, name)
}

// CreateTAPSimple creates a TAP device with simple parameters
// This is a convenience wrapper around CreateTAP. The device does not persist:
// it exists until it is deleted or this Manager is no longer in use.
func (m *Manager) CreateTAPSimple(name string, owner, group uint32) error {
	config := &TAPConfig{
		Name:       name,
		Owner:      owner,
		Group:      group,
		MultiQueue: false,
		Persist:    false,
		MTU:        0, // Use default
	}
	return m.CreateTAP(config)
}

// DeleteTAP deletes a TAP device
func (m *Manager) DeleteTAP(name string) error {
	return m.DeleteLink(name)
}

// DeleteTAPByIndex deletes the TAP device that GetTAP reported with this
// interface index. The kernel is asked by index, so a later device of the same
// name stays: the answer is then a not-found error.
func (m *Manager) DeleteTAPByIndex(name string, index int) error {
	if len(name) == 0 {
		return ErrInvalidName(name)
	}
	if index <= 0 {
		return ErrDeleteFailed(name, errNoLinkIndex)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if err := getOps().LinkDel(&vnl.Device{LinkAttrs: vnl.LinkAttrs{Index: index, Name: name}}); err != nil {
		if isNotFoundError(err) {
			return ErrNotFound(name)
		}
		if isPermissionError(err) {
			return ErrPermission("delete TAP", err)
		}
		return ErrDeleteFailed(name, err)
	}
	m.closeHeld(name)

	return nil
}

// errNoLinkIndex refuses a delete by index that names no device.
var errNoLinkIndex = errors.New("interface index is required")

// errNoTAPQueue refuses to identify a device that left no open queue.
var errNoTAPQueue = errors.New("the device has no open queue to identify it")

// GetTAP retrieves information about a TAP device
func (m *Manager) GetTAP(name string) (*TAPInfo, error) {
	if len(name) == 0 {
		return nil, ErrInvalidName(name)
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	link, err := getOps().LinkByName(name)
	if err != nil {
		if isNotFoundError(err) {
			return nil, ErrNotFound(name)
		}
		return nil, ErrSetupFailed(name, "get TAP", err)
	}

	// Verify it's a TAP device
	tuntap, ok := link.(*vnl.Tuntap)
	if !ok {
		return nil, ErrSetupFailed(name, "not a TAP device", nil)
	}

	if tuntap.Mode != vnl.TUNTAP_MODE_TAP {
		return nil, ErrSetupFailed(name, "not a TAP device (is TUN)", nil)
	}

	return tuntapToTAPInfo(tuntap), nil
}

// ListTAPs returns a list of all TAP devices
func (m *Manager) ListTAPs() ([]*TAPInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	links, err := getOps().LinkList()
	if err != nil {
		return nil, ErrSetupFailed("all", "list TAPs", err)
	}

	result := make([]*TAPInfo, 0)
	for _, link := range links {
		if tuntap, ok := link.(*vnl.Tuntap); ok {
			if tuntap.Mode == vnl.TUNTAP_MODE_TAP {
				result = append(result, tuntapToTAPInfo(tuntap))
			}
		}
	}

	return result, nil
}

// SetTAPUp brings a TAP interface up
func (m *Manager) SetTAPUp(name string) error {
	return m.SetLinkUp(name)
}

// SetTAPDown brings a TAP interface down
func (m *Manager) SetTAPDown(name string) error {
	return m.SetLinkDown(name)
}

// tuntapToTAPInfo converts a netlink.Tuntap to TAPInfo
func tuntapToTAPInfo(tuntap *vnl.Tuntap) *TAPInfo {
	linkInfo := linkToInfo(tuntap)

	multiQueue := (tuntap.Flags & vnl.TUNTAP_MULTI_QUEUE) != 0
	persist := !tuntap.NonPersist

	return &TAPInfo{
		LinkInfo:   *linkInfo,
		Owner:      tuntap.Owner,
		Group:      tuntap.Group,
		MultiQueue: multiQueue,
		Persist:    persist,
	}
}

// deleteLinkUnsafe deletes a link without acquiring the mutex
// This is used internally for cleanup operations
func (m *Manager) deleteLinkUnsafe(name string) error {
	link, err := getOps().LinkByName(name)
	if err != nil {
		return err
	}
	return getOps().LinkDel(link)
}
