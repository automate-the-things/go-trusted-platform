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
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/digitalocean/go-qemu/qmp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// greetingRetryPause is the time between two connections to a QMP socket when
// the first did not begin with a greeting or got the reply to another command.
const greetingRetryPause = 50 * time.Millisecond

// connectionCheck is the command that shows whether a new connection gets its
// own replies. It changes nothing in QEMU.
const connectionCheck = "query-version"

// VMStatus represents the current status of a QEMU virtual machine.
type VMStatus string

const (
	// VMStatusRunning indicates the VM is running normally.
	VMStatusRunning VMStatus = "running"

	// VMStatusPaused indicates the VM execution is paused.
	VMStatusPaused VMStatus = "paused"

	// VMStatusShutdown indicates the VM has been shut down.
	VMStatusShutdown VMStatus = "shutdown"

	// VMStatusPrelaunch indicates the VM is in prelaunch state.
	VMStatusPrelaunch VMStatus = "prelaunch"

	// VMStatusIOError indicates the VM has encountered an I/O error.
	VMStatusIOError VMStatus = "io-error"

	// VMStatusInternalError indicates the VM has encountered an internal error.
	VMStatusInternalError VMStatus = "internal-error"

	// VMStatusSuspended indicates the VM is suspended.
	VMStatusSuspended VMStatus = "suspended"

	// VMStatusGuestPanicked indicates the guest has panicked.
	VMStatusGuestPanicked VMStatus = "guest-panicked"

	// VMStatusUnknown indicates an unknown status.
	VMStatusUnknown VMStatus = "unknown"
)

// BlockDevice represents a QEMU block device.
type BlockDevice struct {
	Device    string           `json:"device"`
	Locked    bool             `json:"locked"`
	Removable bool             `json:"removable"`
	QDev      string           `json:"qdev,omitempty"`
	Type      string           `json:"type"`
	Inserted  *BlockDeviceInfo `json:"inserted,omitempty"`
}

// BlockDeviceInfo represents detailed information about an inserted block device.
type BlockDeviceInfo struct {
	File             string `json:"file"`
	NodeName         string `json:"node-name"`
	RO               bool   `json:"ro"`
	DRV              string `json:"drv"`
	BackingFile      string `json:"backing_file,omitempty"`
	BackingFileDepth int    `json:"backing_file_depth,omitempty"`
	Encrypted        bool   `json:"encrypted"`
	DetectZeroes     string `json:"detect_zeroes"`
	BPS              int64  `json:"bps"`
	BPSRead          int64  `json:"bps_rd"`
	BPSWrite         int64  `json:"bps_wr"`
	IOPS             int64  `json:"iops"`
	IOPSRead         int64  `json:"iops_rd"`
	IOPSWrite        int64  `json:"iops_wr"`
	Image            *Image `json:"image,omitempty"`
	Cache            *Cache `json:"cache,omitempty"`
}

// Image represents block device image information.
type Image struct {
	Filename              string `json:"filename"`
	Format                string `json:"format"`
	VirtualSize           int64  `json:"virtual-size"`
	ActualSize            int64  `json:"actual-size,omitempty"`
	DirtyFlag             bool   `json:"dirty-flag"`
	ClusterSize           int64  `json:"cluster-size,omitempty"`
	BackingFilename       string `json:"backing-filename,omitempty"`
	FullBackingFilename   string `json:"full-backing-filename,omitempty"`
	BackingFilenameFormat string `json:"backing-filename-format,omitempty"`
}

// Cache represents block device cache settings.
type Cache struct {
	Writeback bool `json:"writeback"`
	Direct    bool `json:"direct"`
	NoFlush   bool `json:"no-flush"`
}

// EventHandler is a function type for handling QMP events.
type EventHandler func(event qmp.Event)

// Monitor provides a high-level interface to the QEMU Machine Protocol (QMP).
// It wraps the go-qemu library's SocketMonitor to provide a clean, type-safe
// API for controlling QEMU virtual machines.
type Monitor struct {
	socketPath string
	timeout    time.Duration
	logger     *logging.Logger
	connected  atomic.Bool

	// snp marks the monitor of an SEV-SNP guest. It is set before the
	// monitor is shared and never changes.
	snp bool

	// mu guards monitor and the event fields: Close may run while another
	// goroutine sends a command or subscribes.
	mu      sync.Mutex
	monitor *qmp.SocketMonitor

	// Event handling. A connection has one event stream, which readEvents
	// reads from the first need for it until the connection ends, for the
	// subscribed handler and for every waiter.
	eventHandler EventHandler
	eventCtx     context.Context
	eventCancel  context.CancelFunc
	eventMonitor *qmp.SocketMonitor
	eventEnd     chan struct{}
	waiters      map[*deletionWaiter]struct{}
}

// deletionWaiter waits for QEMU to report that a device is gone.
type deletionWaiter struct {
	device string
	gone   chan struct{}
}

// NewMonitor creates a new QMP Monitor for the specified socket path.
// The timeout parameter specifies the connection timeout duration.
func NewMonitor(socketPath string, timeout time.Duration, logger *logging.Logger) *Monitor {
	if logger == nil {
		logger = logging.DefaultLogger()
	}
	return &Monitor{
		socketPath: socketPath,
		timeout:    timeout,
		logger:     logger,
	}
}

// Connect establishes a connection to the QMP socket and performs
// the capabilities handshake. The context can be used for cancellation.
func (m *Monitor) Connect(ctx context.Context) error {
	if m.connected.Load() {
		return ErrMonitorAlreadyConnected{}
	}

	// Check if socket exists
	if _, err := os.Stat(m.socketPath); err != nil {
		if os.IsNotExist(err) {
			return ErrMonitorSocketNotFound{SocketPath: m.socketPath}
		}
		return ErrMonitorConnectionFailed{SocketPath: m.socketPath, Cause: err}
	}

	m.logger.Debugf("Connecting to QMP socket: %s", m.socketPath)

	mon, err := m.connectGreeted(ctx)
	if err != nil {
		return err
	}

	m.mu.Lock()
	m.monitor = mon
	m.connected.Store(true)
	m.mu.Unlock()

	m.logger.Infof("Connected to QMP socket: %s (QEMU %s)", m.socketPath, mon.Version.String())

	return nil
}

// connectGreeted connects to the QMP socket until a connection begins with a
// real greeting and gives a command its own reply. go-qemu takes any first
// message for the greeting and any second one for the reply to its
// qmp_capabilities, but QEMU can send an event at any time, and the reply to a
// command of an earlier connection to a later one. After either, every reply
// would be read one command late. Such a connection is closed and made again,
// within the monitor's timeout and until ctx ends.
func (m *Monitor) connectGreeted(ctx context.Context) (*qmp.SocketMonitor, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// As for the dial, a timeout of zero means none.
	bounded := ctx
	if m.timeout > 0 {
		var cancel context.CancelFunc
		bounded, cancel = context.WithTimeout(ctx, m.timeout)
		defer cancel()
	}

	// foreign is set once a connection got a reply that was not its own. Its
	// check may still wait in QEMU, so a refusal that the next handshake reads
	// can be the reply to that check and does not end the attempts.
	foreign := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		mon, err := qmp.NewSocketMonitor("unix", m.socketPath, m.timeout)
		if err != nil {
			return nil, ErrMonitorConnectionFailed{SocketPath: m.socketPath, Cause: err}
		}

		operation := "qmp_capabilities"
		inTime, err := handshake(bounded, mon)
		greeted := mon.Version != nil && mon.Version.QEMU.Major > 0
		if inTime && err == nil && greeted {
			var own bool
			operation = connectionCheck
			inTime, own = getsOwnReply(bounded, mon)
			if inTime && own {
				return mon, nil
			}
			foreign = foreign || inTime
		}

		// Disconnect closes the socket and waits for the listener to end.
		_ = mon.Disconnect()
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case foreign:
			m.logger.Debugf("Refused connection to QMP socket %s: a reply was not for its command", m.socketPath)
		case !inTime && greeted:
			return nil, ErrMonitorHandshakeFailed{Cause: ErrMonitorTimeout{Operation: operation}}
		case inTime && err != nil:
			return nil, ErrMonitorHandshakeFailed{Cause: err}
		default:
			m.logger.Debugf("Refused connection to QMP socket %s: it did not begin with a greeting", m.socketPath)
		}

		pause := time.NewTimer(greetingRetryPause)
		select {
		case <-pause.C:
		case <-bounded.Done():
			pause.Stop()
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if foreign {
				return nil, ErrMonitorHandshakeFailed{Cause: ErrMonitorForeignReply{SocketPath: m.socketPath}}
			}
			return nil, ErrMonitorNoGreeting{SocketPath: m.socketPath}
		}
	}
}

// getsOwnReply sends connectionCheck with an id that no other command has and
// reports whether the reply carries it. QEMU copies the id of a command into
// its reply. An error has no id in go-qemu, so it counts as another's reply.
// When ctx ends first, the connection is closed and inTime is false.
func getsOwnReply(ctx context.Context, mon *qmp.SocketMonitor) (inTime, own bool) {
	// After the handshake nothing writes the fields that Disconnect reads.
	stop := context.AfterFunc(ctx, func() { _ = mon.Disconnect() })
	id := rand.Text()
	raw, err := mon.Run([]byte(`{"execute":"` + connectionCheck + `","id":"` + id + `"}`))
	if !stop() {
		return false, false
	}
	var reply struct {
		ID string `json:"id"`
	}
	return true, err == nil && json.Unmarshal(raw, &reply) == nil && reply.ID == id
}

// handshake performs the QMP handshake of go-qemu, which has no deadline of
// its own, and closes the connection when ctx ends first. It reports whether
// the handshake returned in time; if not, the connection is of no use.
func handshake(ctx context.Context, mon *qmp.SocketMonitor) (inTime bool, err error) {
	// Only Disconnect closes the connection, and it reads fields that Connect
	// writes. A copy made before Connect shares the connection, not the fields.
	closer := reflect.New(reflect.TypeOf(mon).Elem())
	closer.Elem().Set(reflect.ValueOf(mon).Elem())
	conn := closer.Interface().(*qmp.SocketMonitor)

	stop := context.AfterFunc(ctx, func() { _ = conn.Disconnect() })
	err = mon.Connect()
	return stop(), err
}

// Close disconnects from the QMP socket and cleans up resources.
func (m *Monitor) Close() error {
	if !m.connected.Load() {
		return nil
	}

	m.mu.Lock()
	mon, cancel := m.monitor, m.eventCancel
	m.monitor, m.eventCancel = nil, nil
	m.connected.Store(false)
	m.mu.Unlock()

	// Cancel event listener if running
	if cancel != nil {
		cancel()
	}

	m.logger.Debug("Disconnecting from QMP socket")

	if mon != nil {
		if err := mon.Disconnect(); err != nil {
			m.logger.Warnf("Error disconnecting from QMP: %v", err)
		}
	}

	m.logger.Info("Disconnected from QMP socket")

	return nil
}

// IsConnected returns true if the monitor is currently connected.
func (m *Monitor) IsConnected() bool {
	return m.connected.Load()
}

// current returns the connected socket monitor, or ErrMonitorNotConnected once
// Close has taken it.
func (m *Monitor) current() (*qmp.SocketMonitor, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.monitor == nil {
		return nil, ErrMonitorNotConnected{}
	}
	return m.monitor, nil
}

// Status returns the current VM status.
func (m *Monitor) Status(ctx context.Context) (VMStatus, error) {
	if !m.connected.Load() {
		return VMStatusUnknown, ErrMonitorNotConnected{}
	}

	cmd := qmp.Command{Execute: "query-status"}
	rawResp, err := m.runCommand(cmd)
	if err != nil {
		return VMStatusUnknown, err
	}

	var resp struct {
		Return struct {
			Running    bool   `json:"running"`
			Singlestep bool   `json:"singlestep"`
			Status     string `json:"status"`
		} `json:"return"`
	}

	if err := json.Unmarshal(rawResp, &resp); err != nil {
		return VMStatusUnknown, ErrMonitorInvalidResponse{Command: "query-status", Cause: err}
	}

	return parseVMStatus(resp.Return.Status), nil
}

// SystemPowerdown sends an ACPI power button event to the VM,
// requesting a graceful shutdown.
func (m *Monitor) SystemPowerdown(ctx context.Context) error {
	if !m.connected.Load() {
		return ErrMonitorNotConnected{}
	}

	m.logger.Info("Sending system_powerdown command")

	cmd := qmp.Command{Execute: "system_powerdown"}
	_, err := m.runCommand(cmd)
	return err
}

// SystemReset performs a system reset of the VM.
func (m *Monitor) SystemReset(ctx context.Context) error {
	if !m.connected.Load() {
		return ErrMonitorNotConnected{}
	}

	m.logger.Info("Sending system_reset command")

	cmd := qmp.Command{Execute: "system_reset"}
	_, err := m.runCommand(cmd)
	return err
}

// Pause pauses VM execution.
func (m *Monitor) Pause(ctx context.Context) error {
	if !m.connected.Load() {
		return ErrMonitorNotConnected{}
	}

	m.logger.Info("Sending stop command to pause VM")

	cmd := qmp.Command{Execute: "stop"}
	_, err := m.runCommand(cmd)
	return err
}

// Resume resumes VM execution after being paused.
func (m *Monitor) Resume(ctx context.Context) error {
	if !m.connected.Load() {
		return ErrMonitorNotConnected{}
	}

	m.logger.Info("Sending cont command to resume VM")

	cmd := qmp.Command{Execute: "cont"}
	_, err := m.runCommand(cmd)
	return err
}

// BlockDevices returns a list of all block devices attached to the VM.
func (m *Monitor) BlockDevices(ctx context.Context) ([]BlockDevice, error) {
	if !m.connected.Load() {
		return nil, ErrMonitorNotConnected{}
	}

	cmd := qmp.Command{Execute: "query-block"}
	rawResp, err := m.runCommand(cmd)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Return []BlockDevice `json:"return"`
	}

	if err := json.Unmarshal(rawResp, &resp); err != nil {
		return nil, ErrMonitorInvalidResponse{Command: "query-block", Cause: err}
	}

	return resp.Return, nil
}

// Version returns the QEMU version information.
func (m *Monitor) Version() (*qmp.Version, error) {
	mon, err := m.current()
	if err != nil {
		return nil, err
	}

	return mon.Version, nil
}

// Capabilities returns the QMP capabilities reported by QEMU.
func (m *Monitor) Capabilities() ([]string, error) {
	mon, err := m.current()
	if err != nil {
		return nil, err
	}

	return mon.Capabilities, nil
}

// QueryCommands returns a list of all QMP commands supported by this QEMU instance.
func (m *Monitor) QueryCommands(ctx context.Context) ([]string, error) {
	if !m.connected.Load() {
		return nil, ErrMonitorNotConnected{}
	}

	cmd := qmp.Command{Execute: "query-commands"}
	rawResp, err := m.runCommand(cmd)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Return []struct {
			Name string `json:"name"`
		} `json:"return"`
	}

	if err := json.Unmarshal(rawResp, &resp); err != nil {
		return nil, ErrMonitorInvalidResponse{Command: "query-commands", Cause: err}
	}

	commands := make([]string, 0, len(resp.Return))
	for _, c := range resp.Return {
		commands = append(commands, c.Name)
	}

	return commands, nil
}

// SubscribeEvents starts listening for QMP events and calls the provided
// handler function for each event received. The subscription runs until
// the context is canceled or the monitor is closed.
func (m *Monitor) SubscribeEvents(ctx context.Context, handler EventHandler) error {
	if !m.connected.Load() {
		return ErrMonitorNotConnected{}
	}

	if handler == nil {
		return ErrMonitorCommandFailed{Command: "subscribe-events", Cause: nil}
	}

	m.logger.Debug("Subscribing to QMP events")

	mon, err := m.current()
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.monitor != mon {
		// Close ran meanwhile and did not see this subscription.
		return ErrMonitorNotConnected{}
	}
	if _, err := m.startEventsLocked(); err != nil {
		return err
	}
	if m.eventCancel != nil {
		m.eventCancel()
	}
	m.eventHandler = handler
	m.eventCtx, m.eventCancel = context.WithCancel(ctx)

	return nil
}

// startEventsLocked starts the reader of the connection's event stream unless
// it runs already, and returns the channel that closes when the stream ends.
// The caller holds mu.
func (m *Monitor) startEventsLocked() (<-chan struct{}, error) {
	if m.monitor == nil {
		return nil, ErrMonitorNotConnected{}
	}
	if m.eventMonitor == m.monitor {
		return m.eventEnd, nil
	}
	// The stream belongs to the connection, not to one caller: go-qemu stops
	// answering commands when an event finds no reader, so the reader must
	// outlive whoever asked for it.
	events, err := m.monitor.Events(context.Background())
	if err != nil {
		if errors.Is(err, qmp.ErrEventsNotSupported) {
			return nil, ErrMonitorEventsNotSupported{}
		}
		return nil, ErrMonitorCommandFailed{Command: "subscribe-events", Cause: err}
	}
	m.eventMonitor = m.monitor
	m.eventEnd = make(chan struct{})
	go m.readEvents(events, m.eventEnd)
	return m.eventEnd, nil
}

// waitForDeletion registers a waiter for the removal of a device. It must be
// called before the removal is asked for, so the event cannot come first. The
// channel ended closes when the connection does.
func (m *Monitor) waitForDeletion(device string) (w *deletionWaiter, ended <-chan struct{}, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ended, err = m.startEventsLocked()
	if err != nil {
		return nil, nil, err
	}
	w = &deletionWaiter{device: device, gone: make(chan struct{})}
	if m.waiters == nil {
		m.waiters = make(map[*deletionWaiter]struct{})
	}
	m.waiters[w] = struct{}{}
	return w, ended, nil
}

// dropWaiter ends a wait that waitForDeletion started.
func (m *Monitor) dropWaiter(w *deletionWaiter) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.waiters, w)
}

// UnsubscribeEvents stops the event subscription.
func (m *Monitor) UnsubscribeEvents() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.eventCancel != nil {
		m.eventCancel()
		m.eventCancel = nil
	}
	m.eventHandler, m.eventCtx = nil, nil
}

// Run executes an arbitrary QMP command and returns the raw response.
// This is useful for commands not covered by the high-level API.
func (m *Monitor) Run(ctx context.Context, command string, args map[string]interface{}) ([]byte, error) {
	if !m.connected.Load() {
		return nil, ErrMonitorNotConnected{}
	}

	cmd := qmp.Command{Execute: command, Args: args}
	return m.runCommand(cmd)
}

// runCommand executes a QMP command and returns the raw response.
func (m *Monitor) runCommand(cmd qmp.Command) ([]byte, error) {
	rawCmd, err := json.Marshal(cmd)
	if err != nil {
		return nil, ErrMonitorCommandFailed{Command: cmd.Execute, Cause: err}
	}

	mon, err := m.current()
	if err != nil {
		return nil, err
	}

	resp, err := mon.Run(rawCmd)
	if err != nil {
		return nil, ErrMonitorCommandFailed{Command: cmd.Execute, Cause: err}
	}

	return resp, nil
}

// readEvents gives every event of a connection to the waiters it ends and to
// the subscribed handler, until the connection ends.
func (m *Monitor) readEvents(events <-chan qmp.Event, end chan<- struct{}) {
	defer close(end)
	for event := range events {
		m.mu.Lock()
		if event.Event == "DEVICE_DELETED" {
			// The parts of a device are reported too, without a device id.
			device, _ := event.Data["device"].(string)
			for w := range m.waiters {
				if w.device == device {
					close(w.gone)
					delete(m.waiters, w)
				}
			}
		}
		handler := m.eventHandler
		if m.eventCtx == nil || m.eventCtx.Err() != nil {
			handler = nil
		}
		m.mu.Unlock()
		if handler != nil {
			handler(event)
		}
	}
	m.logger.Debug("Event channel closed")
}

// parseVMStatus converts a QEMU status string to VMStatus.
func parseVMStatus(status string) VMStatus {
	switch status {
	case "running":
		return VMStatusRunning
	case "paused":
		return VMStatusPaused
	case "shutdown":
		return VMStatusShutdown
	case "prelaunch":
		return VMStatusPrelaunch
	case "io-error":
		return VMStatusIOError
	case "internal-error":
		return VMStatusInternalError
	case "suspended":
		return VMStatusSuspended
	case "guest-panicked":
		return VMStatusGuestPanicked
	default:
		return VMStatusUnknown
	}
}

// GetSocketPath returns the QMP socket path.
func (m *Monitor) GetSocketPath() string {
	return m.socketPath
}
