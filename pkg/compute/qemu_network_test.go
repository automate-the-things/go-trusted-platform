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
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
)

// fakeNetHost is the monitor and the host ports of a machine, in memory. log
// has every step in order.
type fakeNetHost struct {
	log       []string
	used      []string
	added     []qemu.NetworkInterface
	addErr    error
	removeErr error
	openErr   error
	ports     []*fakePort

	releaseErr error
}

type fakePort struct {
	host     *fakeNetHost
	tap      string
	closed   bool
	released bool
}

func (p *fakePort) TAP() string { return p.tap }

func (p *fakePort) Close(context.Context) error {
	p.closed = true
	p.host.log = append(p.host.log, "close "+p.tap)
	return nil
}

func (p *fakePort) Release(context.Context) error {
	if p.host.releaseErr != nil {
		p.host.log = append(p.host.log, "keep "+p.tap)
		return p.host.releaseErr
	}
	p.closed, p.released = true, true
	p.host.log = append(p.host.log, "release "+p.tap)
	return nil
}

func (h *fakeNetHost) RootPortsInUse(context.Context) ([]string, error) { return h.used, nil }

func (h *fakeNetHost) AddInterface(_ context.Context, nic qemu.NetworkInterface) error {
	h.log = append(h.log, "add "+nic.TapDevice)
	if h.addErr != nil {
		return h.addErr
	}
	h.added = append(h.added, nic)
	return nil
}

func (h *fakeNetHost) RemoveInterface(ctx context.Context, _ string) error {
	h.log = append(h.log, "remove")
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("the wait for the guest has no end")
	}
	return h.removeErr
}

func (h *fakeNetHost) SetLink(_ context.Context, id string, up bool) error {
	h.log = append(h.log, fmt.Sprintf("link %s %t", id, up))
	return nil
}

// install puts the host in place of the monitor, of the ports and of the
// command that raises a link, so no test reaches a link of this computer.
func (h *fakeNetHost) install(orch *QEMUOrchestrator) {
	orch.config.raiseLink = func(link string) error {
		h.log = append(h.log, "raise "+link)
		return nil
	}
	orch.netMonitorFor = func(context.Context, *qemuInstance) (netMonitorOps, error) { return h, nil }
	orch.openPort = func(context.Context, string, InstanceInterface) (interfacePort, error) {
		if h.openErr != nil {
			return nil, h.openErr
		}
		p := &fakePort{host: h, tap: fmt.Sprintf("tap%d", len(h.ports))}
		h.ports = append(h.ports, p)
		h.log = append(h.log, "open "+p.tap)
		return p, nil
	}
}

func newNetMachine(t *testing.T, running bool) (*QEMUOrchestrator, *fakeNetHost) {
	t.Helper()
	orch := newOpsOrchestrator(t)
	host := &fakeNetHost{}
	host.install(orch)
	insertVMInstance(t, orch, "vm1", running, &InstanceConfig{NetworkMode: "bridge", MACAddress: "52:54:00:00:00:01"})
	return orch, host
}

func listInterfaces(t *testing.T, orch *QEMUOrchestrator, id string) []InstanceInterface {
	t.Helper()
	list, err := orch.ListInterfaces(context.Background(), id)
	require.NoError(t, err)
	return list
}

func TestAttachInterface_RunningMachine(t *testing.T) {
	orch, host := newNetMachine(t, true)
	host.used = []string{"rp1"}

	nic, err := orch.AttachInterface(context.Background(), "vm1", InterfaceRequest{Network: "blue"})
	require.NoError(t, err)
	assert.Equal(t, "blue", nic.Network)
	assert.Equal(t, InterfaceAttached, nic.State)
	assert.Equal(t, "rp2", nic.RootPort, "a disk holds the first root port")
	assert.NotEmpty(t, nic.MACAddress)

	require.Len(t, host.added, 1)
	assert.Equal(t, qemu.NetworkInterface{ID: nic.ID, TapDevice: "tap0", MACAddress: nic.MACAddress, RootPort: "rp2", HoldDown: true}, host.added[0])

	list := listInterfaces(t, orch, "vm1")
	require.Len(t, list, 2)
	assert.True(t, list[0].Management)
	assert.Equal(t, "52:54:00:00:00:01", list[0].MACAddress)
	assert.Equal(t, *nic, list[1])

	require.NoError(t, orch.DetachInterface(context.Background(), "vm1", nic.ID))
	assert.Len(t, listInterfaces(t, orch, "vm1"), 1)
	assert.Equal(t, []string{"open tap0", "add tap0", "close tap0", "remove", "release tap0"}, host.log)
}

func TestAttachInterface_Refusals(t *testing.T) {
	orch, host := newNetMachine(t, false)
	ctx := context.Background()

	_, err := orch.AttachInterface(ctx, "", InterfaceRequest{})
	require.ErrorIs(t, err, ErrInvalidInstanceID)
	_, err = orch.AttachInterface(ctx, "ghost", InterfaceRequest{})
	require.ErrorIs(t, err, ErrInstanceNotFound)
	for _, mac := range []string{"nonsense", "01:00:5e:00:00:01", "02:00:5e:10:00:00:00:01", "52:54:00:00:00:01"} {
		_, err = orch.AttachInterface(ctx, "vm1", InterfaceRequest{MACAddress: mac})
		require.ErrorIs(t, err, ErrInvalidInterface, mac)
	}
	for range qemu.RootPortCount {
		_, err = orch.AttachInterface(ctx, "vm1", InterfaceRequest{})
		require.NoError(t, err)
	}
	_, err = orch.AttachInterface(ctx, "vm1", InterfaceRequest{})
	require.ErrorIs(t, err, ErrInvalidState)
	var full qemu.ErrNoRootPort
	require.ErrorAs(t, err, &full)
	assert.Empty(t, host.log, "a stopped machine has no port")
}

// The first interface of a machine is its management interface, so a machine
// without one gets no other.
func TestAttachInterface_NetworkModeNone(t *testing.T) {
	ctx := context.Background()
	for name, running := range map[string]bool{"running": true, "stopped": false} {
		t.Run(name, func(t *testing.T) {
			orch, host := newNetMachine(t, running)
			insertVMInstance(t, orch, "vm2", running, &InstanceConfig{NetworkMode: "none"})

			_, err := orch.AttachInterface(ctx, "vm2", InterfaceRequest{})
			var mode *InterfaceModeError
			require.ErrorAs(t, err, &mode)
			assert.Equal(t, "none", mode.Mode)
			require.ErrorIs(t, err, ErrInvalidState)
			assert.Contains(t, err.Error(), `"none"`)
			assert.Empty(t, host.log, "no port was opened")
			assert.Empty(t, listInterfaces(t, orch, "vm2"))
		})
	}
}

func TestAttachInterface_FailureLeavesNoPort(t *testing.T) {
	orch, host := newNetMachine(t, true)
	host.addErr = errors.New("device_add refused")

	_, err := orch.AttachInterface(context.Background(), "vm1", InterfaceRequest{Network: "blue"})
	require.ErrorIs(t, err, ErrNetworkAttachmentFailed)
	require.ErrorIs(t, err, host.addErr)
	require.Len(t, host.ports, 1)
	assert.True(t, host.ports[0].released)
	assert.Len(t, listInterfaces(t, orch, "vm1"), 1)

	host.openErr = errors.New("no bridge")
	_, err = orch.AttachInterface(context.Background(), "vm1", InterfaceRequest{Network: "blue"})
	require.ErrorIs(t, err, ErrNetworkAttachmentFailed)
	assert.Len(t, listInterfaces(t, orch, "vm1"), 1)
}

func TestDetachInterface_ManagementRefused(t *testing.T) {
	for _, running := range []bool{true, false} {
		orch, host := newNetMachine(t, running)
		id := listInterfaces(t, orch, "vm1")[0].ID
		require.ErrorIs(t, orch.DetachInterface(context.Background(), "vm1", id), ErrManagementInterface)
		require.ErrorIs(t, orch.DetachInterface(context.Background(), "vm1", "ghost"), ErrInterfaceNotFound)
		assert.Len(t, listInterfaces(t, orch, "vm1"), 1)
		assert.Empty(t, host.log)
	}
}

func TestDetachInterface_HeldByGuestKeepsThePortClosed(t *testing.T) {
	orch, host := newNetMachine(t, true)
	ctx := context.Background()
	nic, err := orch.AttachInterface(ctx, "vm1", InterfaceRequest{Network: "blue"})
	require.NoError(t, err)

	host.removeErr = qemu.ErrInterfaceHeldByGuest
	require.ErrorIs(t, orch.DetachInterface(ctx, "vm1", nic.ID), ErrInterfaceHeldByGuest)
	assert.True(t, host.ports[0].closed)
	assert.False(t, host.ports[0].released, "the device still has its TAP")
	list := listInterfaces(t, orch, "vm1")
	require.Len(t, list, 2)
	assert.Equal(t, InterfaceDetaching, list[1].State)

	host.removeErr = nil
	require.NoError(t, orch.DetachInterface(ctx, "vm1", nic.ID))
	assert.True(t, host.ports[0].released)
	assert.Len(t, listInterfaces(t, orch, "vm1"), 1)
}

// A port that cannot be removed is an error of the detach. The interface stays
// in the specification, and the next detach finishes the work, also when the
// machine has ended in between.
func TestDetachInterface_FailedReleaseIsRepeated(t *testing.T) {
	for _, exits := range []bool{false, true} {
		orch, host := newNetMachine(t, true)
		ctx := context.Background()
		nic, err := orch.AttachInterface(ctx, "vm1", InterfaceRequest{Network: "blue"})
		require.NoError(t, err)

		host.releaseErr = errors.New("ovsdb is away")
		err = orch.DetachInterface(ctx, "vm1", nic.ID)
		require.ErrorIs(t, err, ErrNetworkDetachmentFailed)
		require.ErrorIs(t, err, host.releaseErr)
		if exits {
			orch.recordExit("vm1", orch.instances["vm1"])
			state, err := orch.GetState(ctx, "vm1")
			require.NoError(t, err)
			require.Equal(t, StateStopped, state)
			require.ErrorIs(t, orch.DetachInterface(ctx, "vm1", nic.ID), host.releaseErr)
		}
		list := listInterfaces(t, orch, "vm1")
		require.Len(t, list, 2)
		assert.Equal(t, InterfaceDetaching, list[1].State)

		host.releaseErr = nil
		require.NoError(t, orch.DetachInterface(ctx, "vm1", nic.ID))
		assert.True(t, host.ports[0].released)
		assert.Len(t, listInterfaces(t, orch, "vm1"), 1)
	}
}

// An aborted receiver whose port cannot be removed stays known, so the abort
// can be repeated.
func TestFinalizeIncoming_FailedReleaseIsRepeated(t *testing.T) {
	orch, host := newNetMachine(t, true)
	ctx := context.Background()
	port, err := orch.openPort(ctx, "moved", InstanceInterface{ID: "a"})
	require.NoError(t, err)
	done := make(chan struct{})
	close(done)
	receiversFor(orch).put("r1", &trackedReceiver{cleanup: func() {}, recv: &qemuIncomingReceiver{
		vm: &qemu.VM{}, proc: &receiverProcess{done: done}, orch: orch, ports: interfacePorts{"a": port},
	}})

	host.releaseErr = errors.New("ovsdb is away")
	require.ErrorIs(t, orch.FinalizeIncoming(ctx, "r1", false), host.releaseErr)
	host.releaseErr = nil
	require.NoError(t, orch.FinalizeIncoming(ctx, "r1", false))
	assert.True(t, host.ports[0].released)
	require.ErrorIs(t, orch.FinalizeIncoming(ctx, "r1", false), ErrReceiverNotFound)
}

// waitForMutex returns once a goroutine inside the orchestrator's method waits
// for a sync.Mutex.
func waitForMutex(t *testing.T, method string) {
	t.Helper()
	stacks := make([]byte, 4<<20)
	require.Eventually(t, func() bool {
		for stack := range strings.SplitSeq(string(stacks[:runtime.Stack(stacks, true)]), "\n\n") {
			state, _, _ := strings.Cut(stack, "\n")
			if strings.Contains(state, "[sync.Mutex.Lock") && strings.Contains(stack, "compute.(*QEMUOrchestrator)."+method+"(") {
				return true
			}
		}
		return false
	}, 10*time.Second, time.Millisecond, "%s does not wait for the instance", method)
}

// Close, List and Delete overlap with a detach that has the instance's lock and
// wants the orchestrator's. All of them end.
func TestLockOrder_InstanceBeforeOrchestrator(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		method string
		verb   func(*QEMUOrchestrator) error
	}{
		{"close", "Close", func(o *QEMUOrchestrator) error { return o.Close() }},
		{"delete", "Delete", func(o *QEMUOrchestrator) error { return o.Delete(ctx, "vm1") }},
		{"list", "List", func(o *QEMUOrchestrator) error { _, err := o.List(ctx, nil); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orch := newOpsOrchestrator(t)
			inst := insertVMInstance(t, orch, "vm1", false, &InstanceConfig{WorkDir: t.TempDir()})
			inst.networkAttached = true

			// Both calls wait for the instance; the lock goes to the detach,
			// which came first.
			ended := make(chan error, 2)
			inst.mu.Lock()
			go func() { ended <- orch.DetachNetwork(ctx, "vm1", "port1") }()
			waitForMutex(t, "DetachNetwork")
			go func() { ended <- tc.verb(orch) }()
			waitForMutex(t, tc.method)
			inst.mu.Unlock()

			// The panic comes from a goroutine of its own: one in the test
			// runs the cleanup, which waits for the same locks.
			watchdog := time.AfterFunc(20*time.Second, func() { panic("the two calls wait for each other") })
			defer watchdog.Stop()
			for range 2 {
				require.NoError(t, <-ended)
			}
		})
	}
}

func TestInterfaces_MachineExitClosesThePorts(t *testing.T) {
	orch, host := newNetMachine(t, true)
	ctx := context.Background()
	kept, err := orch.AttachInterface(ctx, "vm1", InterfaceRequest{Network: "blue"})
	require.NoError(t, err)
	held, err := orch.AttachInterface(ctx, "vm1", InterfaceRequest{Network: "red"})
	require.NoError(t, err)
	host.removeErr = qemu.ErrInterfaceHeldByGuest
	require.ErrorIs(t, orch.DetachInterface(ctx, "vm1", held.ID), ErrInterfaceHeldByGuest)

	orch.recordExit("vm1", orch.instances["vm1"])
	for _, p := range host.ports {
		assert.True(t, p.released, p.tap)
	}
	list := listInterfaces(t, orch, "vm1")
	require.Len(t, list, 2, "the guest that held the second one is gone")
	assert.Equal(t, kept.ID, list[1].ID)
}

func TestCreateWithSpec_TwoInterfaces(t *testing.T) {
	orch := newSWTPMTestOrchestrator(t, &fakeHost{})
	ctx := context.Background()
	profile := &entities.DeviceProfile{ID: 1, Name: "gateway"}

	inst, err := orch.CreateWithSpec(ctx, profile, VMSpec{Interfaces: []InterfaceRequest{
		{Network: "mgmt", MACAddress: "52:54:00:00:00:01"},
		{Network: "blue", MACAddress: "52:54:00:00:00:02", IPAddresses: []string{"192.0.2.7"}},
	}})
	require.NoError(t, err)
	assert.Equal(t, "52:54:00:00:00:01", inst.Config.MACAddress)
	assert.Equal(t, "52:54:00:00:00:01", orch.instances[inst.ID].vm.GetConfig().MACAddress)
	list := listInterfaces(t, orch, inst.ID)
	require.Len(t, list, 2)
	assert.True(t, list[0].Management)
	assert.Equal(t, "mgmt", list[0].Network)
	assert.False(t, list[1].Management)
	assert.Equal(t, "rp1", list[1].RootPort)
	assert.Equal(t, []string{"192.0.2.7"}, list[1].IPAddresses)

	inst.Config.Interfaces[1].IPAddresses[0] = "changed"
	assert.Equal(t, []string{"192.0.2.7"}, listInterfaces(t, orch, inst.ID)[1].IPAddresses, "the caller has a copy")

	for name, spec := range map[string]VMSpec{
		"address given twice": {MACAddress: "52:54:00:00:00:01", Interfaces: []InterfaceRequest{{}}},
		"same address":        {Interfaces: []InterfaceRequest{{MACAddress: "52:54:00:00:00:02"}, {MACAddress: "52:54:00:00:00:02"}}},
		"malformed address":   {Interfaces: []InterfaceRequest{{MACAddress: "x"}}},
		"too many":            {Interfaces: make([]InterfaceRequest, qemu.RootPortCount+2)},
	} {
		_, err := orch.CreateWithSpec(ctx, profile, spec)
		require.ErrorIs(t, err, ErrInvalidVMSpec, name)
		assert.False(t, spec.IsDefault(), name)
	}
}

func TestInstanceConfig_InterfacesRoundTrip(t *testing.T) {
	want := InstanceConfig{NetworkMode: "bridge", Interfaces: []InstanceInterface{
		{ID: ManagementInterfaceID, State: InterfaceAttached, Management: true},
		{ID: "a", Network: "blue", MACAddress: "52:54:00:00:00:02", IPAddresses: []string{"192.0.2.7"}, RootPort: "rp3", State: InterfaceAttached},
	}}
	raw, err := json.Marshal(want)
	require.NoError(t, err)
	var got InstanceConfig
	require.NoError(t, json.Unmarshal(raw, &got))
	assert.Equal(t, want, got)

	var stored InstanceConfig
	require.NoError(t, json.Unmarshal([]byte(`{"network_mode":"bridge","mac_address":"52:54:00:00:00:01"}`), &stored))
	assert.Equal(t, []InstanceInterface{{
		ID: ManagementInterfaceID, MACAddress: "52:54:00:00:00:01", State: InterfaceAttached, Management: true,
	}}, stored.NetworkInterfaces())
	assert.Empty(t, (&InstanceConfig{NetworkMode: "none"}).NetworkInterfaces())
}

// fakeQEMUEnv makes the test binary act as QEMU (see TestFakeQEMUProcess).
const fakeQEMUEnv = "GTP_TEST_FAKE_QEMU_ARGS"

// TestFakeQEMUProcess is not a test: started by newStartableMachine's script
// it is a QEMU that records its command line, answers its monitor and ends
// when it is told to.
func TestFakeQEMUProcess(t *testing.T) {
	argsFile := os.Getenv(fakeQEMUEnv)
	if argsFile == "" {
		t.Skip("runs only as the fake QEMU of another test")
	}
	line := strings.Join(os.Args, " ")
	if err := os.WriteFile(argsFile, []byte(line), 0o600); err != nil {
		os.Exit(3)
	}
	_, rest, _ := strings.Cut(line, "-qmp unix:")
	socket, _, _ := strings.Cut(rest, ",")
	l, err := net.Listen("unix", socket)
	if err != nil {
		os.Exit(4)
	}
	for {
		conn, err := l.Accept()
		if err != nil {
			os.Exit(5)
		}
		go func() {
			fmt.Fprintln(conn, `{"QMP":{"version":{"qemu":{"micro":0,"minor":2,"major":8},"package":""},"capabilities":[]}}`)
			// The client ends no command with a newline, so read values, not lines.
			for in := json.NewDecoder(conn); ; {
				var cmd struct {
					Execute string          `json:"execute"`
					ID      json.RawMessage `json:"id"`
				}
				if in.Decode(&cmd) != nil {
					return
				}
				// As QEMU does, copy the id of the command into its reply.
				reply := `{"return":{}}`
				if len(cmd.ID) > 0 {
					reply = `{"return":{},"id":` + string(cmd.ID) + `}`
				}
				fmt.Fprintln(conn, reply)
				if cmd.Execute == "system_powerdown" || cmd.Execute == "quit" {
					os.Exit(0)
				}
			}
		}()
	}
}

// newStartableMachine creates a machine whose QEMU is this test binary. The
// result reads the command line of the last start.
func newStartableMachine(t *testing.T, spec VMSpec) (*QEMUOrchestrator, *fakeNetHost, string, func() string) {
	t.Helper()
	return newStartableMachineOn(t, context.Background(), newSWTPMTestOrchestrator(t, &fakeHost{}), spec)
}

// newStartableMachineOn is newStartableMachine on an orchestrator of the test,
// created by the caller of ctx.
func newStartableMachineOn(t *testing.T, ctx context.Context, orch *QEMUOrchestrator, spec VMSpec) (*QEMUOrchestrator, *fakeNetHost, string, func() string) {
	t.Helper()
	host := &fakeNetHost{}
	host.install(orch)
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	orch.config.QEMUBinary = writeTestFile(t, dir, "qemu-system-x86_64",
		"#!/bin/sh\n"+fakeQEMUEnv+"='"+argsFile+"' exec '"+os.Args[0]+"' -test.run='^TestFakeQEMUProcess$' -- \"$@\"\n", 0o755)
	inst, err := orch.CreateWithSpec(ctx, &entities.DeviceProfile{ID: 1, Name: "gateway"}, spec)
	require.NoError(t, err)
	nvram := (&qemu.Config{WorkDir: inst.Config.WorkDir, NVRAMFormat: qemu.DiskFormatQCOW2}).GetNVRAMPath()
	require.NoError(t, os.MkdirAll(filepath.Dir(nvram), 0o755))
	require.NoError(t, os.WriteFile(nvram, []byte("vars"), 0o600))
	return orch, host, inst.ID, func() string {
		raw, err := os.ReadFile(argsFile)
		require.NoError(t, err)
		return string(raw)
	}
}

// startMachine starts the machine and returns once its exit is waited for. A
// stop before that holds the lock the wait needs until its own timeout ends.
func startMachine(t *testing.T, orch *QEMUOrchestrator, id string) {
	t.Helper()
	require.NoError(t, orch.Start(context.Background(), id))
	require.Eventually(t, func() bool {
		stacks := make([]byte, 1<<20)
		stacks = stacks[:runtime.Stack(stacks, true)]
		for _, stack := range strings.Split(string(stacks), "\n\n") {
			if strings.Contains(stack, "exec.(*Cmd).Wait(") && strings.Contains(stack, "qemu.(*VM).Wait(") {
				return true
			}
		}
		return false
	}, 10*time.Second, time.Millisecond)
}

func TestAttachInterface_StoppedMachineStartsWithIt(t *testing.T) {
	orch, host, id, args := newStartableMachine(t, VMSpec{})
	ctx := context.Background()
	nic, err := orch.AttachInterface(ctx, id, InterfaceRequest{Network: "blue"})
	require.NoError(t, err)
	gone, err := orch.AttachInterface(ctx, id, InterfaceRequest{Network: "red"})
	require.NoError(t, err)
	require.NoError(t, orch.DetachInterface(ctx, id, gone.ID))
	assert.Empty(t, host.log, "a stopped machine has no port")

	startMachine(t, orch, id)
	assert.Contains(t, args(), "ifname=tap0,")
	assert.Contains(t, args(), "mac="+nic.MACAddress)
	assert.NotContains(t, args(), gone.MACAddress)
	assert.Equal(t, []string{"open tap0", "close tap0", "link " + nic.ID + " false"}, host.log,
		"no step of the start raises the TAP, and the port is closed again after it")
	require.NoError(t, orch.Stop(ctx, id))
	assert.True(t, host.ports[0].released)
}

func TestStart_AfterStopHasEveryInterface(t *testing.T) {
	orch, host, id, args := newStartableMachine(t, VMSpec{Interfaces: []InterfaceRequest{{}, {Network: "blue"}}})
	ctx := context.Background()
	startMachine(t, orch, id)
	_, err := orch.AttachInterface(ctx, id, InterfaceRequest{Network: "red"})
	require.NoError(t, err)
	before := listInterfaces(t, orch, id)
	require.Len(t, before, 3)

	require.NoError(t, orch.Stop(ctx, id))
	assert.Equal(t, before, listInterfaces(t, orch, id))
	startMachine(t, orch, id)
	assert.Equal(t, before, listInterfaces(t, orch, id))
	for _, nic := range before[1:] {
		assert.Contains(t, args(), "bus="+nic.RootPort+",mac="+nic.MACAddress)
	}
	require.NoError(t, orch.Stop(ctx, id))
	for _, p := range host.ports {
		assert.True(t, p.released, p.tap)
	}
}

// Nothing in this package gives a secondary interface its verdict, so its TAP
// stays down: at a start and a restart, after a hot-plug and in a receiver.
func TestSecondaryTAP_IsNeverRaisedWithoutAVerdict(t *testing.T) {
	ctx := context.Background()
	raised := func(host *fakeNetHost) (links []string) {
		for _, step := range host.log {
			if link, ok := strings.CutPrefix(step, "raise "); ok {
				links = append(links, link)
			}
		}
		return links
	}

	orch, host, id, _ := newStartableMachine(t, VMSpec{Interfaces: []InterfaceRequest{{}, {Network: "blue"}}})
	assert.True(t, orch.portConfig(id, InstanceInterface{ID: "a"}).HoldDown, "the port is made with its TAP down")
	startMachine(t, orch, id)
	hot, err := orch.AttachInterface(ctx, id, InterfaceRequest{Network: "red"})
	require.NoError(t, err)
	require.Len(t, host.added, 1)
	assert.True(t, host.added[0].HoldDown)
	require.NoError(t, orch.Stop(ctx, id))
	startMachine(t, orch, id)
	require.Len(t, host.ports, 4, "two ports for each start")
	assert.Empty(t, raised(host))
	for _, nic := range orch.instances[id].vm.GetConfig().Interfaces {
		assert.True(t, nic.HoldDown, nic.ID)
	}

	// A verdict that is not given, or refuses, leaves the port as it was.
	for _, p := range host.ports[2:] {
		assert.True(t, p.closed, p.tap)
	}
	require.NoError(t, orch.DetachInterface(ctx, id, hot.ID))
	require.NoError(t, orch.Stop(ctx, id))
	assert.Empty(t, raised(host))

	// A receiver starts by another way than Start.
	orch.config.MigrationTLS = &fakeServerTLS{dir: t.TempDir()}
	orch.config.MigrationListenAddress = "127.0.0.1:0"
	tools := t.TempDir()
	writeTestFile(t, tools, "qemu-img", "#!/bin/sh\nfor a; do case $a in *.qcow2) f=$a;; esac; done\n: > \"$f\"\n", 0o755)
	t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
	handle, err := orch.ReceiveIncoming(ctx, MigrationSpec{InstanceID: "vm-moved", Config: &InstanceConfig{
		Memory: 512, CPUs: 1, DiskSize: "1G", Interfaces: listInterfaces(t, orch, id),
	}})
	require.NoError(t, err)
	require.NoError(t, orch.FinalizeIncoming(ctx, handle.ReceiverID, true))
	require.Len(t, host.ports, 5)
	assert.False(t, host.ports[4].released)
	assert.Empty(t, raised(host))
	require.NoError(t, orch.Stop(ctx, "vm-moved"))
}

// attachDuringPrepare is a destination that tries to change the machine while
// it is told about it.
type attachDuringPrepare struct {
	fakeCoordinator
	orch *QEMUOrchestrator
	err  error
}

func (c *attachDuringPrepare) PrepareIncoming(ctx context.Context, destination string, spec MigrationSpec) (*IncomingEndpoint, error) {
	_, c.err = c.orch.AttachInterface(ctx, spec.InstanceID, InterfaceRequest{})
	return c.fakeCoordinator.PrepareIncoming(ctx, destination, spec)
}

func TestMigrationSpec_CarriesTheInterfaces(t *testing.T) {
	ctx := context.Background()
	source, _, _, _ := migrateTestOrchestrator(t, false)
	(&fakeNetHost{}).install(source)
	coord := &attachDuringPrepare{orch: source}
	source.config.MigrationCoordinator = coord
	blue, err := source.AttachInterface(ctx, "vm1", InterfaceRequest{Network: "blue", IPAddresses: []string{"192.0.2.7"}})
	require.NoError(t, err)
	red, err := source.AttachInterface(ctx, "vm1", InterfaceRequest{Network: "red"})
	require.NoError(t, err)
	sent := listInterfaces(t, source, "vm1")

	cfg := source.instances["vm1"].instance.Config
	cfg.Interfaces[1].State = InterfaceDetaching
	_, err = source.MigrateVM(ctx, "vm1", "dest.example:10443", MigrateOptions{})
	require.ErrorIs(t, err, ErrInvalidState)
	assert.False(t, coord.prepared)
	cfg.Interfaces[1].State = InterfaceAttached

	_, err = migrateOnFakeClock(t, source, MigrateOptions{})
	require.NoError(t, err)
	require.ErrorIs(t, coord.err, ErrInvalidState, "the list does not change during the move")
	assert.Equal(t, sent, coord.spec.Config.Interfaces)

	// The destination starts its receiver with the list, on its own ports.
	dest, host, _, args := newStartableMachine(t, VMSpec{})
	dest.config.MigrationTLS = &fakeServerTLS{dir: t.TempDir()}
	dest.config.MigrationListenAddress = "127.0.0.1:0"
	tools := t.TempDir()
	writeTestFile(t, tools, "qemu-img", "#!/bin/sh\nfor a; do case $a in *.qcow2) f=$a;; esac; done\n: > \"$f\"\n", 0o755)
	t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))

	handle, err := dest.ReceiveIncoming(ctx, coord.spec)
	require.NoError(t, err)
	for i, nic := range []*InstanceInterface{blue, red} {
		assert.Contains(t, args(), fmt.Sprintf("ifname=tap%d,", i))
		assert.Contains(t, args(), "bus="+nic.RootPort+",mac="+nic.MACAddress)
	}
	require.NoError(t, dest.FinalizeIncoming(ctx, handle.ReceiverID, false))
	require.Len(t, host.ports, 2)
	for _, p := range host.ports {
		assert.True(t, p.released, "an aborted receiver leaves port %s", p.tap)
	}

	handle, err = dest.ReceiveIncoming(ctx, coord.spec)
	require.NoError(t, err)
	require.NoError(t, dest.FinalizeIncoming(ctx, handle.ReceiverID, true))
	assert.Equal(t, sent, listInterfaces(t, dest, "vm1"))
	require.Len(t, host.ports, 4)
	assert.False(t, host.ports[2].released, "the adopted machine keeps its ports")
	require.NoError(t, dest.DetachInterface(ctx, "vm1", blue.ID))
	require.NoError(t, dest.Stop(ctx, "vm1"))
	for _, p := range host.ports {
		assert.True(t, p.released, p.tap)
	}
	assert.Len(t, listInterfaces(t, dest, "vm1"), 2)

	// A list this host would not have made is refused before a port is open.
	bad := coord.spec
	bad.Config = &InstanceConfig{Interfaces: cloneInterfaces(sent)}
	bad.Config.Interfaces[2].Management = true
	_, err = dest.ReceiveIncoming(ctx, bad)
	require.ErrorIs(t, err, ErrInvalidInterface)
	assert.Len(t, host.ports, 4)
}

// The receiving machine has the address its interface list records.
func TestReceiverQEMUConfig_ManagementMAC(t *testing.T) {
	const listed, other = "52:54:00:aa:bb:01", "52:54:00:aa:bb:02"
	list := []InstanceInterface{{ID: ManagementInterfaceID, MACAddress: listed, State: InterfaceAttached, Management: true}}
	for name, tc := range map[string]struct {
		config InstanceConfig
		want   string
	}{
		"only the list":     {InstanceConfig{Interfaces: list}, listed},
		"the same in both":  {InstanceConfig{Interfaces: list, MACAddress: strings.ToUpper(listed)}, listed},
		"no list":           {InstanceConfig{MACAddress: other}, other},
		"different in both": {InstanceConfig{Interfaces: list, MACAddress: other}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			orch := newOpsOrchestrator(t)
			tc.config.DiskSize = "1G"
			spec := MigrationSpec{InstanceID: "vm-migrated", Config: &tc.config}
			qcfg, _, err := receiverQEMUConfig(orch, spec, t.TempDir())
			if tc.want != "" {
				require.NoError(t, err)
				assert.Equal(t, tc.want, qcfg.MACAddress)
				return
			}
			require.ErrorIs(t, err, ErrInvalidInterface)

			// The request is refused before a certificate is issued.
			creds := &fakeServerTLS{dir: t.TempDir()}
			orch.config.MigrationTLS = creds
			_, err = orch.ReceiveIncoming(context.Background(), spec)
			require.ErrorIs(t, err, ErrInvalidInterface)
			assert.False(t, creds.materialized)
		})
	}
}

func TestStart_PortRefusedLeavesTheMachineStopped(t *testing.T) {
	orch, host, id, _ := newStartableMachine(t, VMSpec{Interfaces: []InterfaceRequest{{}, {}}})
	host.openErr = errors.New("no bridge")
	require.ErrorIs(t, orch.Start(context.Background(), id), ErrNetworkAttachmentFailed)
	host.openErr = nil
	startMachine(t, orch, id) // the start can be repeated
	require.NoError(t, orch.Stop(context.Background(), id))
}

// A list with an unusable id or root port is refused before the host has a
// port for any of its interfaces.
func TestInterfaceSlots_CheckedBeforeAnyPortIsOpen(t *testing.T) {
	ctx := context.Background()
	nic := func(id, rootPort, mac string) InstanceInterface {
		return InstanceInterface{ID: id, RootPort: rootPort, MACAddress: mac, State: InterfaceAttached}
	}
	const macA, macB = "52:54:00:00:00:0a", "52:54:00:00:00:0b"
	for name, second := range map[string]InstanceInterface{
		"id used twice":        nic("a", "rp2", macB),
		"root port used twice": nic("b", "rp1", macB),
		"option in the id":     nic("b,x=y", "rp2", macB),
		"unknown root port":    nic("b", "rp99", macB),
	} {
		t.Run(name, func(t *testing.T) {
			list := []InstanceInterface{
				{ID: ManagementInterfaceID, Management: true, State: InterfaceAttached},
				nic("a", "rp1", macA),
				second,
			}
			orch, host, id, _ := newStartableMachine(t, VMSpec{})
			orch.config.MigrationTLS = &fakeServerTLS{dir: t.TempDir()}
			orch.config.MigrationListenAddress = "127.0.0.1:0"
			_, err := orch.ReceiveIncoming(ctx, MigrationSpec{InstanceID: "vm-moved", Config: &InstanceConfig{
				Memory: 512, CPUs: 1, DiskSize: "1G", Interfaces: list,
			}})
			require.ErrorIs(t, err, ErrInvalidInterface)
			require.ErrorIs(t, checkInterfaces(list), ErrInvalidInterface)

			orch.instances[id].instance.Config.Interfaces = list
			require.ErrorIs(t, orch.Start(ctx, id), ErrInvalidInterface)
			assert.Empty(t, host.log, "no port was opened")
		})
	}
}
