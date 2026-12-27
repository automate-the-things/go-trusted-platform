package qemu

import (
	"context"
	"testing"
	"time"

	"github.com/digitalocean/go-qemu/qmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	qmpOK         = `{"return":{}}`
	nicDeleted    = `{"event":"DEVICE_DELETED","data":{"device":"nic-a","path":"/machine/peripheral/nic-a"}}`
	otherDeleted  = `{"event":"DEVICE_DELETED","data":{"device":"nic-b","path":"/machine/peripheral/nic-b"}}`
	partDeleted   = `{"event":"DEVICE_DELETED","data":{"path":"/machine/peripheral/nic-a/virtio-backend"}}`
	nicPeripheral = `{"return":[{"name":"type","type":"string"},{"name":"rp1","type":"child<pcie-root-port>"},{"name":"nic-a","type":"child<virtio-net-pci>"}]}`
	noPeripheral  = `{"return":[{"name":"type","type":"string"},{"name":"rp1","type":"child<pcie-root-port>"}]}`
)

var testNIC = NetworkInterface{ID: "a", TapDevice: "tap-a", MACAddress: "52:54:00:00:00:0a", RootPort: "rp2"}

// commands returns the names of the commands the server received, in order.
func (f *fakeQMP) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var names []string
	for _, r := range f.requests {
		names = append(names, r.Execute)
	}
	return names
}

// setReply changes the reply to a command while the server runs.
func (f *fakeQMP) setReply(execute, reply string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.replies[execute] = reply
}

func TestMonitor_AddInterfaceOnANamedRootPort(t *testing.T) {
	m, srv := connectFakeMonitor(t, nil)
	require.NoError(t, m.AddInterface(context.Background(), testNIC))

	linkDown := qmpRequest{Execute: "set_link", Arguments: map[string]interface{}{"name": "net-a", "up": false}}
	want := []qmpRequest{
		{Execute: "netdev_add", Arguments: map[string]interface{}{
			"type": "tap", "id": "net-a", "ifname": "tap-a", "script": "no", "downscript": "no", "vnet_hdr": true,
		}},
		// Down before the guest has the device, so no frame passes, and
		// again with the device there, so the guest sees no carrier.
		linkDown,
		{Execute: "device_add", Arguments: map[string]interface{}{
			"driver": "virtio-net-pci", "id": "nic-a", "netdev": "net-a", "bus": "rp2",
			"mac": "52:54:00:00:00:0a", "csum": false, "guest_csum": false,
		}},
		linkDown,
	}
	assert.Equal(t, want, srv.requests)

	require.NoError(t, m.SetLink(context.Background(), "a", true))
	assert.Equal(t, qmpRequest{Execute: "set_link", Arguments: map[string]interface{}{"name": "net-a", "up": true}}, srv.last(t))
}

func TestMonitor_AddInterfaceRefusesABadInterface(t *testing.T) {
	m, srv := connectFakeMonitor(t, nil)
	nic := testNIC
	nic.RootPort = ""
	assert.ErrorIs(t, m.AddInterface(context.Background(), nic), ErrInvalidConfiguration)
	assert.ErrorIs(t, m.RemoveInterface(context.Background(), ""), ErrInvalidConfiguration)
	assert.ErrorIs(t, m.SetLink(context.Background(), "", true), ErrInvalidConfiguration)
	assert.Empty(t, srv.commands())

	assert.ErrorIs(t, newDisconnectedMonitor().AddInterface(context.Background(), testNIC), ErrMonitorNotConnected{})
	assert.ErrorIs(t, newDisconnectedMonitor().RemoveInterface(context.Background(), "a"), ErrMonitorNotConnected{})
}

func TestMonitor_AddInterfaceDeviceRefusedRemovesTheBackEnd(t *testing.T) {
	m, srv := connectFakeMonitor(t, map[string]string{"device_add": qmpGenericError})

	var failed ErrMonitorCommandFailed
	require.ErrorAs(t, m.AddInterface(context.Background(), testNIC), &failed)
	assert.Equal(t, "device_add", failed.Command)
	assert.Equal(t, []string{"netdev_add", "set_link", "device_add", "netdev_del"}, srv.commands())
	assert.Equal(t, map[string]interface{}{"id": "net-a"}, srv.last(t).Arguments)
}

func TestMonitor_AddInterfaceLinkRefusedRemovesTheBackEnd(t *testing.T) {
	m, srv := connectFakeMonitor(t, map[string]string{"set_link": qmpGenericError})
	require.Error(t, m.AddInterface(context.Background(), testNIC))
	assert.Equal(t, []string{"netdev_add", "set_link", "netdev_del"}, srv.commands(), "the guest never gets a device whose link is up")
}

func TestMonitor_RemoveInterfaceWaitsForTheEvent(t *testing.T) {
	m, srv := connectFakeMonitor(t, map[string]string{
		"x-other":   otherDeleted + "\n" + partDeleted + "\n" + qmpOK,
		"x-deleted": nicDeleted + "\n" + qmpOK,
	})
	// A log reader's subscription and the wait share the one event stream.
	seen := make(chan string, 8)
	require.NoError(t, m.SubscribeEvents(context.Background(), func(e qmp.Event) { seen <- e.Event }))

	asked := make(chan struct{}, 1)
	srv.setOnCommand(func(execute string) {
		if execute == "device_del" {
			asked <- struct{}{}
		}
	})
	done := make(chan error, 1)
	go func() { done <- m.RemoveInterface(context.Background(), "a") }()
	<-asked

	_, err := m.Run(context.Background(), "x-other", nil)
	require.NoError(t, err)
	<-seen
	<-seen
	select {
	case err := <-done:
		t.Fatalf("returned before the device was gone: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	assert.NotContains(t, srv.commands(), "netdev_del")

	_, err = m.Run(context.Background(), "x-deleted", nil)
	require.NoError(t, err)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the event did not end the wait")
	}
	assert.Equal(t, "DEVICE_DELETED", <-seen)
	assert.Equal(t, qmpRequest{Execute: "netdev_del", Arguments: map[string]interface{}{"id": "net-a"}}, srv.last(t))
}

func TestMonitor_RemoveInterfaceHeldByGuest(t *testing.T) {
	m, srv := connectFakeMonitor(t, map[string]string{
		"qom-list": nicPeripheral,
		"x-late":   nicDeleted + "\n" + nicDeleted + "\n" + qmpOK,
	})
	remove := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		return m.RemoveInterface(ctx, "a")
	}

	err := remove()
	require.ErrorIs(t, err, ErrInterfaceHeldByGuest)
	assert.ErrorIs(t, err, context.DeadlineExceeded)

	// QEMU refuses a second request while the first is pending; the repeated
	// call goes on waiting.
	srv.setReply("device_del", `{"error":{"class":"GenericError","desc":"Device nic-a is already in the process of unplug"}}`)
	require.ErrorIs(t, remove(), ErrInterfaceHeldByGuest)
	assert.NotContains(t, srv.commands(), "netdev_del", "the back end stays while the guest has the device")

	// Any other refusal is the answer.
	srv.setReply("device_del", qmpGenericError)
	err = remove()
	var failed ErrMonitorCommandFailed
	require.ErrorAs(t, err, &failed)
	assert.NotErrorIs(t, err, ErrInterfaceHeldByGuest)

	// The guest lets go between two calls: nobody waits for the event, the
	// monitor still answers, and the repeated call removes the back end.
	_, err = m.Run(context.Background(), "x-late", nil)
	require.NoError(t, err)
	srv.setReply("qom-list", noPeripheral)
	srv.setReply("device_del", `{"error":{"class":"DeviceNotFound","desc":"Device 'nic-a' not found"}}`)
	require.NoError(t, remove())
	assert.Equal(t, "netdev_del", srv.last(t).Execute)
}

func TestMonitor_RemoveInterfaceMonitorClosed(t *testing.T) {
	m, srv := connectFakeMonitor(t, nil)
	asked := make(chan struct{}, 1)
	srv.setOnCommand(func(string) { asked <- struct{}{} })
	done := make(chan error, 1)
	go func() { done <- m.RemoveInterface(context.Background(), "a") }()
	<-asked
	// Commands are answered in order, so after this one the removal has its
	// answer and only the wait for the event is left.
	_, err := m.Run(context.Background(), "x-sync", nil)
	require.NoError(t, err)
	require.NoError(t, m.Close())
	select {
	case err := <-done:
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrInterfaceHeldByGuest)
	case <-time.After(5 * time.Second):
		t.Fatal("the wait outlived the monitor")
	}
}

// TestMonitor_CancelledSubscriptionKeepsTheMonitorAnswering: go-qemu blocks
// on an event nobody reads, so the stream is read after a subscriber left.
func TestMonitor_CancelledSubscriptionKeepsTheMonitorAnswering(t *testing.T) {
	m, _ := connectFakeMonitor(t, map[string]string{"x-emit": nicDeleted + "\n" + nicDeleted + "\n" + qmpOK})
	ctx, cancel := context.WithCancel(context.Background())
	require.NoError(t, m.SubscribeEvents(ctx, func(qmp.Event) { t.Error("event delivered after the cancel") }))
	cancel()

	done := make(chan error, 1)
	go func() {
		_, err := m.Run(context.Background(), "x-emit", nil)
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the monitor blocked on an unread event")
	}
}

func TestMonitor_RootPortsInUse(t *testing.T) {
	m, srv := connectFakeMonitor(t, map[string]string{
		"qom-list": nicPeripheral,
		"qom-get":  `{"return":"/machine/peripheral/rp2/rp2"}`,
	})
	used, err := m.RootPortsInUse(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"rp2"}, used)
	assert.Equal(t, qmpRequest{Execute: "qom-get", Arguments: map[string]interface{}{
		"path": "/machine/peripheral/nic-a", "property": "parent_bus",
	}}, srv.last(t))
}
