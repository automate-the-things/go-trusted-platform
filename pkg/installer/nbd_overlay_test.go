//go:build nbd

package installer

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// overlaySteps records the order the diskless-nbd attach runs its steps in
// the live environment (row #1695 slice 5). The enroll step is not here: the
// installer supplies it from its own enrollment client.
type overlaySteps struct {
	order      []string
	overlayErr error
	device     string
	iface      string
}

type overlayNetwork struct{ s *overlaySteps }

func (n overlayNetwork) Up(context.Context) error {
	n.s.order = append(n.s.order, "network")
	return nil
}

type overlayConfig struct{ s *overlaySteps }

func (c overlayConfig) Fetch(context.Context) (*initrd.NBDOverlayDeviceConfig, error) {
	c.s.order = append(c.s.order, "config")
	return &initrd.NBDOverlayDeviceConfig{
		Tunnel: initrd.NBDOverlayTunnelConfig{
			Name:          "wg-prov",
			PrivateKey:    bytes.Repeat([]byte{0x11}, 32),
			Address:       netip.MustParsePrefix("203.0.113.7/32"),
			PeerPublicKey: bytes.Repeat([]byte{0x22}, 32),
			PeerEndpoint:  netip.MustParseAddrPort("192.0.2.1:51820"),
			Routes:        []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		},
		NBDServer: netip.MustParseAddrPort("203.0.113.1:10809"),
		Export:    "node-7-root",
	}, nil
}

type overlayTunnel struct{ s *overlaySteps }

func (o overlayTunnel) Up(cfg initrd.NBDOverlayTunnelConfig) (string, error) {
	o.s.order = append(o.s.order, "overlay")
	return cfg.Name, o.s.overlayErr
}

type overlayNBD struct{ s *overlaySteps }

func (a overlayNBD) Attach(_ context.Context, iface string, _ netip.AddrPort, _ string) (string, error) {
	a.s.order = append(a.s.order, "nbd")
	a.s.iface = iface
	return a.s.device, nil
}

func (s *overlaySteps) steps() initrd.NBDOverlaySteps {
	return initrd.NBDOverlaySteps{
		Network: overlayNetwork{s},
		Config:  overlayConfig{s},
		Overlay: overlayTunnel{s},
		NBD:     overlayNBD{s},
	}
}

func TestInstall_DisklessNBD_AttachesOverlayBeforeTheExport(t *testing.T) {
	r := newInstallRecorder(t, nbdLiveCmdline)
	setNBDSysfsRoot(t, attachedNBDSysfs(t))
	steps := &overlaySteps{device: nbdTargetDevice}
	enroller := enrolledNode(t)
	enroller.onEnroll = func() { steps.order = append(steps.order, "enroll") }
	r.installer.enroller = enroller
	WithNBDOverlaySteps(steps.steps())(r.installer)
	r.disk.On("CreatePartitionTable", mock.Anything, PartitionTableGPT).Return(errors.New("stop at the disk"))

	err := r.installer.Install(context.Background())

	require.ErrorContains(t, err, "stop at the disk")
	assert.Equal(t, []string{"network", "enroll", "config", "overlay", "nbd"}, steps.order)
	assert.Equal(t, "wg-prov", steps.iface, "the NBD attach is bound to the device configuration's overlay interface")
	assert.Equal(t, 1, enroller.calls, "the installer's enrollment client is the attach's enroll step, run once")
	assert.Equal(t, nbdTargetDevice, r.installer.config.Disk.Device)
}

func TestInstall_DisklessNBD_OverlayFailureTouchesNoDisk(t *testing.T) {
	r := newInstallRecorder(t, nbdLiveCmdline)
	setNBDSysfsRoot(t, attachedNBDSysfs(t))
	steps := &overlaySteps{device: nbdTargetDevice, overlayErr: errors.New("no handshake")}
	r.installer.enroller = enrolledNode(t)
	WithNBDOverlaySteps(steps.steps())(r.installer)

	err := r.installer.Install(context.Background())

	var stepErr *initrd.NBDOverlayStepError
	require.ErrorAs(t, err, &stepErr)
	assert.Equal(t, initrd.NBDOverlayStepOverlay, stepErr.Step)
	assert.NotContains(t, steps.order, "nbd", "NBD dialled after the overlay failed")
	assert.Empty(t, *r.modprobes, "the TPM was cleared after the attach failed")
	r.disk.AssertNotCalled(t, "CreatePartitionTable", mock.Anything, mock.Anything)
	assert.Equal(t, "/dev/sda", r.installer.config.Disk.Device)
}

func TestInstall_DisklessNBD_OverlayAttachesAnotherDeviceRefused(t *testing.T) {
	r := newInstallRecorder(t, nbdLiveCmdline)
	setNBDSysfsRoot(t, attachedNBDSysfs(t))
	steps := &overlaySteps{device: "/dev/nbd3"}
	r.installer.enroller = enrolledNode(t)
	WithNBDOverlaySteps(steps.steps())(r.installer)

	err := r.installer.Install(context.Background())

	require.ErrorContains(t, err, "/dev/nbd3")
	r.disk.AssertNotCalled(t, "CreatePartitionTable", mock.Anything, mock.Anything)
}

func TestInstall_DisklessNBD_OverlayWithoutEnrollerRefused(t *testing.T) {
	r := newInstallRecorder(t, nbdLiveCmdline)
	setNBDSysfsRoot(t, attachedNBDSysfs(t))
	steps := &overlaySteps{device: nbdTargetDevice}
	WithNBDOverlaySteps(steps.steps())(r.installer)

	err := r.installer.Install(context.Background())

	var enrolErr *EnrollmentError
	require.ErrorAs(t, err, &enrolErr)
	assert.Empty(t, steps.order, "a step ran with no enrollment client")
}
