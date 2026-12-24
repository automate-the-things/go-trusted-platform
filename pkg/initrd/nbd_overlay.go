package initrd

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
)

// ErrNBDOverlayUnavailable is returned by AttachNBDOverlay in a build that
// has no WireGuard (the fips tag): a diskless-nbd node has no overlay there
// and its root is not attached as cleartext NBD instead.
var ErrNBDOverlayUnavailable = errors.New("diskless-nbd attach: the WireGuard overlay is not available in this build")

// nbdOverlayAvailable gates AttachNBDOverlay. It starts as the build's
// nbdOverlayBuildAvailable (false in FIPS builds); it is a variable only so
// this package's tests can drive the attach with fake steps in every build.
var nbdOverlayAvailable = nbdOverlayBuildAvailable

// The steps of a diskless-nbd root attach, in the order docs/SPEC.md
// (installer row, #1695) fixes: provisioning network, enroll-01, device
// configuration, overlay, NBD.
const (
	NBDOverlayStepNetwork = "provisioning network"
	NBDOverlayStepEnroll  = "enroll-01"
	NBDOverlayStepConfig  = "device configuration"
	NBDOverlayStepOverlay = "overlay"
	NBDOverlayStepNBD     = "nbd"
)

// NBDOverlayDeviceConfig is the part of the signed device configuration a
// diskless-nbd attach uses: the overlay tunnel's keys and peer, and the NBD
// server's address on the overlay and the export to attach.
type NBDOverlayDeviceConfig struct {
	Tunnel    NBDOverlayTunnelConfig
	NBDServer netip.AddrPort
	Export    string
}

// NBDOverlayTunnelConfig is the overlay tunnel as the device configuration
// states it. It mirrors the fields of pkg/sdn/tunnel.WireGuardClientConfig,
// which a fips build does not compile, so this package builds under every
// tag set.
type NBDOverlayTunnelConfig struct {
	// Name is the interface name (at most 15 characters).
	Name string
	// PrivateKey is the node's 32-byte overlay private key.
	PrivateKey []byte
	// Address is the node's own overlay address.
	Address netip.Prefix
	// PeerPublicKey is the gateway's 32-byte public key.
	PeerPublicKey []byte
	// PeerEndpoint is the gateway's UDP endpoint on the provisioning network.
	PeerEndpoint netip.AddrPort
	// Routes are the prefixes routed through the overlay.
	Routes []netip.Prefix
}

// NBDProvisioningNetwork brings up the provisioning network link.
type NBDProvisioningNetwork interface {
	Up(ctx context.Context) error
}

// NBDIdentityEnroller obtains the node's identity through ACME enroll-01.
type NBDIdentityEnroller interface {
	Enroll(ctx context.Context) error
}

// NBDDeviceConfigSource fetches the node's signed device configuration with
// the identity enroll-01 issued.
type NBDDeviceConfigSource interface {
	Fetch(ctx context.Context) (*NBDOverlayDeviceConfig, error)
}

// NBDOverlayTunnel brings up the kernel WireGuard overlay.
type NBDOverlayTunnel interface {
	Up(cfg NBDOverlayTunnelConfig) error
}

// NBDAttacher attaches a kernel NBD device to export on server and returns
// the block device path.
type NBDAttacher interface {
	// Attach binds its socket to the overlay interface iface, so NBD never
	// leaves through another interface whatever the routing table says.
	Attach(ctx context.Context, iface string, server netip.AddrPort, export string) (string, error)
}

// NBDOverlaySteps wires one implementation per attach step.
type NBDOverlaySteps struct {
	Network NBDProvisioningNetwork
	Enroll  NBDIdentityEnroller
	Config  NBDDeviceConfigSource
	Overlay NBDOverlayTunnel
	NBD     NBDAttacher
}

// NBDOverlayStepError names the attach step that failed.
type NBDOverlayStepError struct {
	Step string
	Err  error
}

func (e *NBDOverlayStepError) Error() string {
	return fmt.Sprintf("diskless-nbd attach: %s: %v", e.Step, e.Err)
}

func (e *NBDOverlayStepError) Unwrap() error { return e.Err }

// AttachNBDOverlay attaches a diskless-nbd node's root block device as plain
// kernel NBD inside the WireGuard overlay. It runs the five steps in order
// and stops at the first failure, so no NBD session is opened unless the
// overlay is up and routes the server: plain NBD is only as private as the
// tunnel. The overlay keys and peers and the NBD server come only from the
// device configuration obtained through enroll-01.
func AttachNBDOverlay(ctx context.Context, steps NBDOverlaySteps) (dev string, err error) {
	if !nbdOverlayAvailable {
		return "", ErrNBDOverlayUnavailable
	}
	if steps.Network == nil || steps.Enroll == nil || steps.Config == nil ||
		steps.Overlay == nil || steps.NBD == nil {
		return "", &MessageError{Msg: "diskless-nbd attach: every step must be wired"}
	}
	if err := steps.Network.Up(ctx); err != nil {
		return "", &NBDOverlayStepError{Step: NBDOverlayStepNetwork, Err: err}
	}
	if err := steps.Enroll.Enroll(ctx); err != nil {
		return "", &NBDOverlayStepError{Step: NBDOverlayStepEnroll, Err: err}
	}
	cfg, err := steps.Config.Fetch(ctx)
	if err != nil {
		return "", &NBDOverlayStepError{Step: NBDOverlayStepConfig, Err: err}
	}
	// A failed attach leaves no copy of the overlay private key behind.
	defer func() {
		if err != nil && cfg != nil {
			clear(cfg.Tunnel.PrivateKey)
		}
	}()
	if err := cfg.validate(); err != nil {
		return "", &NBDOverlayStepError{Step: NBDOverlayStepConfig, Err: err}
	}
	if err := steps.Overlay.Up(cfg.Tunnel); err != nil {
		return "", &NBDOverlayStepError{Step: NBDOverlayStepOverlay, Err: err}
	}
	dev, err = steps.NBD.Attach(ctx, cfg.Tunnel.Name, cfg.NBDServer, cfg.Export)
	if err != nil {
		return "", &NBDOverlayStepError{Step: NBDOverlayStepNBD, Err: err}
	}
	return dev, nil
}

// validate refuses a configuration that would send NBD outside the overlay.
func (c *NBDOverlayDeviceConfig) validate() error {
	if c == nil {
		return &MessageError{Msg: "no device configuration"}
	}
	if !c.NBDServer.IsValid() {
		return &MessageError{Msg: "device configuration names no NBD server"}
	}
	if c.Export == "" {
		return &MessageError{Msg: "device configuration names no NBD export"}
	}
	if c.Tunnel.Name == "" {
		// NBD is bound to the overlay interface by name; without one it
		// could leave through the provisioning interface in cleartext.
		return &MessageError{Msg: "device configuration names no overlay interface"}
	}
	server := c.NBDServer.Addr().Unmap()
	for _, route := range c.Tunnel.Routes {
		if route.Contains(server) {
			return nil
		}
	}
	return &MessageError{Msg: fmt.Sprintf("NBD server %s is not routed through the overlay", c.NBDServer)}
}
