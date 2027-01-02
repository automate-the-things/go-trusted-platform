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

// NBDOverlayKind names the tunnel a device configuration asks for.
type NBDOverlayKind string

const (
	// NBDOverlayWireGuard is the kernel WireGuard overlay, the "overlay"
	// object of the delivered configuration.
	NBDOverlayWireGuard NBDOverlayKind = "wireguard"
	// NBDOverlayIPsec is IPsec with IKEv2 between the node and the host that
	// runs the export server, the "ipsec" object.
	NBDOverlayIPsec NBDOverlayKind = "ipsec"
)

// nbdOverlayKind is the kind this build takes, nbdOverlayBuildKind; it is a
// variable only so this package's tests can drive both kinds in every build.
var nbdOverlayKind = nbdOverlayBuildKind

// NBDOverlayKindError refuses a device configuration whose tunnel is of a
// kind this build does not have.
type NBDOverlayKindError struct {
	Kind NBDOverlayKind // the kind the configuration holds
	Want NBDOverlayKind // the kind this build takes
}

func (e *NBDOverlayKindError) Error() string {
	return fmt.Sprintf("device configuration holds a tunnel of kind %s, this build takes %s only", e.Kind, e.Want)
}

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
// diskless-nbd attach uses: the tunnel, the NBD server's address inside it
// and the export to attach.
type NBDOverlayDeviceConfig struct {
	Tunnel    NBDOverlayTunnelConfig
	NBDServer netip.AddrPort
	Export    string
}

// NBDOverlayTunnelConfig is the overlay tunnel as the device configuration
// states it, of one kind: IPsec when that field is set, and WireGuard, which
// the other fields describe, when it is not. The WireGuard fields mirror
// pkg/sdn/tunnel.WireGuardClientConfig, which a fips build does not compile,
// so this package builds under every tag set.
type NBDOverlayTunnelConfig struct {
	// IPsec is the IPsec form; every other field is then zero.
	IPsec *NBDOverlayIPsecConfig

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

// NBDOverlayIPsecConfig is the IPsec form of the tunnel. It holds no key: the
// node proves itself with a key its own TPM made.
type NBDOverlayIPsecConfig struct {
	// Peer is the host that runs the export server, the other end of the
	// security association.
	Peer netip.Addr
	// Port is the export server's NBD port, the only traffic the association
	// covers.
	Port uint16
	// CRLs are the DER revocation lists of the tunnel certificates' issuers.
	CRLs [][]byte
}

// covers refuses an NBD server the security association does not cover: it
// runs to the peer's NBD port and nowhere else.
func (c *NBDOverlayIPsecConfig) covers(server netip.AddrPort) error {
	if !c.Peer.IsValid() || server.Addr().Unmap() != c.Peer.Unmap() || server.Port() != c.Port {
		return &MessageError{Msg: fmt.Sprintf("NBD server %s is not the IPsec peer %s, port %d", server, c.Peer, c.Port)}
	}
	return nil
}

// kind returns the one kind c holds, and refuses both and none.
func (c *NBDOverlayTunnelConfig) kind() (NBDOverlayKind, error) {
	wireGuard := c.Name != "" || len(c.PrivateKey) != 0 || c.Address.IsValid() ||
		len(c.PeerPublicKey) != 0 || c.PeerEndpoint.IsValid() || len(c.Routes) != 0
	switch {
	case wireGuard && c.IPsec != nil:
		return "", &MessageError{Msg: "device configuration holds a WireGuard and an IPsec tunnel, want one"}
	case c.IPsec != nil:
		return NBDOverlayIPsec, nil
	case wireGuard:
		return NBDOverlayWireGuard, nil
	}
	return "", &MessageError{Msg: "device configuration holds no tunnel"}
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

// NBDOverlayTunnel brings up the overlay tunnel.
type NBDOverlayTunnel interface {
	// Up returns the interface NBD binds to: the tunnel's own for WireGuard,
	// the provisioning network's for IPsec in transport mode.
	Up(cfg NBDOverlayTunnelConfig) (iface string, err error)
}

// NBDAttacher attaches a kernel NBD device to export on server and returns
// the block device path.
type NBDAttacher interface {
	// Attach binds its socket to iface, which the overlay step returned, so
	// NBD never leaves through another interface whatever the routing table says.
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
// kernel NBD inside the overlay tunnel. It runs the five steps in order and
// stops at the first failure, so no NBD session is opened unless the tunnel
// is up and carries the server's traffic: plain NBD is only as private as the
// tunnel. The tunnel's settings and the NBD server come only from the device
// configuration obtained through enroll-01, and a tunnel of a kind this build
// does not have is refused before the overlay step.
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
	iface, err := steps.Overlay.Up(cfg.Tunnel)
	if err != nil {
		return "", &NBDOverlayStepError{Step: NBDOverlayStepOverlay, Err: err}
	}
	if iface == "" {
		// An NBD socket bound to no interface could leave by any of them.
		return "", &NBDOverlayStepError{Step: NBDOverlayStepOverlay, Err: &MessageError{Msg: "the tunnel names no interface for NBD"}}
	}
	dev, err = steps.NBD.Attach(ctx, iface, cfg.NBDServer, cfg.Export)
	if err != nil {
		return "", &NBDOverlayStepError{Step: NBDOverlayStepNBD, Err: err}
	}
	return dev, nil
}

// validate refuses a configuration that would send NBD outside the overlay,
// and one whose tunnel this build does not have.
func (c *NBDOverlayDeviceConfig) validate() error {
	if c == nil {
		return &MessageError{Msg: "no device configuration"}
	}
	kind, err := c.Tunnel.kind()
	if err != nil {
		return err
	}
	if kind != nbdOverlayKind {
		return &NBDOverlayKindError{Kind: kind, Want: nbdOverlayKind}
	}
	if !c.NBDServer.IsValid() {
		return &MessageError{Msg: "device configuration names no NBD server"}
	}
	if c.Export == "" {
		return &MessageError{Msg: "device configuration names no NBD export"}
	}
	if kind == NBDOverlayIPsec {
		return c.Tunnel.IPsec.covers(c.NBDServer)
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
