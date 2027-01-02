package initrd

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

// withNBDOverlay makes the WireGuard overlay available for one test, so the
// attach tests run with their fake steps in every build (FIPS included);
// nbd_overlay_fips_test.go covers the FIPS build's own refusal.
func withNBDOverlay(t *testing.T) {
	t.Helper()
	withNBDOverlayKind(t, NBDOverlayWireGuard)
}

// withNBDOverlayKind makes the attach available with a tunnel of kind.
func withNBDOverlayKind(t *testing.T, kind NBDOverlayKind) {
	t.Helper()
	origAvailable, origKind := nbdOverlayAvailable, nbdOverlayKind
	nbdOverlayAvailable, nbdOverlayKind = true, kind
	t.Cleanup(func() { nbdOverlayAvailable, nbdOverlayKind = origAvailable, origKind })
}

// overlayRecorder records the order the attach steps run in and can fail
// any one of them.
type overlayRecorder struct {
	calls  []string
	failAt string
	cfg    *NBDOverlayDeviceConfig
	// upIface is the interface the overlay step returns; nil returns the
	// configuration's own.
	upIface *string

	gotTunnel NBDOverlayTunnelConfig
	gotServer netip.AddrPort
	gotExport string
	gotIface  string
}

var errOverlayStep = errors.New("step failed")

func (r *overlayRecorder) step(name string) error {
	r.calls = append(r.calls, name)
	if r.failAt == name {
		return errOverlayStep
	}
	return nil
}

func (r *overlayRecorder) Up(ctx context.Context) error { return r.step(NBDOverlayStepNetwork) }

func (r *overlayRecorder) Enroll(ctx context.Context) error {
	return r.step(NBDOverlayStepEnroll)
}

func (r *overlayRecorder) Fetch(ctx context.Context) (*NBDOverlayDeviceConfig, error) {
	if err := r.step(NBDOverlayStepConfig); err != nil {
		return nil, err
	}
	return r.cfg, nil
}

type overlayTunnelRecorder struct{ r *overlayRecorder }

func (t overlayTunnelRecorder) Up(cfg NBDOverlayTunnelConfig) (string, error) {
	t.r.gotTunnel = cfg
	if t.r.upIface != nil {
		return *t.r.upIface, t.r.step(NBDOverlayStepOverlay)
	}
	return cfg.Name, t.r.step(NBDOverlayStepOverlay)
}

type overlayNBDRecorder struct{ r *overlayRecorder }

func (n overlayNBDRecorder) Attach(ctx context.Context, iface string, server netip.AddrPort, export string) (string, error) {
	n.r.gotIface = iface
	n.r.gotServer = server
	n.r.gotExport = export
	if err := n.r.step(NBDOverlayStepNBD); err != nil {
		return "", err
	}
	return "/dev/nbd0", nil
}

func testOverlayDeviceConfig() *NBDOverlayDeviceConfig {
	return &NBDOverlayDeviceConfig{
		Tunnel: NBDOverlayTunnelConfig{
			Name:          "wg-prov",
			PrivateKey:    bytes.Repeat([]byte{0x11}, 32),
			Address:       netip.MustParsePrefix("203.0.113.7/32"),
			PeerPublicKey: bytes.Repeat([]byte{0x22}, 32),
			PeerEndpoint:  netip.MustParseAddrPort("192.0.2.1:51820"),
			Routes:        []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		},
		NBDServer: netip.MustParseAddrPort("203.0.113.1:10809"),
		Export:    "node-7-root",
	}
}

func newOverlayRecorder(failAt string) (*overlayRecorder, NBDOverlaySteps) {
	r := &overlayRecorder{failAt: failAt, cfg: testOverlayDeviceConfig()}
	return r, NBDOverlaySteps{
		Network: r,
		Enroll:  r,
		Config:  r,
		Overlay: overlayTunnelRecorder{r},
		NBD:     overlayNBDRecorder{r},
	}
}

var nbdOverlayOrder = []string{
	NBDOverlayStepNetwork,
	NBDOverlayStepEnroll,
	NBDOverlayStepConfig,
	NBDOverlayStepOverlay,
	NBDOverlayStepNBD,
}

// TestNBDOverlayAttach_Order pins the row #1695 attach order: provisioning
// network, enroll-01, device configuration, overlay, NBD.
func TestNBDOverlayAttach_Order(t *testing.T) {
	withNBDOverlay(t)
	r, steps := newOverlayRecorder("")
	dev, err := AttachNBDOverlay(context.Background(), steps)
	if err != nil {
		t.Fatalf("AttachNBDOverlay: %v", err)
	}
	if dev != "/dev/nbd0" {
		t.Errorf("device = %q, want /dev/nbd0", dev)
	}
	if !slices.Equal(r.calls, nbdOverlayOrder) {
		t.Errorf("order = %v, want %v", r.calls, nbdOverlayOrder)
	}
}

// TestNBDOverlayAttach_StopsAtFirstFailure proves a failed step runs no later
// one: in particular no NBD dial happens unless the overlay is up, so the
// plain NBD session never leaves by another interface.
func TestNBDOverlayAttach_StopsAtFirstFailure(t *testing.T) {
	withNBDOverlay(t)
	for i, step := range nbdOverlayOrder {
		t.Run(step, func(t *testing.T) {
			r, steps := newOverlayRecorder(step)
			dev, err := AttachNBDOverlay(context.Background(), steps)
			if err == nil {
				t.Fatalf("AttachNBDOverlay succeeded with %s failing", step)
			}
			if dev != "" {
				t.Errorf("device = %q on failure, want empty", dev)
			}
			if !errors.Is(err, errOverlayStep) {
				t.Errorf("error %v does not wrap the step's error", err)
			}
			var stepErr *NBDOverlayStepError
			if !errors.As(err, &stepErr) || stepErr.Step != step {
				t.Errorf("error %v does not name step %q", err, step)
			}
			if !slices.Equal(r.calls, nbdOverlayOrder[:i+1]) {
				t.Errorf("ran %v, want %v", r.calls, nbdOverlayOrder[:i+1])
			}
		})
	}
}

// TestNBDOverlayAttach_KeysFromDeviceConfigOnly proves the overlay's keys and
// peer, and the NBD server and export, are exactly those of the device
// configuration obtained through enroll-01.
func TestNBDOverlayAttach_KeysFromDeviceConfigOnly(t *testing.T) {
	withNBDOverlay(t)
	r, steps := newOverlayRecorder("")
	want := testOverlayDeviceConfig()
	if _, err := AttachNBDOverlay(context.Background(), steps); err != nil {
		t.Fatalf("AttachNBDOverlay: %v", err)
	}
	if !bytes.Equal(r.gotTunnel.PrivateKey, want.Tunnel.PrivateKey) ||
		!bytes.Equal(r.gotTunnel.PeerPublicKey, want.Tunnel.PeerPublicKey) ||
		r.gotTunnel.PeerEndpoint != want.Tunnel.PeerEndpoint ||
		r.gotTunnel.Address != want.Tunnel.Address ||
		!slices.Equal(r.gotTunnel.Routes, want.Tunnel.Routes) {
		t.Errorf("overlay config %+v is not the device configuration's %+v", r.gotTunnel, want.Tunnel)
	}
	if r.gotIface != want.Tunnel.Name {
		t.Errorf("NBD attach bound to %q, want the overlay interface %q", r.gotIface, want.Tunnel.Name)
	}
	if r.gotServer != want.NBDServer || r.gotExport != want.Export {
		t.Errorf("NBD attach to %v %q, want %v %q", r.gotServer, r.gotExport, want.NBDServer, want.Export)
	}
}

// A failed attach must not leave the overlay private key in memory: the
// configuration the attach fetched has its key zeroed on the way out.
func TestNBDOverlayAttach_FailureZeroesThePrivateKey(t *testing.T) {
	withNBDOverlay(t)
	r, steps := newOverlayRecorder(NBDOverlayStepOverlay)
	if _, err := AttachNBDOverlay(context.Background(), steps); err == nil {
		t.Fatal("AttachNBDOverlay succeeded with a failing overlay step")
	}
	if len(r.cfg.Tunnel.PrivateKey) == 0 {
		t.Fatal("the test configuration carries no private key")
	}
	if !bytes.Equal(r.cfg.Tunnel.PrivateKey, make([]byte, len(r.cfg.Tunnel.PrivateKey))) {
		t.Errorf("private key %x left after a failed attach", r.cfg.Tunnel.PrivateKey)
	}
}

// TestNBDOverlayAttach_RefusesServerOutsideOverlay proves the attach refuses a
// device configuration whose NBD server is not routed through the overlay
// (plain NBD outside the tunnel would be cleartext), and a missing one,
// before the tunnel comes up.
func TestNBDOverlayAttach_RefusesServerOutsideOverlay(t *testing.T) {
	withNBDOverlay(t)
	cases := map[string]func(*NBDOverlayDeviceConfig) *NBDOverlayDeviceConfig{
		"server outside routes": func(c *NBDOverlayDeviceConfig) *NBDOverlayDeviceConfig {
			c.NBDServer = netip.MustParseAddrPort("192.0.2.9:10809")
			return c
		},
		"no server": func(c *NBDOverlayDeviceConfig) *NBDOverlayDeviceConfig {
			c.NBDServer = netip.AddrPort{}
			return c
		},
		"no export": func(c *NBDOverlayDeviceConfig) *NBDOverlayDeviceConfig {
			c.Export = ""
			return c
		},
		"no configuration": func(*NBDOverlayDeviceConfig) *NBDOverlayDeviceConfig { return nil },
		// The server is inside a tunnel route, but with no interface name
		// the NBD socket could not be bound to the overlay.
		"no overlay interface": func(c *NBDOverlayDeviceConfig) *NBDOverlayDeviceConfig {
			c.Tunnel.Name = ""
			return c
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r, steps := newOverlayRecorder("")
			r.cfg = mutate(r.cfg)
			_, err := AttachNBDOverlay(context.Background(), steps)
			var stepErr *NBDOverlayStepError
			if !errors.As(err, &stepErr) || stepErr.Step != NBDOverlayStepConfig {
				t.Fatalf("error = %v, want a %s step error", err, NBDOverlayStepConfig)
			}
			if !slices.Equal(r.calls, nbdOverlayOrder[:3]) {
				t.Errorf("ran %v, want %v", r.calls, nbdOverlayOrder[:3])
			}
		})
	}
}

// TestNBDOverlayAttach_MissingStepRefused proves an unwired step is refused
// before anything runs.
func TestNBDOverlayAttach_MissingStepRefused(t *testing.T) {
	withNBDOverlay(t)
	r, steps := newOverlayRecorder("")
	steps.Overlay = nil
	if _, err := AttachNBDOverlay(context.Background(), steps); err == nil {
		t.Fatal("AttachNBDOverlay succeeded with no overlay step")
	}
	if len(r.calls) != 0 {
		t.Errorf("ran %v with a step missing, want nothing", r.calls)
	}
}

// TestNBDOverlayAttach_BindsToTheReturnedInterface proves NBD is bound to the
// interface the overlay step returned, whatever the configuration names, and
// that a tunnel which returns none stops the attach.
func TestNBDOverlayAttach_BindsToTheReturnedInterface(t *testing.T) {
	withNBDOverlay(t)
	r, steps := newOverlayRecorder("")
	iface := "eth0"
	r.upIface = &iface
	if _, err := AttachNBDOverlay(context.Background(), steps); err != nil {
		t.Fatalf("AttachNBDOverlay: %v", err)
	}
	if r.gotIface != iface {
		t.Errorf("NBD attach bound to %q, want the returned %q", r.gotIface, iface)
	}

	r, steps = newOverlayRecorder("")
	r.upIface = new(string)
	_, err := AttachNBDOverlay(context.Background(), steps)
	var stepErr *NBDOverlayStepError
	if !errors.As(err, &stepErr) || stepErr.Step != NBDOverlayStepOverlay {
		t.Fatalf("error = %v, want a %s step error", err, NBDOverlayStepOverlay)
	}
	if !slices.Equal(r.calls, nbdOverlayOrder[:4]) {
		t.Errorf("ran %v, want %v", r.calls, nbdOverlayOrder[:4])
	}
}
