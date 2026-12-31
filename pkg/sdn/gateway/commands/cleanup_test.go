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

package commands

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/fhrp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/process"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/services/vpn"
)

var errCleanupTest = errors.New("the kernel said no")

// cleanupRun stands in for the kernel and the configuration of one clean-up
// step.
type cleanupRun struct {
	cfg      *ServeConfig
	hardened []process.Definition
	uid, gid uint32

	hub       bool // the hub interface exists
	hubErr    error
	addresses *kernelAddresses
	ipsec     []string // the inventories swept
	ipsecErr  error
	routes    []rib.Config
	routesErr error
}

func newCleanupRun() *cleanupRun {
	return &cleanupRun{cfg: &ServeConfig{Gateway: &gateway.GatewayConfig{Enabled: true}}, addresses: &kernelAddresses{}}
}

func (r *cleanupRun) deps() cleanupDeps {
	return cleanupDeps{
		enterHardened: func(def process.Definition, uid, gid uint32) error {
			r.hardened = append(r.hardened, def)
			r.uid, r.gid = uid, gid
			return nil
		},
		readConfig: func() error { return nil },
		loadConfig: func() (*ServeConfig, error) { return r.cfg, nil },
		removeHub: func(*slog.Logger) error {
			if r.hubErr == nil {
				r.hub = false
			}
			return r.hubErr
		},
		hubPresent: func() (bool, error) { return r.hub, r.hubErr },
		addresses:  func() fhrp.Programmer { return r.addresses },
		sweepIPsec: func(_ *slog.Logger, inventory string) error {
			r.ipsec = append(r.ipsec, inventory)
			return r.ipsecErr
		},
		cleanRoutes: func(cfg rib.Config) error {
			r.routes = append(r.routes, cfg)
			return r.routesErr
		},
	}
}

// clean runs the step of one process, whose sockets are in dir.
func (r *cleanupRun) clean(t *testing.T, name, dir string) error {
	t.Helper()
	opts := cleanupOptions{
		serviceOptions: serviceOptions{socket: filepath.Join(dir, name+".sock"), uid: 4242, gid: 4343},
		gidGiven:       true,
	}
	return cleanupProcess(context.Background(), name, opts, r.deps(), testLogger())
}

// kernelAddresses is the addresses of the host's interfaces; a delete of the
// failing one fails.
type kernelAddresses struct {
	fhrp.Programmer
	held    []netip.Prefix
	failing netip.Prefix
}

func (k *kernelAddresses) DeleteAddress(_ string, prefix netip.Prefix, _ net.HardwareAddr) error {
	if prefix == k.failing {
		return errCleanupTest
	}
	k.held = slices.DeleteFunc(k.held, func(p netip.Prefix) bool { return p == prefix })
	return nil
}

// removalPlane is a VPN plane that removes the installed peers it is not told
// to keep, as the kernel planes do.
type removalPlane struct {
	fakeVPNPlane
}

func (p *removalPlane) ReconcilePeers(_ context.Context, keep []vpn.LeaseID) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.installed = slices.DeleteFunc(p.installed, func(id vpn.LeaseID) bool { return !slices.Contains(keep, id) })
	return nil
}

func (p *removalPlane) peers() []vpn.LeaseID {
	_, _, installed := p.state()
	return installed
}

// startWireGuardIn runs the wireguard process on its socket in dir until the
// test ends, and returns once it serves. A non-nil identity admits callers by
// registered identity.
func startWireGuardIn(t *testing.T, dir string, plane vpn.ManagedDataPlane, identity func() (*ipc.Identity, error)) string {
	t.Helper()
	opts := serviceTestOptions(t)
	opts.uid = uint32(os.Getuid())
	opts.socket = filepath.Join(dir, process.WireGuardProcess+".sock")
	deps := newWireGuardRun(true).deps()
	deps.vpnDataPlanes = (&vpnPlaneFactory{planes: []vpn.ManagedDataPlane{plane}}).build
	deps.parentIdentity = identity
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveProcess(ctx, process.WireGuardProcess, opts, deps, testLogger()) }()
	t.Cleanup(func() {
		cancel()
		assert.NoError(t, <-done)
	})
	require.Eventually(t, func() bool {
		served, err := socketServed(ctx, opts.socket)
		return err == nil && served
	}, 5*time.Second, 10*time.Millisecond, "the wireguard process must serve")
	return opts.socket
}

func TestCleanup_WireguardDeletesTheHub(t *testing.T) {
	run := newCleanupRun()
	run.hub = true
	dir := shortSocketDir(t)

	require.NoError(t, run.clean(t, process.WireGuardProcess, dir))
	assert.False(t, run.hub, "the hub interface is gone")
	require.Len(t, run.hardened, 1)
	assert.Equal(t, process.WireGuardProcess, run.hardened[0].Name, "the step takes the process's own class")
	require.NoError(t, run.clean(t, process.WireGuardProcess, dir), "a second run finds nothing and succeeds")

	run.hubErr = errCleanupTest
	assert.ErrorIs(t, run.clean(t, process.WireGuardProcess, dir), errCleanupTest)
}

func TestCleanup_VPNRemovesAdmittedPeers(t *testing.T) {
	plane := &removalPlane{}
	dir := shortSocketDir(t)
	socket := startWireGuardIn(t, dir, plane, nil)
	resp, err := installVPNPeer(t, socket)
	require.NoError(t, err)
	require.Nil(t, resp.GetRefusal())
	require.Equal(t, []vpn.LeaseID{"lease-1"}, plane.peers())

	run := newCleanupRun()
	require.NoError(t, run.clean(t, "vpn", dir))
	assert.Empty(t, plane.peers())
	assert.Equal(t, uint32(4242), run.uid, "the step runs as the service account")
	assert.Equal(t, uint32(4343), run.gid)
	require.NoError(t, run.clean(t, "vpn", dir), "a second run finds no peer and succeeds")
}

// A wireguard process that admits callers by registered identity refuses a
// caller its supervisor did not register: the peers stay, and the step says
// so for every plane.
func TestCleanup_VPNReportsARefusedWithdrawal(t *testing.T) {
	plane := &removalPlane{fakeVPNPlane{installed: []vpn.LeaseID{"lease-1"}}}
	dir := shortSocketDir(t)
	startWireGuardIn(t, dir, plane, func() (*ipc.Identity, error) { return ipc.NewIdentity(nil) })

	err := newCleanupRun().clean(t, "vpn", dir)
	var left *ErrVPNPeersLeft
	require.ErrorAs(t, err, &left)
	for _, name := range cleanupVPNPlanes {
		assert.ErrorContains(t, err, "of the "+name+" plane")
	}
	assert.Equal(t, []vpn.LeaseID{"lease-1"}, plane.peers())
}

// An answer that refuses the withdrawal is no confirmation. The plane here
// cannot remove its peers in one call, which the wireguard process answers
// with a refusal.
func TestCleanup_VPNReportsAPlaneThatRefuses(t *testing.T) {
	dir := shortSocketDir(t)
	startWireGuardIn(t, dir, &fakeVPNPlane{}, nil)

	err := newCleanupRun().clean(t, "vpn", dir)
	var refused *ErrVPNWithdrawalRefused
	require.ErrorAs(t, err, &refused)
	assert.NotEmpty(t, refused.Reason)
	assert.ErrorContains(t, err, "of the masque plane")
	assert.NotContains(t, err.Error(), "of the wireguard plane", "a plane the process does not host holds no peer")
}

// With the wireguard process down, the hub interface tells whether a peer
// can be left.
func TestCleanup_VPNWithoutTheWireguardProcess(t *testing.T) {
	run := newCleanupRun()
	dir := shortSocketDir(t)
	require.NoError(t, run.clean(t, "vpn", dir), "no hub, so no peer")

	run.hub = true
	var unattended *ErrVPNHubUnattended
	require.ErrorAs(t, run.clean(t, "vpn", dir), &unattended)
	assert.Equal(t, vpnHubInterface, unattended.Interface)

	run.hubErr = errCleanupTest
	assert.ErrorIs(t, run.clean(t, "vpn", dir), errCleanupTest, "an unknown hub is not an absent one")
}

func TestCleanup_VPNNeedsItsAccount(t *testing.T) {
	run := newCleanupRun()
	opts := cleanupOptions{serviceOptions: serviceOptions{socket: filepath.Join(shortSocketDir(t), "vpn.sock")}}
	var asRoot *ErrCleanupAsRoot
	require.ErrorAs(t, cleanupProcess(context.Background(), "vpn", opts, run.deps(), testLogger()), &asRoot)
	assert.Empty(t, run.hardened)
}

// The vpn step runs only as an account whose user and group were both given
// on the command line. A process of a kernel class drops to no account.
func TestCleanup_AccountFlags(t *testing.T) {
	for _, tc := range []struct {
		name     string
		args     []string
		refused  bool
		uid, gid uint32
	}{
		{name: "neither", refused: true},
		{name: "uid alone", args: []string{"--uid=4242"}, refused: true},
		{name: "gid alone", args: []string{"--gid=4343"}, refused: true},
		{name: "both", args: []string{"--uid=4242", "--gid=4343"}, uid: 4242, gid: 4343},
		{name: "root", args: []string{"--uid=0", "--gid=4343"}, refused: true},
		{name: "a given group 0", args: []string{"--uid=4242", "--gid=0"}, uid: 4242},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uid, gid := serviceUID, serviceGID
			t.Cleanup(func() { serviceUID, serviceGID = uid, gid })
			flags := pflag.NewFlagSet(tc.name, pflag.ContinueOnError)
			addCleanupFlags(flags)
			require.NoError(t, flags.Parse(tc.args))
			opts := cleanupFlags(flags)

			run := newCleanupRun()
			loaded := false
			deps := run.deps()
			deps.readConfig = func() error { loaded = true; return nil }
			opts.socket = filepath.Join(shortSocketDir(t), "vpn.sock")
			err := cleanupProcess(context.Background(), "vpn", opts, deps, testLogger())
			if tc.refused {
				var asRoot *ErrCleanupAsRoot
				require.ErrorAs(t, err, &asRoot)
				assert.Empty(t, run.hardened, "refused before anything is done")
				assert.False(t, loaded)
			} else {
				require.NoError(t, err)
				require.Len(t, run.hardened, 1)
				assert.Equal(t, tc.uid, run.uid)
				assert.Equal(t, tc.gid, run.gid)
			}

			opts.socket = filepath.Join(shortSocketDir(t), process.WireGuardProcess+".sock")
			require.NoError(t, cleanupProcess(context.Background(), process.WireGuardProcess, opts, deps, testLogger()))
		})
	}
}

func TestCleanup_DatapathRemovesOnlyInventoriedState(t *testing.T) {
	first := netip.MustParsePrefix("192.0.2.1/24")
	second := netip.MustParsePrefix("192.0.2.2/24")
	foreign := netip.MustParsePrefix("192.0.2.9/24")
	run := newCleanupRun()
	run.cfg.DataDir = t.TempDir()
	run.addresses.held = []netip.Prefix{first, second, foreign}
	path := fhrpInventoryPath(run.cfg.DataDir)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	inventory := fhrp.NewInventory(path)
	require.NoError(t, inventory.Record("eth0", 1, first))
	require.NoError(t, inventory.Record("eth0", 2, second))
	dir := shortSocketDir(t)

	// One address cannot be deleted: everything else goes all the same, and
	// the step fails.
	run.addresses.failing = first
	require.ErrorIs(t, run.clean(t, "datapath", dir), errCleanupTest)
	assert.Equal(t, []netip.Prefix{first, foreign}, run.addresses.held)
	assert.Equal(t, []string{ipsecInventoryPath(run.cfg.DataDir)}, run.ipsec, "the tunnel state is swept from its own inventory")

	run.addresses.failing = netip.Prefix{}
	require.NoError(t, run.clean(t, "datapath", dir))
	assert.Equal(t, []netip.Prefix{foreign}, run.addresses.held, "an address no inventory names stays")
	require.NoError(t, run.clean(t, "datapath", dir), "a second run finds nothing and succeeds")

	run.ipsecErr = errCleanupTest
	require.ErrorIs(t, run.clean(t, "datapath", dir), errCleanupTest)

	run.ipsecErr = nil
	require.NoError(t, os.WriteFile(path, []byte("{"), 0o600))
	var unreadable *fhrp.ErrInventory
	require.ErrorAs(t, run.clean(t, "datapath", dir), &unreadable, "an unreadable inventory is not an empty one")
}

func TestCleanup_RibCleansTheConfiguredProducers(t *testing.T) {
	run := newCleanupRun()
	run.cfg.DataDir = t.TempDir()
	run.cfg.Gateway.Transit = &gateway.TransitServiceConfig{Enabled: true}
	run.cfg.Gateway.BGP = &bgp.BGPConfig{GracefulRestartTime: 90}
	dir := shortSocketDir(t)

	require.NoError(t, run.clean(t, process.RIBProcess, dir))
	require.Len(t, run.routes, 1)
	assert.Equal(t, ribRecordPath(run.cfg), run.routes[0].RecordPath)
	assert.Contains(t, run.routes[0].Producers, rib.ProducerConfig{Producer: rib.BGP, RestartTime: 90 * time.Second})

	run.routesErr = &rib.ErrDeadlineToCome{Producer: rib.BGP, Left: time.Minute}
	var early *rib.ErrDeadlineToCome
	assert.ErrorAs(t, run.clean(t, process.RIBProcess, dir), &early)
}

func TestCleanup_RefusedWhileTheServiceRuns(t *testing.T) {
	for _, def := range process.Definitions() {
		if !def.HasCleanup {
			continue
		}
		t.Run(def.Name, func(t *testing.T) {
			dir := shortSocketDir(t)
			socket := filepath.Join(dir, def.Name+".sock")
			listener, err := net.Listen("unix", socket)
			require.NoError(t, err)
			listener.(*net.UnixListener).SetUnlinkOnClose(false)

			run := newCleanupRun()
			run.hub = true
			var running *ErrServiceRunning
			require.ErrorAs(t, run.clean(t, def.Name, dir), &running)
			assert.Equal(t, ErrServiceRunning{Process: def.Name, Socket: socket}, *running)
			assert.True(t, run.hub)
			assert.Empty(t, run.ipsec)
			assert.Empty(t, run.routes)

			// The socket file a killed process leaves does not hold the step.
			require.NoError(t, listener.Close())
			require.FileExists(t, socket)
			run.hub = false
			require.NoError(t, run.clean(t, def.Name, dir))
		})
	}
}

// A socket that cannot be asked leaves the answer open, and the step does
// not run.
func TestCleanup_RefusedWhenTheServiceStateIsUnknown(t *testing.T) {
	dir := shortSocketDir(t)
	blocked := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(blocked, nil, 0o600))
	run := newCleanupRun()
	run.hub = true
	var unknown *ErrServiceStateUnknown
	require.ErrorAs(t, run.clean(t, process.WireGuardProcess, blocked), &unknown)
	assert.True(t, run.hub)
}

func TestCleanup_ProcessWithoutAStepIsRefusedByName(t *testing.T) {
	for _, def := range process.Definitions() {
		if def.HasCleanup {
			continue
		}
		run := newCleanupRun()
		var none *ErrNoCleanupStep
		require.ErrorAs(t, run.clean(t, def.Name, t.TempDir()), &none)
		assert.Equal(t, def.Name, none.Process)
		assert.Empty(t, run.hardened)
	}
	var unknown *process.ErrUnknownProcess
	require.ErrorAs(t, newCleanupRun().clean(t, "nosuch", t.TempDir()), &unknown)
}

func TestCleanup_SocketFollowsTheRuntimeDirectory(t *testing.T) {
	assert.Equal(t, filepath.Join(process.DefaultRuntimeDir, "rib.sock"), cleanupSocket(&ServeConfig{}, "rib"))
	assert.Equal(t, "/run/other/rib.sock",
		cleanupSocket(&ServeConfig{Process: &process.Settings{RuntimeDir: "/run/other"}}, "rib"))
}

func TestCleanup_InterfacePresent(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vpn-hub0"), nil, 0o600))
	present, err := interfacePresent(dir, "vpn-hub0")
	require.NoError(t, err)
	assert.True(t, present)
	present, err = interfacePresent(dir, "vpn-hub1")
	require.NoError(t, err)
	assert.False(t, present)
	_, err = interfacePresent(filepath.Join(dir, "none"), "vpn-hub0")
	assert.Error(t, err)
}
