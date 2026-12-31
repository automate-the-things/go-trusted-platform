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
	"cmp"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/fhrp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/process"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

// cleanupTimeout bounds each connection and each call of a clean-up step.
const cleanupTimeout = 5 * time.Second

// netClassDir lists the network interfaces of this network namespace. The
// vpn step looks the hub up here: its class opens no netlink socket.
const netClassDir = "/sys/class/net"

// cleanupVPNPlanes are the VPN planes the wireguard process may host for the
// vpn process. A plane it does not host holds no peer and confirms at once.
var cleanupVPNPlanes = []string{"wireguard", "masque"}

var serviceCleanupCmd = &cobra.Command{
	Use:   "cleanup <process>",
	Short: "Remove what a stopped process left in the kernel",
	Long: `Removes what one stopped process left in the kernel, with the privileges
of that process's class. It refuses while the process runs, and is safe to run
again.

  datapath   the virtual addresses and the tunnel state its inventories record
  rib        the routes and rules past their deadline; fails while a deadline
             is still to come
  wireguard  the VPN hub interface
  vpn        every VPN peer it admitted

Every other process is refused: it leaves nothing in the kernel, or, for
hostfw, what it leaves must stay.`,
	Args: cobra.ExactArgs(1),
	RunE: runCleanup,
}

func init() {
	addCleanupFlags(serviceCleanupCmd.Flags())
	serviceCmd.AddCommand(serviceCleanupCmd)
}

func addCleanupFlags(flags *pflag.FlagSet) {
	flags.StringVar(&serviceIPCSocket, "ipc-socket", "", "control socket of the process (default <process>.sock in the runtime directory)")
	flags.Uint32Var(&serviceUID, "uid", 0, "uid an unprivileged process drops to")
	flags.Uint32Var(&serviceGID, "gid", 0, "gid an unprivileged process drops to")
}

// cleanupDeps are the parts of a clean-up step that touch the operating
// system or the configuration, so the step is a unit test.
type cleanupDeps struct {
	enterHardened func(def process.Definition, uid, gid uint32) error
	readConfig    func() error
	loadConfig    func() (*ServeConfig, error)
	// removeHub deletes the WireGuard hub interface; one that is gone is no
	// error.
	removeHub func(logger *slog.Logger) error
	// hubPresent reports whether the WireGuard hub interface exists.
	hubPresent func() (bool, error)
	// addresses deletes the virtual addresses.
	addresses func() fhrp.Programmer
	// sweepIPsec removes the ESP state the inventory at a path records.
	sweepIPsec ipsecSweep
	// cleanRoutes removes the routes and rules past their deadline.
	cleanRoutes func(cfg rib.Config) error
}

func runCleanup(cmd *cobra.Command, args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	deps := cleanupDeps{
		enterHardened: process.EnterHardened,
		readConfig:    viper.ReadInConfig,
		loadConfig:    func() (*ServeConfig, error) { return LoadServeConfig(viper.GetViper()) },
		removeHub:     removeStaleVPNHub,
		hubPresent:    func() (bool, error) { return interfacePresent(netClassDir, vpnHubInterface) },
		addresses:     func() fhrp.Programmer { return fhrp.NewNetlinkProgrammer() },
		sweepIPsec:    netlinkIPsecSweep,
		cleanRoutes:   rib.Cleanup,
	}
	return cleanupProcess(ctx, args[0], cleanupFlags(cmd.Flags()), deps, buildServeLogger())
}

// cleanupOptions are the service cleanup flags.
type cleanupOptions struct {
	serviceOptions
	// gidGiven tells a given group 0 from a group not given.
	gidGiven bool
}

// cleanupFlags reads the options off the parsed flags of service cleanup.
func cleanupFlags(flags *pflag.FlagSet) cleanupOptions {
	return cleanupOptions{
		serviceOptions: serviceOptions{socket: serviceIPCSocket, uid: serviceUID, gid: serviceGID},
		gidGiven:       flags.Changed("gid"),
	}
}

// cleanupProcess runs the clean-up step of one process: it drops to the
// process's class, reads the configuration, refuses while the process
// answers on its control socket, and removes what the process left.
func cleanupProcess(ctx context.Context, name string, opts cleanupOptions, deps cleanupDeps, logger *slog.Logger) error {
	def, err := process.DefinitionByName(name)
	if err != nil {
		return err
	}
	if !def.HasCleanup {
		return &ErrNoCleanupStep{Process: def.Name}
	}
	// Without --gid the step would run in group 0.
	if def.Unprivileged && (opts.uid == 0 || !opts.gidGiven) {
		return &ErrCleanupAsRoot{Process: def.Name}
	}
	if err := deps.enterHardened(def, opts.uid, opts.gid); err != nil {
		return err
	}
	if err := deps.readConfig(); err != nil {
		return &ErrServiceConfigUnreadable{Process: def.Name, Cause: err}
	}
	cfg, err := deps.loadConfig()
	if err != nil {
		return err
	}
	socket := cmp.Or(opts.socket, cleanupSocket(cfg, def.Name))
	// The lock tells that the process has ended, also one that has not bound
	// its socket or serves none, and keeps a new one from starting meanwhile.
	lock, err := lockCleanup(def, socket)
	if err != nil {
		return err
	}
	defer lock.release()
	running, err := socketServed(ctx, socket)
	if err != nil {
		return &ErrServiceStateUnknown{Process: def.Name, Socket: socket, Cause: err}
	}
	if running {
		return &ErrServiceRunning{Process: def.Name, Socket: socket}
	}
	switch def.Name {
	case "datapath":
		return cleanupDatapath(cfg, deps, logger)
	case process.RIBProcess:
		return cleanupRIB(cfg, deps, logger)
	case process.WireGuardProcess:
		return deps.removeHub(logger)
	case "vpn":
		// The wireguard process's socket is beside this one's.
		return cleanupVPN(ctx, filepath.Join(filepath.Dir(socket), process.WireGuardProcess+".sock"), deps)
	default:
		return &ErrNoCleanupStep{Process: def.Name}
	}
}

// cleanupSocket is the control socket a process serves on in the configured
// runtime directory.
// lockCleanup takes the lock of the process to clean up after. A lock that
// cannot be tried leaves open whether the process runs.
func lockCleanup(def process.Definition, socket string) (*serviceLock, error) {
	dir := filepath.Dir(socket)
	if def.Unprivileged {
		// The service account cannot create the runtime directory. Where
		// there is none no process of the gateway serves, and the vpn step
		// then changes nothing: it only looks for the hub interface.
		if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
			return &serviceLock{}, nil
		}
	} else if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, &ErrServiceStateUnknown{Process: def.Name, Socket: socket, Cause: err}
	}
	lock, err := lockService(def, socket, -1)
	var held *serviceLockedError
	if err != nil && !errors.As(err, &held) {
		return nil, &ErrServiceStateUnknown{Process: def.Name, Socket: socket, Cause: err}
	}
	return lock, err
}

func cleanupSocket(cfg *ServeConfig, name string) string {
	dir := process.DefaultRuntimeDir
	if cfg.Process != nil {
		dir = cmp.Or(cfg.Process.RuntimeDir, dir)
	}
	return filepath.Join(dir, name+".sock")
}

// socketServed reports whether a process serves on the Unix socket at path.
// The kernel answers: a process that ends, however it ends, stops serving,
// and its socket file alone refuses the connection. Any other failure leaves
// the answer open and is returned.
func socketServed(ctx context.Context, path string) (bool, error) {
	dialer := net.Dialer{Timeout: cleanupTimeout}
	conn, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
			return false, nil
		}
		return false, err
	}
	return true, conn.Close()
}

// cleanupDatapath deletes the virtual addresses and the ESP state the
// inventories record. A failure of one does not keep the other from running.
func cleanupDatapath(cfg *ServeConfig, deps cleanupDeps, logger *slog.Logger) error {
	addresses := fhrp.NewInventory(fhrpInventoryPath(cfg.DataDir)).
		Sweep(deps.addresses(), func(fhrp.InventoryEntry) bool { return false })
	return errors.Join(addresses, deps.sweepIPsec(logger, ipsecInventoryPath(cfg.DataDir)))
}

// cleanupRIB deletes the routes and rules past their deadline, for the
// producers the configuration enables.
func cleanupRIB(cfg *ServeConfig, deps cleanupDeps, logger *slog.Logger) error {
	routes := rib.Config{RecordPath: ribRecordPath(cfg), Logger: logger}
	for _, service := range enabledServices(cfg) {
		p, ok := gateway.RouteProducer(service)
		if !ok {
			continue
		}
		producer := rib.ProducerConfig{Producer: p}
		if p == rib.BGP && cfg.Gateway.BGP != nil {
			producer.RestartTime = time.Duration(cfg.Gateway.BGP.GracefulRestartTime) * time.Second
		}
		routes.Producers = append(routes.Producers, producer)
	}
	return deps.cleanRoutes(routes)
}

// cleanupVPN has the wireguard process, at socket, withdraw every peer of
// every plane. When that process is down no one can withdraw a peer, but
// every kernel peer is on the hub interface: without the interface there is
// none, and with it the step fails until the wireguard process is back or
// has been cleaned up.
func cleanupVPN(ctx context.Context, socket string, deps cleanupDeps) error {
	served, err := socketServed(ctx, socket)
	if err != nil {
		return &ErrServiceStateUnknown{Process: process.WireGuardProcess, Socket: socket, Cause: err}
	}
	if !served {
		present, err := deps.hubPresent()
		if err != nil {
			return &ErrVPNPeersLeft{Cause: err}
		}
		if present {
			return &ErrVPNPeersLeft{Cause: &ErrVPNHubUnattended{Interface: vpnHubInterface}}
		}
		return nil
	}
	client, err := ipc.Dial(socket)
	if err != nil {
		return err
	}
	var failed []error
	for _, plane := range cleanupVPNPlanes {
		if err := withdrawPlane(ctx, client, plane); err != nil {
			failed = append(failed, &ErrVPNPeersLeft{DataPlane: plane, Cause: err})
		}
	}
	return errors.Join(append(failed, client.Close())...)
}

// withdrawPlane withdraws every peer of one plane; naming no lease to keep
// keeps none.
func withdrawPlane(ctx context.Context, client *ipc.Client, plane string) error {
	ctx, cancel := context.WithTimeout(ctx, cleanupTimeout)
	defer cancel()
	resp, err := client.ReconcileVPNPeers(ctx, &ipcv1.ReconcileVPNPeersRequest{DataPlane: plane})
	if err != nil {
		return err
	}
	if refusal := resp.GetRefusal(); refusal != nil {
		return &ErrVPNWithdrawalRefused{Reason: refusal.GetReason()}
	}
	return nil
}

// interfacePresent reports whether dir, the kernel's interface list, names
// the interface. A list that cannot be read is an error.
func interfacePresent(dir, name string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if entry.Name() == name {
			return true, nil
		}
	}
	return false, nil
}
