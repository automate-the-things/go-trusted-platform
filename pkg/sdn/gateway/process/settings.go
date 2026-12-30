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

package process

import (
	"log/slog"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
)

// DefaultRuntimeDir holds the per-process control sockets.
const DefaultRuntimeDir = "/run/gatewayd"

// DefaultCgroupParent is the cgroup v2 directory the per-process leaves live
// under. It is relative to the cgroup root.
const DefaultCgroupParent = "gatewayd"

// DefaultServiceUser is the account the unprivileged parser processes run
// as. It is created by the package install, not by gatewayd.
const DefaultServiceUser = "gatewayd"

// DefaultWatchdogInterval is the watchdog interval of a `process:` section
// that sets none: 0, off. The watchdog is opt-in, so an existing deployment
// gains no watchdog restarts until its operator sets an interval.
const DefaultWatchdogInterval time.Duration = 0

// Settings is the `process:` configuration section: whether gatewayd
// supervises its services in separate processes, and the knobs an operator
// may turn. The privilege classes themselves are not configuration — they
// are the class table in this package, so a deployment cannot quietly widen
// what a parser process may do.
type Settings struct {
	// Enabled turns on the supervised process model. Off means the daemon
	// runs every service in one process, as it did before #557.
	Enabled bool `yaml:"enabled" json:"enabled" mapstructure:"enabled"`
	// RuntimeDir holds the per-process control sockets. A relative path is
	// taken from the supervisor's working directory.
	RuntimeDir string `yaml:"runtime-dir" json:"runtime_dir" mapstructure:"runtime-dir"`
	// User and Group are the account the parser classes drop to.
	User  string `yaml:"user" json:"user" mapstructure:"user"`
	Group string `yaml:"group" json:"group" mapstructure:"group"`
	// CgroupRoot is the cgroup v2 mount point; empty means the standard one.
	CgroupRoot string `yaml:"cgroup-root" json:"cgroup_root" mapstructure:"cgroup-root"`
	// CgroupParent is the directory holding one leaf per process. Absent
	// means DefaultCgroupParent; set explicitly to "" to run without cgroup
	// placement — the capability separation stays, the resource limits go.
	// It is a pointer so those two cases are distinguishable: an operator
	// who writes `cgroup-parent: ""` means it.
	CgroupParent *string `yaml:"cgroup-parent" json:"cgroup_parent" mapstructure:"cgroup-parent"`
	// ReadyTimeout, StopTimeout, RestartBudget and RestartWindow override
	// the Default* constants.
	ReadyTimeout  time.Duration `yaml:"ready-timeout" json:"ready_timeout" mapstructure:"ready-timeout"`
	StopTimeout   time.Duration `yaml:"stop-timeout" json:"stop_timeout" mapstructure:"stop-timeout"`
	RestartBudget int           `yaml:"restart-budget" json:"restart_budget" mapstructure:"restart-budget"`
	RestartWindow time.Duration `yaml:"restart-window" json:"restart_window" mapstructure:"restart-window"`
	// WatchdogInterval is how often each child must send WATCHDOG=1 once it
	// is ready. Absent means DefaultWatchdogInterval, 0, which like an
	// explicit 0 leaves the watchdog off; a negative interval is refused. A pointer, like
	// CgroupParent, so absent and 0 are distinguishable.
	WatchdogInterval *time.Duration `yaml:"watchdog-interval" json:"watchdog_interval" mapstructure:"watchdog-interval"`
	// PlatformUIDs are the platformd accounts admitted to gatewayd's live
	// calls: load balancer, NAT64 and perf on the datapath child (#660), BGP
	// on the routing child, and on supervisor.sock the BGP calls whose answer
	// says whether the gateway has a bgp: section. A root platformd needs no
	// entry: root is a control uid already.
	PlatformUIDs []uint32 `yaml:"platform-uids" json:"platform_uids" mapstructure:"platform-uids"`
}

// ErrUserUnknown reports a configured service account that does not exist on
// the host. The supervisor refuses rather than running a parser as root.
type ErrUserUnknown struct {
	Name  string
	Cause error
}

func (e *ErrUserUnknown) Error() string {
	return "gatewayd supervisor: service account " + strconv.Quote(e.Name) + " does not exist: " + e.Cause.Error()
}

func (e *ErrUserUnknown) Unwrap() error { return e.Cause }

// Config builds the supervisor configuration from the settings, resolving
// the service account and filling defaults. inherited is the part of the
// supervisor's command line every child is started with.
func (s Settings) Config(inherited Inherited, logger *slog.Logger) (Config, error) {
	runtimeDir := s.RuntimeDir
	if runtimeDir == "" {
		runtimeDir = DefaultRuntimeDir
	}
	runtimeDir, err := settleRuntimeDir(runtimeDir)
	if err != nil {
		return Config{}, err
	}
	account := s.User
	if account == "" {
		account = DefaultServiceUser
	}
	uid, gid, err := lookupAccount(account, s.Group)
	if err != nil {
		return Config{}, err
	}
	cgroupParent := DefaultCgroupParent
	if s.CgroupParent != nil {
		cgroupParent = *s.CgroupParent
	}
	watchdog := DefaultWatchdogInterval
	if s.WatchdogInterval != nil {
		watchdog = *s.WatchdogInterval
	}
	if err := checkWatchdogInterval(watchdog); err != nil {
		return Config{}, err
	}
	return Config{
		RuntimeDir: runtimeDir,
		Inherited:  inherited,
		UID:        uid,
		GID:        gid,
		// The control sockets are group-owned by the service account so an
		// unprivileged parser can reach the datapath process's socket.
		SocketGID:     int(gid),
		Cgroups:       &CgroupManager{Root: s.CgroupRoot, Parent: cgroupParent},
		ReadyTimeout:  s.ReadyTimeout,
		StopTimeout:   s.StopTimeout,
		RestartBudget: s.RestartBudget,
		RestartWindow: s.RestartWindow,
		// Applied by the supervisor to each process it launches.
		WatchdogInterval: watchdog,
		Logger:           logger,
	}, nil
}

// settleRuntimeDir returns dir as the absolute, clean path every socket is
// bound under, a relative one taken from the working directory. The name the
// supervisor's socket is bound to identifies the gateway
// (ipc.DialSupervised), and two gateways may be given the same relative name.
// A directory too long to hold the socket of every process is refused.
func settleRuntimeDir(dir string) (string, error) {
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return "", &ErrSocketDir{Path: dir, Op: "resolve", Cause: err}
	}
	sockets := []string{ipc.SupervisorSocket}
	for _, def := range definitions {
		sockets = append(sockets, def.Name+".sock", def.Name+".notify")
	}
	for _, name := range sockets {
		if err := ipc.CheckSocketPath(filepath.Join(absolute, name)); err != nil {
			return "", err
		}
	}
	return absolute, nil
}

// lookupAccount resolves the service account's uid and gid. An explicit
// group overrides the account's primary group.
func lookupAccount(account, group string) (uint32, uint32, error) {
	found, err := user.Lookup(account)
	if err != nil {
		return 0, 0, &ErrUserUnknown{Name: account, Cause: err}
	}
	uid, err := strconv.ParseUint(found.Uid, 10, 32)
	if err != nil {
		return 0, 0, &ErrUserUnknown{Name: account, Cause: err}
	}
	gidText := found.Gid
	if group != "" {
		foundGroup, err := user.LookupGroup(group)
		if err != nil {
			return 0, 0, &ErrUserUnknown{Name: group, Cause: err}
		}
		gidText = foundGroup.Gid
	}
	gid, err := strconv.ParseUint(gidText, 10, 32)
	if err != nil {
		return 0, 0, &ErrUserUnknown{Name: account, Cause: err}
	}
	return uint32(uid), uint32(gid), nil
}
