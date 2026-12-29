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
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
)

// platformSocketMode lets the socket's group connect; the server's policy
// decides what each caller may do.
const platformSocketMode = 0o660

// claimsSocket reports whether the supervisor takes the process's control
// socket over once the process serves on it. platformd acts on what the
// routing process answers, and every parser process shares its account, so
// the socket's owner is what tells platformd which process it reached
// (ipc.DialRouting).
func claimsSocket(def Definition) bool {
	return slices.Contains(def.Services, gateway.ServiceTransit)
}

// clearClaimedSocket removes the socket an earlier child of def left at path.
// The supervisor owns it, so the unprivileged child cannot replace it itself.
func clearClaimedSocket(def Definition, path string) error {
	if !claimsSocket(def) {
		return nil
	}
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil && info.Mode()&os.ModeSocket != 0 {
		err = os.Remove(path)
	}
	if err != nil {
		return &ErrSocketClaim{Process: def.Name, Path: path, Op: "remove stale", Cause: err}
	}
	return nil
}

// claimLaunched takes over the socket of a child that has answered, where
// claimsSocket says so.
func (s *Supervisor) claimLaunched(proc *supervised) error {
	if !claimsSocket(proc.def) {
		return nil
	}
	s.mu.Lock()
	child := proc.child
	s.mu.Unlock()
	if child == nil {
		return &ErrSocketClaim{Process: proc.def.Name, Path: proc.socket, Op: "verify", Cause: os.ErrProcessDone}
	}
	if err := s.claimSocket(proc.socket, child.PID()); err != nil {
		return &ErrSocketClaim{Process: proc.def.Name, Path: proc.socket, Op: "take over", Cause: err}
	}
	return nil
}

// claimSocket makes this process the owner of the socket at path, once the
// kernel says that process pid listens on it. The file is held open from the
// check to the change, so the socket changed is the one checked: another
// process that bound the name keeps its own ownership and is refused by
// ipc.DialRouting. Group and mode stay as they are.
func claimSocket(path string, pid int) (err error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer func() { err = errors.Join(err, unix.Close(fd)) }()

	conn, err := net.Dial("unix", "/proc/self/fd/"+strconv.Itoa(fd))
	if err != nil {
		return err
	}
	creds, err := peercred.ExtractUnixCredentials(conn)
	if err := errors.Join(err, conn.Close()); err != nil {
		return err
	}
	if int(creds.PID) != pid {
		return &ErrSocketNotChild{PID: int(creds.PID), Child: pid}
	}
	return unix.Fchownat(fd, "", os.Geteuid(), -1, unix.AT_EMPTY_PATH)
}

// routingProcess returns the identity of the routing process that runs now,
// or the zero value when none does.
func (s *Supervisor) routingProcess() peercred.PidfdIdentity {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, proc := range s.processes {
		if !claimsSocket(proc.def) || proc.child == nil {
			continue
		}
		if child, ok := proc.child.(identifiedChild); ok {
			return child.Identity()
		}
	}
	return peercred.PidfdIdentity{}
}

// ServeConfiguration answers platformd on ipc.SupervisorSocket: BGPStatus
// from bgp, the supervisor's own gateway, and RoutingProcess with the routing
// process that runs now. That gateway runs no speaker: its refusal says
// whether the gateway has a bgp: section, whichever children run. The
// supervisor's own account and platformUIDs may ask those two, and no caller
// may ask anything else. The path the socket is bound to identifies the
// gateway, so a runtime directory that is not absolute is refused
// (Settings.Config makes it so). The returned function stops serving.
func (s *Supervisor) ServeConfiguration(bgp ipc.BGP, platformUIDs []uint32) (func(), error) {
	if !filepath.IsAbs(s.cfg.RuntimeDir) {
		return nil, &ErrSocketDir{Path: s.cfg.RuntimeDir, Op: "use", Cause: errNotAbsolute}
	}
	if err := s.ensureRuntimeDir(); err != nil {
		return nil, err
	}
	server := ipc.NewConfigurationServer(bgp, s.routingProcess, ipc.Policy{
		ControlUIDs:  []uint32{uint32(os.Getuid())},
		PlatformUIDs: platformUIDs,
	})
	if err := server.Listen(filepath.Join(s.cfg.RuntimeDir, ipc.SupervisorSocket), platformSocketMode, s.cfg.SocketGID); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := server.Serve(); err != nil {
			s.cfg.Logger.Error("gatewayd supervisor: serving the configuration socket", slog.Any("error", err))
		}
	}()
	return func() {
		server.Stop()
		<-done
	}, nil
}
