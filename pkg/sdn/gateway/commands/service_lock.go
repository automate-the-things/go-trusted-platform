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
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/process"
)

// serviceLock is the exclusive lock a process with a clean-up step holds from
// before its first kernel change until it has ended, and the clean-up step
// holds while it works. It is a lock on an open file, so the kernel frees it
// when the holder dies, and no child the holder starts keeps it. The file
// stays when the lock is released: with a file that is removed, two processes
// could each lock their own.
type serviceLock struct {
	file *os.File
}

// serviceLockedError is returned when another process holds a service's lock.
type serviceLockedError struct {
	process string
	path    string
}

func (e *serviceLockedError) Error() string {
	return "gatewayd service " + e.process + ": another process holds " + e.path +
		": the service runs, or its clean-up does"
}

// lockService takes the lock of a process with a clean-up step, in the
// directory of its control socket. It never waits: a lock another process
// holds is a serviceLockedError. A process without a clean-up step has none to
// take.
//
// gid is the group an unprivileged process drops to, or -1 to leave the group
// the directory gives. Its clean-up runs under that account, so the group may
// open the file. Nobody but the owner opens
// the lock of a kernel process: who can open it can hold it.
func lockService(def process.Definition, socket string, gid int) (*serviceLock, error) {
	if !def.HasCleanup {
		return &serviceLock{}, nil
	}
	if socket == "" {
		return nil, &ipc.ErrSocketPath{Path: socket, Op: "lock", Cause: fs.ErrInvalid}
	}
	path := filepath.Join(filepath.Dir(socket), def.Name+".lock")
	file, err := openLockFile(path)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = file.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, &serviceLockedError{process: def.Name, path: path}
		}
		return nil, &fs.PathError{Op: "flock", Path: path, Err: err}
	}
	if def.Unprivileged {
		// Only the owner may do this. Without it the clean-up cannot open
		// the file and refuses, which is safe.
		_ = file.Chown(-1, gid)
		_ = file.Chmod(0o640)
	}
	return &serviceLock{file: file}, nil
}

// openLockFile opens the lock file at path and creates it when there is none.
// The two are separate calls because the kernel refuses O_CREAT on another
// user's file in a sticky directory (fs.protected_regular), and the runtime
// directory is one. A symbolic link is refused, and a FIFO does not block.
func openLockFile(path string) (*os.File, error) {
	const flags = os.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK
	for {
		file, err := os.OpenFile(path, flags, 0)
		if !errors.Is(err, fs.ErrNotExist) {
			return file, err
		}
		file, err = os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0o600)
		if !errors.Is(err, fs.ErrExist) {
			return file, err
		}
	}
}

// release frees the lock. The zero lock holds nothing.
func (l *serviceLock) release() {
	_ = l.file.Close()
}

// lockHostedServices takes the lock of every process whose services gatewayd
// serve hosts itself, and returns what frees them. With the supervised
// process model the children take their own.
//
// A gatewayd that may not create the lock files runs without them only when it
// lacks CAP_NET_ADMIN: it then changes nothing in the kernel that a clean-up
// could delete.
func lockHostedServices(cfg *ServeConfig, logger *slog.Logger) (func(), error) {
	var locks []*serviceLock
	release := func() {
		for _, lock := range locks {
			lock.release()
		}
	}
	if cfg.Process != nil && cfg.Process.Enabled {
		return release, nil
	}
	enabled := enabledServices(cfg)
	for _, def := range process.Definitions() {
		if !def.HasCleanup || len(def.ServicesFor(enabled)) == 0 {
			continue
		}
		socket := cleanupSocket(cfg, def.Name)
		err := os.MkdirAll(filepath.Dir(socket), 0o750)
		var lock *serviceLock
		if err == nil {
			lock, err = lockService(def, socket, -1)
		}
		if errors.Is(err, fs.ErrPermission) && !mayChangeNetwork() {
			logger.Warn("Gateway runs without the lock that keeps the clean-up step away",
				slog.String("process", def.Name), slog.Any("error", err))
			continue
		}
		if err != nil {
			release()
			return nil, err
		}
		locks = append(locks, lock)
	}
	return release, nil
}

// mayChangeNetwork reports whether this process holds CAP_NET_ADMIN. One that
// cannot tell is taken to hold it.
func mayChangeNetwork() bool {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err != nil {
		return true
	}
	return data[0].Effective&(1<<unix.CAP_NET_ADMIN) != 0
}
