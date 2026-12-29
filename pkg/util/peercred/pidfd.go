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

//go:build linux

package peercred

import (
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// PidfdIdentity names one process for its whole life: the pidfs inode
// (Linux 6.9) every pidfd for that process shares and no other process has
// during the boot. Unlike a pid, it never names a later holder of the
// process's number (docs/gateway/supervisor.md (f), "Caller identity").
// The zero value names no process.
type PidfdIdentity struct {
	Dev uint64 // st_dev of the pidfd
	Ino uint64 // st_ino of the pidfd
}

// IsZero reports whether p names no process.
func (p PidfdIdentity) IsZero() bool { return p == PidfdIdentity{} }

// ErrPeerPidfdUnavailable is returned when the kernel gives no pidfd for a
// socket's peer (SO_PEERPIDFD, Linux 6.5). A server requiring the pidfd
// refuses the connection.
type ErrPeerPidfdUnavailable struct {
	Err error
}

func (e *ErrPeerPidfdUnavailable) Error() string {
	return fmt.Sprintf("peer pidfd unavailable (SO_PEERPIDFD needs Linux 6.5, pidfs 6.9): %v", e.Err)
}

func (e *ErrPeerPidfdUnavailable) Unwrap() error { return e.Err }

// ErrPidfdNotOnPidfs is returned when a pidfd is not on pidfs (Linux 6.5 to
// 6.8): every such pidfd shares one anonymous inode, so its inode names no
// process and the pidfd is refused.
type ErrPidfdNotOnPidfs struct {
	FSType int64
}

func (e *ErrPidfdNotOnPidfs) Error() string {
	return fmt.Sprintf("pidfd is not on pidfs (f_type %#x, want %#x): Linux 6.9 or later is required", e.FSType, int64(unix.PID_FS_MAGIC))
}

// The kernel calls the pidfd code makes, variables so a test can fail them.
var (
	getsockoptPeerPidfd = func(fd int) (int, error) {
		return unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	}
	fstatfs = unix.Fstatfs
)

// PidfdIdentityOf returns the identity of the process the pidfd fd refers
// to. A pidfd not on pidfs is refused with ErrPidfdNotOnPidfs.
func PidfdIdentityOf(fd int) (PidfdIdentity, error) {
	var sfs unix.Statfs_t
	if err := fstatfs(fd, &sfs); err != nil {
		return PidfdIdentity{}, ErrSyscallFailed{Operation: "fstatfs", Err: err}
	}
	if int64(sfs.Type) != int64(unix.PID_FS_MAGIC) {
		return PidfdIdentity{}, &ErrPidfdNotOnPidfs{FSType: int64(sfs.Type)}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return PidfdIdentity{}, ErrSyscallFailed{Operation: "fstat", Err: err}
	}
	// st_dev is 32 bits on some architectures; the conversion widens it.
	return PidfdIdentity{Dev: uint64(st.Dev), Ino: uint64(st.Ino)}, nil
}

// ReadPeerPidfd returns the pidfd of the process that connected conn, taken
// by the kernel at connect, and its identity. The caller owns the returned
// file. Any failure closes the pidfd and returns an error: the caller fails
// closed.
func ReadPeerPidfd(conn net.Conn) (*os.File, PidfdIdentity, error) {
	if conn == nil {
		return nil, PidfdIdentity{}, ErrNilConnection{}
	}
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, PidfdIdentity{}, ErrNotUnixConnection{}
	}
	rawConn, err := unixConn.SyscallConn()
	if err != nil {
		return nil, PidfdIdentity{}, ErrUnixCredentialsUnavailable{Reason: err.Error()}
	}
	pidfd := -1
	var getErr error
	if err := rawConn.Control(func(fd uintptr) {
		pidfd, getErr = getsockoptPeerPidfd(int(fd))
	}); err != nil {
		return nil, PidfdIdentity{}, ErrUnixCredentialsUnavailable{Reason: err.Error()}
	}
	if getErr != nil {
		return nil, PidfdIdentity{}, &ErrPeerPidfdUnavailable{Err: getErr}
	}
	if pidfd < 0 {
		return nil, PidfdIdentity{}, &ErrPeerPidfdUnavailable{Err: errors.New("the kernel returned no pidfd")}
	}
	id, err := PidfdIdentityOf(pidfd)
	if err != nil {
		_ = unix.Close(pidfd)
		return nil, PidfdIdentity{}, err
	}
	return os.NewFile(uintptr(pidfd), "pidfd"), id, nil
}

// pidfdConn is a server connection that owns its peer's pidfd: closing it
// closes both, so the pidfd lives exactly as long as the connection.
type pidfdConn struct {
	net.Conn
	pidfd *os.File
}

// Close closes the connection and the peer's pidfd.
func (c *pidfdConn) Close() error {
	return errors.Join(c.Conn.Close(), c.pidfd.Close())
}

// PeerPidfd returns the peer's pidfd a server connection from a handshake
// requiring it (WithRequirePeerPidfd) owns, or nil for any other
// connection. The connection keeps ownership: the caller must not close it,
// and it is closed when the connection is.
func PeerPidfd(conn net.Conn) *os.File {
	if pc, ok := conn.(*pidfdConn); ok {
		return pc.pidfd
	}
	return nil
}

// WithRequirePeerPidfd makes the server handshake read the peer's pidfd and
// carry its identity in UnixCredentials.Pidfd. A connection whose pidfd the
// kernel does not give, or whose pidfd is not on pidfs, is refused whether or
// not credentials are otherwise required (fail closed). The returned
// connection owns the pidfd. The gateway's process IPC sets it; platformd's
// own Unix transport does not.
func WithRequirePeerPidfd(require bool) UnixTransportOption {
	return func(c *unixTransportCredentials) {
		c.requirePeerPidfd.Store(require)
	}
}

// serverHandshakeWithPidfd is the server handshake of a transport that
// requires the peer's pidfd.
func serverHandshakeWithPidfd(rawConn net.Conn) (net.Conn, unixAuthInfo, error) {
	creds, err := ExtractUnixCredentials(rawConn)
	if err != nil {
		return nil, unixAuthInfo{}, err
	}
	pidfd, id, err := ReadPeerPidfd(rawConn)
	if err != nil {
		return nil, unixAuthInfo{}, err
	}
	creds.Pidfd = id
	return &pidfdConn{Conn: rawConn, pidfd: pidfd}, unixAuthInfo{creds: creds}, nil
}
