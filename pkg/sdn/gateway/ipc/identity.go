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

package ipc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/credentials"

	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
)

// getppid is os.Getppid; a test replaces it to stand for a parent that
// changes while the child opens its pidfd.
var getppid = os.Getppid

// ErrParentChanged is returned when this process's parent changed while
// OpenParentIdentity opened its pidfd: the pidfd may name a process that
// did not launch this one, so no supervisor is admitted.
type ErrParentChanged struct {
	Before, After int
}

func (e *ErrParentChanged) Error() string {
	return fmt.Sprintf("gatewayd ipc: the parent changed from pid %d to %d while its pidfd was opened", e.Before, e.After)
}

// ErrParentPidfd is returned when the parent's pidfd cannot be opened.
type ErrParentPidfd struct {
	PID int
	Err error
}

func (e *ErrParentPidfd) Error() string {
	return fmt.Sprintf("gatewayd ipc: pidfd_open of the parent (pid %d): %v", e.PID, e.Err)
}

func (e *ErrParentPidfd) Unwrap() error { return e.Err }

// ErrInvalidPeers is returned when a registration is malformed; it is
// refused whole and the previous one stands.
type ErrInvalidPeers struct {
	Reason string
}

func (e *ErrInvalidPeers) Error() string {
	return "gatewayd ipc: invalid peer registration: " + e.Reason
}

// ErrCallerUnidentified is returned when an identity-mode handshake gave no
// peer pidfd; the connection is refused.
type ErrCallerUnidentified struct{}

func (ErrCallerUnidentified) Error() string {
	return "gatewayd ipc: the connection carries no peer pidfd"
}

// Caller is the registration a connection is bound to at accept: the
// supervisor, a registered service, or none (the zero value).
type Caller struct {
	// Supervisor is set when the peer is this process's parent.
	Supervisor bool
	// Peer names the registered service the peer is, when it is one.
	Peer string
}

// String names the binding for errors and logs.
func (c Caller) String() string {
	switch {
	case c.Supervisor:
		return "the supervisor"
	case c.Peer != "":
		return "service " + c.Peer
	default:
		return "no registered service"
	}
}

// Identity is a server's registered identities (docs/gateway/supervisor.md
// (f), "Caller identity"): its supervisor, the parent that launched it, and
// the services the supervisor registered with SetPeers, each named by the
// pidfs inode of its pidfd. It binds every connection at accept, keeps it
// with the connection's pidfd, and closes the connection when its
// registration is removed or replaced or the process that opened it exits.
type Identity struct {
	// parent is the supervisor's pidfd, held for this process's life so
	// its inode can never name another process; nil admits no supervisor.
	parent   *os.File
	parentID peercred.PidfdIdentity

	mu    sync.Mutex
	set   bool
	peers map[string]peercred.PidfdIdentity
	byID  map[peercred.PidfdIdentity]string
	conns map[*boundConn]struct{}
}

// NewIdentity returns a registry whose supervisor is the process parent
// refers to, taking ownership of the pidfd. A nil parent admits no
// supervisor. A pidfd not on pidfs is refused and closed.
func NewIdentity(parent *os.File) (*Identity, error) {
	i := &Identity{
		peers: map[string]peercred.PidfdIdentity{},
		byID:  map[peercred.PidfdIdentity]string{},
		conns: map[*boundConn]struct{}{},
	}
	if parent == nil {
		return i, nil
	}
	id, err := peercred.PidfdIdentityOf(int(parent.Fd()))
	if err != nil {
		_ = parent.Close()
		return nil, err
	}
	i.parent, i.parentID = parent, id
	return i, nil
}

// OpenParentIdentity returns a registry whose supervisor is this process's
// parent: getppid, pidfd_open, then getppid again, so the pidfd is for the
// parent that launched this process and not a process that took the
// number after it exited. A child calls it before it drops anything.
func OpenParentIdentity() (*Identity, error) {
	before := getppid()
	fd, err := unix.PidfdOpen(before, 0)
	if err != nil {
		return nil, &ErrParentPidfd{PID: before, Err: err}
	}
	if after := getppid(); after != before {
		_ = unix.Close(fd)
		return nil, &ErrParentChanged{Before: before, After: after}
	}
	return NewIdentity(os.NewFile(uintptr(fd), "parent-pidfd"))
}

// Supervisor is the identity admitted as the supervisor; zero when none.
func (i *Identity) Supervisor() peercred.PidfdIdentity { return i.parentID }

// Close releases the supervisor's pidfd.
func (i *Identity) Close() error {
	if i.parent == nil {
		return nil
	}
	return i.parent.Close()
}

// SetPeers replaces the registered services. A malformed registration (an
// empty name, a zero identity, two services with one identity, or the
// supervisor's identity) is refused whole. Every connection whose binding
// the change alters, one bound to a removed or replaced service and one
// bound to none that would now bind, is closed: its peer reconnects and is
// bound afresh.
func (i *Identity) SetPeers(peers map[string]peercred.PidfdIdentity) error {
	byID := make(map[peercred.PidfdIdentity]string, len(peers))
	for name, id := range peers {
		switch {
		case name == "":
			return &ErrInvalidPeers{Reason: "a peer has no name"}
		case id.IsZero():
			return &ErrInvalidPeers{Reason: "peer " + name + " has no identity"}
		case !i.parentID.IsZero() && id == i.parentID:
			return &ErrInvalidPeers{Reason: "peer " + name + " is the supervisor"}
		}
		if other, dup := byID[id]; dup {
			return &ErrInvalidPeers{Reason: "peers " + other + " and " + name + " share one identity"}
		}
		byID[id] = name
	}
	copied := make(map[string]peercred.PidfdIdentity, len(peers))
	for name, id := range peers {
		copied[name] = id
	}

	i.mu.Lock()
	i.peers, i.byID, i.set = copied, byID, true
	var stale []*boundConn
	for c := range i.conns {
		if i.matchLocked(c.id) != c.caller {
			stale = append(stale, c)
		}
	}
	i.mu.Unlock()
	for _, c := range stale {
		_ = c.Close()
	}
	return nil
}

// Peers returns a copy of the registered services and whether SetPeers has
// been called.
func (i *Identity) Peers() (map[string]peercred.PidfdIdentity, bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	out := make(map[string]peercred.PidfdIdentity, len(i.peers))
	for name, id := range i.peers {
		out[name] = id
	}
	return out, i.set
}

// matchLocked is the registration whose inode is id's, the supervisor's
// first, without the liveness check.
func (i *Identity) matchLocked(id peercred.PidfdIdentity) Caller {
	if id.IsZero() {
		return Caller{}
	}
	if !i.parentID.IsZero() && id == i.parentID {
		return Caller{Supervisor: true}
	}
	if name, ok := i.byID[id]; ok {
		return Caller{Peer: name}
	}
	return Caller{}
}

// exited reports whether the process pidfd refers to has exited: poll(2)
// with no timeout reports a pidfd readable once it has. A failed poll counts
// as exited, so the check fails closed.
func exited(pidfd int) bool {
	fds := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(fds, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err != nil || (n > 0 && fds[0].Revents != 0)
	}
}

// track binds conn, whose peer's pidfd and its identity the handshake read,
// and watches the pidfd until the connection closes. The binding is the
// registration whose inode matches, checked for liveness only after the
// match: a process that has exited does not come back, so a peer alive
// after the match was alive throughout it.
func (i *Identity) track(conn net.Conn, pidfd *os.File, id peercred.PidfdIdentity) (*boundConn, error) {
	// The watcher's own pidfd: the connection closes its pidfd when it
	// closes, and a poll must never outlive the descriptor it polls.
	watched, err := unix.FcntlInt(pidfd.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, peercred.ErrSyscallFailed{Operation: "dup pidfd", Err: err}
	}
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		_ = unix.Close(watched)
		return nil, peercred.ErrSyscallFailed{Operation: "pipe2", Err: err}
	}
	c := &boundConn{Conn: conn, identity: i, id: id, wake: os.NewFile(uintptr(pipe[1]), "bound-conn-wake"), ended: make(chan struct{})}

	i.mu.Lock()
	c.caller = i.matchLocked(id)
	if c.caller != (Caller{}) && exited(watched) {
		c.caller = Caller{}
	}
	i.conns[c] = struct{}{}
	i.mu.Unlock()

	go c.watch(watched, pipe[0])
	return c, nil
}

// forget drops a closed connection.
func (i *Identity) forget(c *boundConn) {
	i.mu.Lock()
	delete(i.conns, c)
	i.mu.Unlock()
}

// boundConn is a server connection bound to a registration at accept.
type boundConn struct {
	net.Conn
	identity *Identity
	id       peercred.PidfdIdentity
	caller   Caller

	once sync.Once
	// wake is the write end of the pipe whose read end the watcher polls
	// beside the pidfd; closing it ends the watcher.
	wake *os.File
	// ended is closed with the connection.
	ended chan struct{}
}

// Close forgets the connection, ends its watcher and closes it.
func (c *boundConn) Close() error {
	var err error
	c.once.Do(func() {
		c.identity.forget(c)
		_ = c.wake.Close()
		err = c.Conn.Close()
		close(c.ended)
	})
	return err
}

// watch closes the connection when the process that opened it exits, and
// returns when the connection is closed. It owns both descriptors.
func (c *boundConn) watch(pidfd, wake int) {
	defer unix.Close(pidfd)
	defer unix.Close(wake)
	fds := []unix.PollFd{
		{Fd: int32(pidfd), Events: unix.POLLIN},
		{Fd: int32(wake), Events: unix.POLLIN},
	}
	for {
		_, err := unix.Poll(fds, -1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err == nil && fds[1].Revents != 0 {
			return
		}
		if err != nil || fds[0].Revents != 0 {
			_ = c.Close()
			return
		}
	}
}

// boundAuthInfo is the AuthInfo of a bound connection: the peer's
// credentials, as peercred's interceptors read them, and its binding.
type boundAuthInfo struct {
	peercred.CredentialsAuthInfo
	caller Caller
	conn   *boundConn
}

// callerOf is the binding of the connection info describes; false when the
// connection was not bound (a server without registered identity).
func callerOf(info credentials.AuthInfo) (Caller, bool) {
	b, ok := info.(boundAuthInfo)
	return b.caller, ok
}

// identityCredentials is the transport of a server admitting by registered
// identity: peercred's Unix transport requiring credentials and the peer's
// pidfd, with every connection bound at accept.
type identityCredentials struct {
	credentials.TransportCredentials
	identity *Identity
}

func newIdentityCredentials(identity *Identity) credentials.TransportCredentials {
	return &identityCredentials{
		TransportCredentials: peercred.NewUnixTransportCredentials(
			peercred.WithRequireCredentials(true),
			peercred.WithRequirePeerPidfd(true),
		),
		identity: identity,
	}
}

// ServerHandshake reads the peer's credentials and pidfd, refusing a
// connection without either, and binds the connection.
func (c *identityCredentials) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := c.TransportCredentials.ServerHandshake(raw)
	if err != nil {
		return nil, nil, err
	}
	creds, ok := info.(peercred.CredentialsAuthInfo)
	pidfd := peercred.PeerPidfd(conn)
	if !ok || pidfd == nil || creds.Credentials().Pidfd.IsZero() {
		_ = conn.Close()
		return nil, nil, ErrCallerUnidentified{}
	}
	bound, err := c.identity.track(conn, pidfd, creds.Credentials().Pidfd)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return bound, boundAuthInfo{CredentialsAuthInfo: creds, caller: bound.caller, conn: bound}, nil
}

// Clone keeps the registry: a clone binds against the same registrations.
func (c *identityCredentials) Clone() credentials.TransportCredentials {
	return &identityCredentials{TransportCredentials: c.TransportCredentials.Clone(), identity: c.identity}
}
