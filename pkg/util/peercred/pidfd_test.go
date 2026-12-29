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
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// unixPair returns the server and client ends of one connection on a Unix
// socket in a temporary directory.
func unixPair(t *testing.T) (server, client net.Conn) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			accepted <- nil
			return
		}
		accepted <- c
	}()
	client, err = net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server = <-accepted
	if server == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { _ = server.Close() })
	return server, client
}

// selfPidfdIdentity is the pidfs identity of this process, or a skip when
// the kernel has no pidfs (Linux < 6.9): there the server refuses, which
// the two refusal tests below prove with a fault-injected kernel.
func selfPidfdIdentity(t *testing.T) PidfdIdentity {
	t.Helper()
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Skipf("pidfd_open: %v", err)
	}
	defer unix.Close(fd)
	id, err := PidfdIdentityOf(fd)
	var notPidfs *ErrPidfdNotOnPidfs
	if errors.As(err, &notPidfs) {
		t.Skipf("kernel without pidfs: %v", err)
	}
	if err != nil {
		t.Fatalf("PidfdIdentityOf(self): %v", err)
	}
	return id
}

// TestUnixCredentials_CarriesPeerPidfdInode proves a server requiring the
// peer's pidfd (docs/gateway/supervisor.md (f), "Caller identity") hands the
// connecting process's pidfs inode beside its uid, the same identity a
// pidfd_open of that process has.
func TestUnixCredentials_CarriesPeerPidfdInode(t *testing.T) {
	want := selfPidfdIdentity(t)
	server, _ := unixPair(t)

	tc := NewUnixTransportCredentials(WithRequirePeerPidfd(true))
	conn, info, err := tc.ServerHandshake(server)
	if err != nil {
		t.Fatalf("ServerHandshake: %v", err)
	}
	creds := info.(unixAuthInfo).Credentials()
	if creds.Pidfd != want {
		t.Fatalf("Pidfd = %+v, want %+v (this process)", creds.Pidfd, want)
	}
	if creds.Pidfd.IsZero() {
		t.Fatal("Pidfd is zero")
	}
	if creds.PID != int32(os.Getpid()) || creds.UID != uint32(os.Geteuid()) {
		t.Fatalf("creds = %v, want this process's pid and uid", creds)
	}
	// The connection owns the pidfd: closing it closes both.
	pc, ok := conn.(*pidfdConn)
	if !ok {
		t.Fatalf("conn = %T, want *pidfdConn", conn)
	}
	fd := int(pc.pidfd.Fd())
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("pidfd still open after Close: %v", err)
	}

	// Without the option nothing changes: no pidfd, the raw connection.
	server2, _ := unixPair(t)
	conn2, info2, err := NewUnixTransportCredentials().ServerHandshake(server2)
	if err != nil {
		t.Fatalf("ServerHandshake without the option: %v", err)
	}
	if conn2 != server2 || !info2.(unixAuthInfo).Credentials().Pidfd.IsZero() {
		t.Fatal("a server not requiring the pidfd read it")
	}
}

// TestServerHandshake_RefusesWithoutPeerPidfd proves a kernel without
// SO_PEERPIDFD (Linux < 6.5) fails closed: the connection is refused, even
// on a transport that does not otherwise require credentials.
func TestServerHandshake_RefusesWithoutPeerPidfd(t *testing.T) {
	orig := getsockoptPeerPidfd
	t.Cleanup(func() { getsockoptPeerPidfd = orig })
	getsockoptPeerPidfd = func(int) (int, error) { return -1, unix.ENOPROTOOPT }

	for _, require := range []bool{false, true} {
		server, _ := unixPair(t)
		tc := NewUnixTransportCredentials(WithRequireCredentials(require), WithRequirePeerPidfd(true))
		conn, info, err := tc.ServerHandshake(server)
		var unavailable *ErrPeerPidfdUnavailable
		if !errors.As(err, &unavailable) || !errors.Is(err, unix.ENOPROTOOPT) {
			t.Fatalf("requireCredentials=%v: err = %v, want *ErrPeerPidfdUnavailable wrapping ENOPROTOOPT", require, err)
		}
		if conn != nil || info != nil {
			t.Fatalf("requireCredentials=%v: a refused handshake returned a connection", require)
		}
	}
	// The clone keeps the requirement.
	server, _ := unixPair(t)
	if _, _, err := NewUnixTransportCredentials(WithRequirePeerPidfd(true)).Clone().ServerHandshake(server); err == nil {
		t.Fatal("a clone dropped the pidfd requirement")
	}
}

// TestServerHandshake_RefusesPidfdNotOnPidfs proves a pidfd not on pidfs
// (Linux 6.5 to 6.8: every pidfd shares one anonymous inode, so an inode
// comparison would match any peer to any service) is refused and closed.
func TestServerHandshake_RefusesPidfdNotOnPidfs(t *testing.T) {
	origFstatfs, origGet := fstatfs, getsockoptPeerPidfd
	t.Cleanup(func() { fstatfs, getsockoptPeerPidfd = origFstatfs, origGet })
	fstatfs = func(fd int, st *unix.Statfs_t) error {
		if err := origFstatfs(fd, st); err != nil {
			return err
		}
		st.Type = unix.ANON_INODE_FS_MAGIC
		return nil
	}
	got := -1
	getsockoptPeerPidfd = func(fd int) (int, error) {
		pidfd, err := origGet(fd)
		got = pidfd
		return pidfd, err
	}

	server, _ := unixPair(t)
	conn, info, err := NewUnixTransportCredentials(WithRequirePeerPidfd(true)).ServerHandshake(server)
	if got < 0 {
		t.Skipf("kernel without SO_PEERPIDFD: %v", err)
	}
	var notPidfs *ErrPidfdNotOnPidfs
	if !errors.As(err, &notPidfs) {
		t.Fatalf("err = %v, want *ErrPidfdNotOnPidfs", err)
	}
	if notPidfs.FSType != unix.ANON_INODE_FS_MAGIC {
		t.Fatalf("FSType = %#x, want %#x", notPidfs.FSType, unix.ANON_INODE_FS_MAGIC)
	}
	if conn != nil || info != nil {
		t.Fatal("a refused handshake returned a connection")
	}
	if _, err := unix.FcntlInt(uintptr(got), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("the refused pidfd was left open: %v", err)
	}
}
