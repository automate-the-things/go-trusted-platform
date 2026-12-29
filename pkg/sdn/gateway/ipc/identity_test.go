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
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
)

// identityHelperEnv makes the test binary the connecting process of
// TestPolicy_ConnectionClosedWhenServiceExits: it connects to the socket the
// variable names, hands the connection to its parent over fd 3, and exits
// when the parent writes to fd 3.
const identityHelperEnv = "GATEWAY_IPC_IDENTITY_HELPER_SOCKET"

// TestIdentityHelperProcess is not a test: it is the helper process.
func TestIdentityHelperProcess(t *testing.T) {
	path := os.Getenv(identityHelperEnv)
	if path == "" {
		t.Skip("helper process only")
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		os.Exit(2)
	}
	f, err := conn.(*net.UnixConn).File()
	if err != nil {
		os.Exit(3)
	}
	if err := unix.Sendmsg(3, []byte{1}, unix.UnixRights(int(f.Fd())), nil, 0); err != nil {
		os.Exit(4)
	}
	var b [1]byte
	_, _ = unix.Read(3, b[:])
	os.Exit(0)
}

// requirePidfs skips on a kernel without pidfs (Linux < 6.9), where every
// identity-mode server refuses every connection (peercred's own tests prove
// the refusal with a fault-injected kernel).
func requirePidfs(t *testing.T) {
	t.Helper()
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Skipf("pidfd_open: %v", err)
	}
	defer unix.Close(fd)
	if _, err := peercred.PidfdIdentityOf(fd); err != nil {
		t.Skipf("kernel without pidfs: %v", err)
	}
}

// pidfdOf opens a pidfd for pid and returns it with its identity.
func pidfdOf(t *testing.T, pid int) (*os.File, peercred.PidfdIdentity) {
	t.Helper()
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Fatalf("pidfd_open(%d): %v", pid, err)
	}
	id, err := peercred.PidfdIdentityOf(fd)
	if err != nil {
		_ = unix.Close(fd)
		t.Fatalf("PidfdIdentityOf(%d): %v", pid, err)
	}
	return os.NewFile(uintptr(fd), "pidfd"), id
}

// selfIdentity is a registry whose supervisor is this test process.
func selfIdentity(t *testing.T) *Identity {
	t.Helper()
	pidfd, _ := pidfdOf(t, os.Getpid())
	identity, err := NewIdentity(pidfd)
	if err != nil {
		t.Fatalf("NewIdentity(self): %v", err)
	}
	t.Cleanup(func() { _ = identity.Close() })
	return identity
}

// parentIdentity is the registry a child of this test process's parent
// builds: its supervisor is `go test`, never this process.
func parentIdentity(t *testing.T) *Identity {
	t.Helper()
	identity, err := OpenParentIdentity()
	if err != nil {
		t.Fatalf("OpenParentIdentity: %v", err)
	}
	t.Cleanup(func() { _ = identity.Close() })
	return identity
}

// requireCode fails unless err is a gRPC status with code want.
func requireCode(t *testing.T, err error, want codes.Code, what string) {
	t.Helper()
	if status.Code(err) != want {
		t.Fatalf("%s: err = %v, want %v", what, err, want)
	}
}

// supervisorOnlyMethods are the methods the table admits to the supervisor
// alone (docs/gateway/supervisor.md (f), "Caller identity").
var supervisorOnlyMethods = []string{
	ipcv1.ProcessControlService_Status_FullMethodName,
	ipcv1.ProcessControlService_Snapshot_FullMethodName,
	ipcv1.ProcessControlService_SetPeers_FullMethodName,
	ipcv1.DatapathService_ApplyDesired_FullMethodName,
	ipcv1.RouteService_ListRoutes_FullMethodName,
}

// TestPolicy_RootChildRefusedSupervisorOnlyMethod proves a server admits the
// supervisor by the process it is, not by its uid: a process with the
// control uid (root in production) that is not the server's parent is
// refused every supervisor-only method, and the same process is admitted
// once it is the parent the registry names.
func TestPolicy_RootChildRefusedSupervisorOnlyMethod(t *testing.T) {
	requirePidfs(t)
	uid := uint32(os.Getuid())
	running := &fakeNode{state: gateway.GatewayStateRunning}

	// This process holds the control uid but is a sibling of the server's
	// supervisor, not the supervisor.
	_, sibling := serve(t, running, Policy{ControlUIDs: []uint32{uid}, Identity: parentIdentity(t)})
	ctx := testContext(t)
	_, err := sibling.Status(ctx)
	requireCode(t, err, codes.PermissionDenied, "Status from a control-uid process that is not the parent")
	_, err = sibling.Snapshot(ctx)
	requireCode(t, err, codes.PermissionDenied, "Snapshot from a control-uid process that is not the parent")
	err = sibling.SetPeers(ctx, map[string]peercred.PidfdIdentity{"vpn": {Dev: 1, Ino: 2}})
	requireCode(t, err, codes.PermissionDenied, "SetPeers from a control-uid process that is not the parent")

	// The table, uid aside: a caller bound to none is refused each
	// supervisor-only method whatever its uid.
	p := Policy{ControlUIDs: []uint32{0, uid}, VPNPlane: true, VPNPeers: []string{"vpn"}, Identity: parentIdentity(t)}
	for _, method := range supervisorOnlyMethods {
		var denied *ErrPeerDenied
		if err := p.admitCaller(method, creds(0), Caller{}); !errors.As(err, &denied) {
			t.Fatalf("admitCaller(%s, uid 0, unbound) = %v, want *ErrPeerDenied", method, err)
		}
		if err := p.admitCaller(method, creds(0), Caller{Supervisor: true}); err != nil {
			t.Fatalf("admitCaller(%s, supervisor) = %v, want admitted", method, err)
		}
	}

	// The same process, as the parent the registry names, is admitted.
	server, supervisor := serve(t, running, Policy{Identity: selfIdentity(t)})
	if _, err := supervisor.Status(ctx); err != nil {
		t.Fatalf("Status from the parent: %v", err)
	}
	want := map[string]peercred.PidfdIdentity{"vpn": {Dev: 1, Ino: 2}}
	if err := supervisor.SetPeers(ctx, want); err != nil {
		t.Fatalf("SetPeers from the parent: %v", err)
	}
	got, set := server.Peers()
	if !set || len(got) != 1 || got["vpn"] != want["vpn"] {
		t.Fatalf("Peers() = %v, %v; want %v, true", got, set, want)
	}
}

// TestPolicy_NonParentNeverSupervisor proves a registered service is
// admitted to the methods its registration names and never as the
// supervisor: not to a supervisor-only method, and not to SetPeers, so it
// cannot register itself or another; that a registry takes its supervisor
// only from the parent that was there before and after pidfd_open; and that
// SetPeers refuses a malformed registration whole.
func TestPolicy_NonParentNeverSupervisor(t *testing.T) {
	requirePidfs(t)
	ctx := testContext(t)
	_, self := pidfdOf(t, os.Getpid())

	// This process is registered as `vpn` with a server whose supervisor is
	// this process's parent.
	identity := parentIdentity(t)
	if err := identity.SetPeers(map[string]peercred.PidfdIdentity{"vpn": self}); err != nil {
		t.Fatalf("SetPeers: %v", err)
	}
	_, vpn := serve(t, &fakeNode{state: gateway.GatewayStateRunning}, Policy{
		ControlUIDs: []uint32{uint32(os.Getuid())}, VPNPlane: true, VPNPeers: []string{"vpn"}, Identity: identity,
	})
	_, err := vpn.Status(ctx)
	requireCode(t, err, codes.PermissionDenied, "Status from a registered service")
	err = vpn.SetPeers(ctx, map[string]peercred.PidfdIdentity{"vpn": self, "supervisor": self})
	requireCode(t, err, codes.PermissionDenied, "SetPeers from a registered service")
	if got, _ := identity.Peers(); len(got) != 1 || got["vpn"] != self {
		t.Fatalf("a refused SetPeers changed the registry: %v", got)
	}

	// The table: the registered `vpn` reaches the VPN plane on the
	// wireguard socket and nothing supervisor-only; another service, or
	// another socket, reaches neither.
	p := Policy{ControlUIDs: []uint32{0}, VPNPlane: true, VPNPeers: []string{"vpn"}, Identity: identity}
	vpnCaller := Caller{Peer: "vpn"}
	for _, method := range supervisorOnlyMethods {
		if err := p.admitCaller(method, creds(0), vpnCaller); err == nil {
			t.Fatalf("admitCaller(%s, vpn) admitted a registered service as the supervisor", method)
		}
	}
	for _, method := range []string{
		ipcv1.VPNPlaneService_InstallVPNPeer_FullMethodName,
		ipcv1.VPNPlaneService_RemoveVPNPeer_FullMethodName,
		ipcv1.VPNPlaneService_ReconcileVPNPeers_FullMethodName,
		ipcv1.VPNPlaneService_RenewVPNPeer_FullMethodName,
	} {
		if err := p.admitCaller(method, creds(0), vpnCaller); err != nil {
			t.Fatalf("admitCaller(%s, vpn) = %v, want admitted", method, err)
		}
		if err := p.admitCaller(method, creds(0), Caller{Peer: "tunnels"}); err == nil {
			t.Fatalf("admitCaller(%s, tunnels) admitted a service the socket does not name", method)
		}
		if err := p.admitCaller(method, creds(0), Caller{}); err == nil {
			t.Fatalf("admitCaller(%s, unbound uid 0) admitted by uid", method)
		}
		other := p
		other.VPNPlane = false
		if err := other.admitCaller(method, creds(0), vpnCaller); err == nil {
			t.Fatalf("admitCaller(%s, vpn) admitted off the wireguard socket", method)
		}
	}

	// The supervisor is the parent seen on both sides of pidfd_open.
	if parent := parentIdentity(t); parent.Supervisor() == self || parent.Supervisor().IsZero() {
		t.Fatalf("OpenParentIdentity named %+v, want this process's parent", parent.Supervisor())
	}
	orig := getppid
	t.Cleanup(func() { getppid = orig })
	calls := 0
	getppid = func() int {
		calls++
		if calls == 1 {
			return os.Getppid()
		}
		return 1
	}
	_, err = OpenParentIdentity()
	var changed *ErrParentChanged
	if !errors.As(err, &changed) {
		t.Fatalf("OpenParentIdentity with the parent changing = %v, want *ErrParentChanged", err)
	}
	getppid = orig

	// A malformed registration is refused whole.
	server := NewServer(&fakeNode{}, Policy{Identity: selfIdentity(t)})
	for name, peers := range map[string][]*ipcv1.Peer{
		"empty name":         {{Name: "", Dev: 1, Ino: 2}},
		"zero identity":      {{Name: "vpn"}},
		"duplicate name":     {{Name: "vpn", Dev: 1, Ino: 2}, {Name: "vpn", Dev: 1, Ino: 3}},
		"duplicate identity": {{Name: "vpn", Dev: 1, Ino: 2}, {Name: "bgp", Dev: 1, Ino: 2}},
	} {
		_, err := server.SetPeers(ctx, &ipcv1.SetPeersRequest{Peers: peers})
		requireCode(t, err, codes.InvalidArgument, name)
	}
	if got, set := server.Peers(); set || len(got) != 0 {
		t.Fatalf("a refused SetPeers registered %v", got)
	}
}

// startConnector runs the helper process: it connects to path and hands
// this process the connection. It returns the received connection, the
// helper's pidfd identity and a function that lets the helper exit and
// reaps it.
func startConnector(t *testing.T, path string) (net.Conn, peercred.PidfdIdentity, func()) {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	mine := os.NewFile(uintptr(pair[0]), "connector-parent")
	theirs := os.NewFile(uintptr(pair[1]), "connector-child")
	t.Cleanup(func() { _ = mine.Close() })

	cmd := exec.Command(os.Args[0], "-test.run", "^TestIdentityHelperProcess$")
	cmd.Env = append(os.Environ(), identityHelperEnv+"="+path)
	cmd.ExtraFiles = []*os.File{theirs}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = theirs.Close()
	reaped := false
	release := func() {
		if reaped {
			return
		}
		reaped = true
		_, _ = mine.Write([]byte{1})
		_ = cmd.Wait()
	}
	t.Cleanup(release)

	pidfd, id := pidfdOf(t, cmd.Process.Pid)
	_ = pidfd.Close()

	buf := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := unix.Recvmsg(int(mine.Fd()), buf, oob, 0)
	if err != nil {
		t.Fatalf("receive the connector's connection: %v", err)
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) != 1 {
		t.Fatalf("connector control message: %v (%d)", err, len(msgs))
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		t.Fatalf("connector rights: %v (%d)", err, len(fds))
	}
	f := os.NewFile(uintptr(fds[0]), "connector-conn")
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, id, release
}

// listenUnix listens on a fresh Unix socket and returns its path.
func listenUnix(t *testing.T) (net.Listener, string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "gwid")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, path
}

// awaitClosed fails unless the client end of a connection reads end of
// file, the server having closed it, within a few seconds.
func awaitClosed(t *testing.T, conn net.Conn, what string) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("%s: the connection is still open (%v)", what, err)
	}
}

// TestPolicy_ConnectionClosedWhenServiceExits proves a connection is
// closed when the process that opened it exits, even while another process
// holds it (the connection was handed on), and when its registration is
// removed; and that a connection whose opener has already exited binds to
// no service, even though its inode is registered.
func TestPolicy_ConnectionClosedWhenServiceExits(t *testing.T) {
	requirePidfs(t)
	identity := parentIdentity(t)
	tc := newIdentityCredentials(identity)

	// The opener exits while this process holds its connection.
	ln, path := listenUnix(t)
	held, openerID, release := startConnector(t, path)
	if err := identity.SetPeers(map[string]peercred.PidfdIdentity{"vpn": openerID}); err != nil {
		t.Fatal(err)
	}
	raw, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	conn, info, err := tc.ServerHandshake(raw)
	if err != nil {
		t.Fatalf("ServerHandshake: %v", err)
	}
	defer conn.Close()
	if caller, ok := callerOf(info); !ok || caller != (Caller{Peer: "vpn"}) {
		t.Fatalf("callerOf = %+v, %v; want bound to vpn", caller, ok)
	}
	release()
	awaitClosed(t, held, "the opener exited")

	// The registration is removed: this process opens and keeps the
	// connection.
	_, self := pidfdOf(t, os.Getpid())
	if err := identity.SetPeers(map[string]peercred.PidfdIdentity{"vpn": self}); err != nil {
		t.Fatal(err)
	}
	client, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	raw, err = ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	conn, info, err = tc.ServerHandshake(raw)
	if err != nil {
		t.Fatalf("ServerHandshake: %v", err)
	}
	defer conn.Close()
	if caller, _ := callerOf(info); caller != (Caller{Peer: "vpn"}) {
		t.Fatalf("callerOf = %+v, want bound to vpn", caller)
	}
	if err := identity.SetPeers(map[string]peercred.PidfdIdentity{}); err != nil {
		t.Fatal(err)
	}
	awaitClosed(t, client, "the registration was removed")

	// The opener has exited before the server accepts: its inode is still
	// registered, but a pidfd for an exited process binds to none.
	held2, openerID2, release2 := startConnector(t, path)
	if err := identity.SetPeers(map[string]peercred.PidfdIdentity{"vpn": openerID2}); err != nil {
		t.Fatal(err)
	}
	release2()
	raw, err = ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	conn, info, err = tc.ServerHandshake(raw)
	if err != nil {
		// A kernel that gives no pidfd for an exited peer refuses it
		// outright, which is as closed.
		return
	}
	defer conn.Close()
	if caller, _ := callerOf(info); caller != (Caller{}) {
		t.Fatalf("callerOf = %+v for an exited opener, want bound to none", caller)
	}
	_ = held2
}
