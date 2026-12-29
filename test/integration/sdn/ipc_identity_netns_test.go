//go:build integration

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

package sdn

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
)

// TestIPCIdentity_PassedSocketAfterPidReuseRefused runs itself again in
// each of these roles, named by ipcIdentityRoleEnv. The node is process 1
// of a process-number namespace and serves the socket; the other three are
// its children.
const (
	ipcIdentityRoleEnv   = "SDN_IPC_IDENTITY_ROLE"
	ipcIdentitySocketEnv = "SDN_IPC_IDENTITY_SOCKET"

	ipcIdentityNode    = "node"
	ipcIdentityOpener  = "opener"  // connects, passes the socket on, exits
	ipcIdentityHolder  = "holder"  // calls over the socket it was passed
	ipcIdentityService = "service" // the registered service, a connection of its own

	ipcIdentityTimeout = 60 * time.Second
	// ipcIdentityReuseAttempts bounds how often the node sets the scene
	// again when a thread of a running process took the freed number first.
	ipcIdentityReuseAttempts = 5

	ipcIdentityPassedLease = "over-the-passed-socket"
	ipcIdentityOwnLease    = "over-its-own-connection"
	// ipcIdentityProven is what the node prints as its last act, so a node
	// that ran no check is never taken for one that passed.
	ipcIdentityProven = "ipc identity: every check of the node ran"
)

// errPassedSocketUsed ends the holder's channel after its one socket: it
// must never open a connection of its own.
var errPassedSocketUsed = errors.New("the passed socket is used up")

// ipcIdentityResult is what a calling process saw, written to its stdout.
type ipcIdentityResult struct {
	Code    codes.Code
	Message string
	// Closed reports that the server closed the passed socket.
	Closed bool
}

// ipcIdentityPlanes records the calls that reached the served method.
type ipcIdentityPlanes struct {
	ipc.VPNPlanes
	mu     sync.Mutex
	leases []string
}

func (p *ipcIdentityPlanes) RemoveVPNPeer(_ context.Context, req *ipcv1.RemoveVPNPeerRequest) *ipcv1.RemoveVPNPeerResponse {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.leases = append(p.leases, req.GetLeaseId())
	return &ipcv1.RemoveVPNPeerResponse{}
}

func (p *ipcIdentityPlanes) ran() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string{}, p.leases...)
}

// TestIPCIdentity_PassedSocketAfterPidReuseRefused proves that a gateway
// process's socket admits a caller by the process that opened the
// connection and not by its process number. A client connects, passes its
// socket to a second process and exits; the registered service then runs
// under the client's old number, and only then does the server accept the
// connection. The call the second process makes is refused, and the service
// is admitted over a connection of its own.
//
// The number is reused in a process-number namespace of the test's own, so
// the test requires root; it fails rather than skips without it.
func TestIPCIdentity_PassedSocketAfterPidReuseRefused(t *testing.T) {
	switch role := os.Getenv(ipcIdentityRoleEnv); role {
	case "":
	case ipcIdentityNode:
		runIPCIdentityNode(t)
		return
	default:
		if err := runIPCIdentityChild(role, os.Getenv(ipcIdentitySocketEnv)); err != nil {
			fmt.Fprintf(os.Stderr, "ipc identity %s: %v\n", role, err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*ipcIdentityTimeout)
	defer cancel()
	cmd := ipcIdentityCommand(ctx, ipcIdentityNode, "")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWPID}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "the node in its own process-number namespace (needs root):\n%s", out)
	require.Contains(t, string(out), ipcIdentityProven, "the node ended without its checks")
}

// ipcIdentityCommand is this test in the given role.
func ipcIdentityCommand(ctx context.Context, role, socket string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run", "^TestIPCIdentity_PassedSocketAfterPidReuseRefused$")
	cmd.Env = append(os.Environ(), ipcIdentityRoleEnv+"="+role, ipcIdentitySocketEnv+"="+socket)
	return cmd
}

// ipcIdentityChild is a child of the node that waits for a line on its
// stdin before it calls.
type ipcIdentityChild struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

// startIPCIdentityChild starts a child in role, with extra as its fd 3 when
// it is not nil. The child is killed when the test ends.
func startIPCIdentityChild(ctx context.Context, t *testing.T, role, socket string, extra *os.File) *ipcIdentityChild {
	t.Helper()
	cmd := ipcIdentityCommand(ctx, role, socket)
	cmd.Stderr = os.Stderr
	if extra != nil {
		cmd.ExtraFiles = []*os.File{extra}
	}
	in, err := cmd.StdinPipe()
	require.NoError(t, err)
	out, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start(), "start the %s", role)
	c := &ipcIdentityChild{cmd: cmd, in: in, out: bufio.NewReader(out)}
	t.Cleanup(c.kill)
	return c
}

func (c *ipcIdentityChild) kill() {
	_ = c.cmd.Process.Kill()
	_ = c.cmd.Wait()
}

// call lets the child make its call and returns what it saw.
func (c *ipcIdentityChild) call(t *testing.T) ipcIdentityResult {
	t.Helper()
	_, err := io.WriteString(c.in, "call\n")
	require.NoError(t, err)
	line, err := c.out.ReadBytes('\n')
	require.NoError(t, err, "the child ended without a result")
	var result ipcIdentityResult
	require.NoError(t, json.Unmarshal(line, &result), "%s", line)
	return result
}

// runIPCIdentityNode is process 1 of the namespace.
func runIPCIdentityNode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), ipcIdentityTimeout)
	defer cancel()
	require.Equal(t, 1, os.Getpid(), "the node must be process 1 of a process-number namespace of its own")

	identity, err := ipc.NewIdentity(nil)
	require.NoError(t, err)
	planes := &ipcIdentityPlanes{}
	server := ipc.NewServer(nil, ipc.Policy{VPNPlane: true, VPNPeers: []string{"vpn"}, Identity: identity})
	server.SetVPNPlanes(planes)
	// A short path: a Unix socket's is limited to 108 bytes.
	dir, err := os.MkdirTemp("/tmp", "ipcid")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s.sock")
	require.NoError(t, server.Listen(socket, 0o600, -1))

	// The connection waits in the listener's queue until the number is
	// reused: a server that looked the number up would find the service.
	holder, service, number := reuseOpenersNumber(ctx, t, socket)
	require.NoError(t, identity.SetPeers(map[string]peercred.PidfdIdentity{"vpn": pidfdIdentity(t, number)}))
	served := make(chan error, 1)
	go func() { served <- server.Serve() }()

	refused := holder.call(t)
	require.Empty(t, planes.ran(), "the method ran for the process holding the passed socket (it saw %+v)", refused)
	switch refused.Code {
	case codes.PermissionDenied:
		denied := &ipc.ErrPeerDenied{
			Method: ipcv1.VPNPlaneService_RemoveVPNPeer_FullMethodName,
			UID:    uint32(os.Getuid()),
			PID:    int32(number),
			Bound:  ipc.Caller{}.String(),
		}
		require.Equal(t, denied.Error(), refused.Message)
	case codes.Unavailable:
		// The server ended the connection before it read the call, because
		// the process that opened it has exited; Closed below tells this
		// from a call that never reached the server.
	default:
		t.Fatalf("the call over the passed socket = %+v, want PermissionDenied or a connection the server closed", refused)
	}
	require.True(t, refused.Closed, "the server kept the passed socket open: %+v", refused)

	admitted := service.call(t)
	require.Equal(t, codes.OK, admitted.Code, "the registered service over its own connection: %s", admitted.Message)
	require.Equal(t, []string{ipcIdentityOwnLease}, planes.ran())

	require.NoError(t, service.cmd.Wait())
	server.Stop()
	require.NoError(t, <-served)
	fmt.Println(ipcIdentityProven)
}

// reuseOpenersNumber lets an opener connect to socket, pass its connection
// to a holder and exit, then starts the service under the opener's process
// number, which it returns. It fails the test when the kernel gives the
// service another number.
func reuseOpenersNumber(ctx context.Context, t *testing.T, socket string) (holder, service *ipcIdentityChild, number int) {
	t.Helper()
	var got int
	for range ipcIdentityReuseAttempts {
		holder, number = passSocketAndExit(ctx, t, socket)
		require.NoError(t, setLastProcessNumber(number-1))
		service = startIPCIdentityChild(ctx, t, ipcIdentityService, socket, nil)
		if got = service.cmd.Process.Pid; got == number {
			return holder, service, number
		}
		holder.kill()
		service.kill()
	}
	t.Fatalf("the kernel did not reuse the opener's process number in %d attempts: the service has %d, the opener had %d",
		ipcIdentityReuseAttempts, got, number)
	return nil, nil, 0
}

// passSocketAndExit runs an opener to its end and returns the holder of its
// connection and the process number it had, now free.
func passSocketAndExit(ctx context.Context, t *testing.T, socket string) (*ipcIdentityChild, int) {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	openerEnd, holderEnd := os.NewFile(uintptr(pair[0]), "opener-end"), os.NewFile(uintptr(pair[1]), "holder-end")
	defer openerEnd.Close()
	defer holderEnd.Close()

	holder := startIPCIdentityChild(ctx, t, ipcIdentityHolder, socket, holderEnd)
	opener := ipcIdentityCommand(ctx, ipcIdentityOpener, socket)
	opener.Stderr = os.Stderr
	opener.ExtraFiles = []*os.File{openerEnd}
	require.NoError(t, opener.Run(), "the opener")

	// The holder is at rest once it has the socket, so it starts no thread
	// that could take the freed number.
	line, err := holder.out.ReadString('\n')
	require.NoError(t, err, "the holder did not receive the socket")
	require.Equal(t, "holding\n", line)
	return holder, opener.Process.Pid
}

// setLastProcessNumber makes the kernel give the next process of this
// namespace the first free number after last.
func setLastProcessNumber(last int) error {
	return os.WriteFile("/proc/sys/kernel/ns_last_pid", []byte(strconv.Itoa(last)), 0)
}

// pidfdIdentity is the identity the supervisor registers for a process.
func pidfdIdentity(t *testing.T, pid int) peercred.PidfdIdentity {
	t.Helper()
	fd, err := unix.PidfdOpen(pid, 0)
	require.NoError(t, err)
	defer unix.Close(fd)
	id, err := peercred.PidfdIdentityOf(fd)
	require.NoError(t, err)
	return id
}

// runIPCIdentityChild is a child process of the node.
func runIPCIdentityChild(role, socket string) error {
	switch role {
	case ipcIdentityOpener:
		return openAndPassSocket(socket)
	case ipcIdentityHolder:
		return callOverPassedSocket()
	case ipcIdentityService:
		return callOverOwnConnection(socket)
	default:
		return fmt.Errorf("unknown role %q", role)
	}
}

// openAndPassSocket connects to socket and sends the connection over fd 3.
func openAndPassSocket(socket string) error {
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return err
	}
	f, err := conn.(*net.UnixConn).File()
	if err != nil {
		return err
	}
	return unix.Sendmsg(3, []byte{1}, unix.UnixRights(int(f.Fd())), nil, 0)
}

// receiveSocket receives the opener's connection over fd 3.
func receiveSocket() (*os.File, error) {
	buf, oob := make([]byte, 1), make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := unix.Recvmsg(3, buf, oob, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return nil, err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, err
	}
	if len(msgs) != 1 {
		return nil, fmt.Errorf("%d control messages, want 1", len(msgs))
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil {
		return nil, err
	}
	if len(fds) != 1 {
		return nil, fmt.Errorf("%d descriptors, want 1", len(fds))
	}
	return os.NewFile(uintptr(fds[0]), "passed-socket"), nil
}

// callOverPassedSocket receives the opener's connection and, when told,
// calls over it and over nothing else.
func callOverPassedSocket() error {
	passed, err := receiveSocket()
	if err != nil {
		return err
	}
	defer passed.Close()
	// FileConn duplicates the descriptor: one for the channel, one to see
	// the server close the connection.
	conn, err := net.FileConn(passed)
	if err != nil {
		return err
	}
	probe, err := net.FileConn(passed)
	if err != nil {
		return err
	}
	defer probe.Close()
	fmt.Println("holding")
	if err := awaitCallLine(); err != nil {
		return err
	}

	unused := make(chan net.Conn, 1)
	unused <- conn
	result, closeChannel, err := removePeer("passthrough:///passed-socket", ipcIdentityPassedLease,
		peercred.NewUnixTransportCredentials(),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			select {
			case c := <-unused:
				return c, nil
			default:
				return nil, errPassedSocketUsed
			}
		}))
	if err != nil {
		return err
	}
	defer closeChannel()
	result.Closed = closedByServer(probe)
	return json.NewEncoder(os.Stdout).Encode(result)
}

// callOverOwnConnection connects to socket, when told, and calls.
func callOverOwnConnection(socket string) error {
	if err := awaitCallLine(); err != nil {
		return err
	}
	result, closeChannel, err := removePeer("unix:"+socket, ipcIdentityOwnLease, peercred.NewUnixTransportCredentials())
	if err != nil {
		return err
	}
	defer closeChannel()
	return json.NewEncoder(os.Stdout).Encode(result)
}

// awaitCallLine waits until the node lets this process call.
func awaitCallLine() error {
	_, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return err
}

// removePeer makes the one call of a process, naming lease so the node sees
// whose call ran. The channel stays open until the caller closes it.
func removePeer(target, lease string, creds credentials.TransportCredentials, opts ...grpc.DialOption) (ipcIdentityResult, func(), error) {
	cc, err := grpc.NewClient(target, append(opts, grpc.WithTransportCredentials(creds))...)
	if err != nil {
		return ipcIdentityResult{}, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), ipcIdentityTimeout/4)
	defer cancel()
	_, err = ipcv1.NewVPNPlaneServiceClient(cc).RemoveVPNPeer(ctx, &ipcv1.RemoveVPNPeerRequest{LeaseId: lease})
	st := status.Convert(err)
	return ipcIdentityResult{Code: st.Code(), Message: st.Message()}, func() { _ = cc.Close() }, nil
}

// closedByServer reports whether conn, whose descriptor this process still
// holds, comes to its end within a few seconds.
func closedByServer(conn net.Conn) bool {
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return false
	}
	_, err := io.Copy(io.Discard, conn)
	return err == nil || errors.Is(err, syscall.ECONNRESET)
}
