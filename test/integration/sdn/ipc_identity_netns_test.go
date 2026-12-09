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
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
)

// The pid-reuse case of docs/gateway/supervisor.md (g) step 2: a connection
// that outlives its connector binds to no service, though the connector's
// pid, which SO_PEERCRED still reports for it, now names a registered one.
//
// Every process of the case runs in a pid namespace of its own, whose first
// process (the "init" role) serves the gateway IPC in registered-identity
// mode, so ns_last_pid can hand the connector's old pid to the next process
// started and every pid the server sees is a pid of that namespace.
const (
	identityRoleEnv   = "GTP_IPC_IDENTITY_ROLE"
	identitySocketEnv = "GTP_IPC_IDENTITY_SOCKET"
	identityPassed    = "ipc-identity: passed"
	// identityPeer is the registered service the VPN plane admits beside
	// the supervisor; the reused pid is given to it.
	identityPeer = "vpn"
	nsLastPid    = "/proc/sys/kernel/ns_last_pid"
)

func TestIPCIdentity_PassedSocketAfterPidReuseRefused(t *testing.T) {
	if os.Getenv(identityRoleEnv) != "" {
		t.Skip("helper process only")
	}
	if os.Geteuid() != 0 {
		t.Fatal("the pid-reuse case needs root (a pid namespace and ns_last_pid); run it in the devcontainer")
	}
	requireIdentityPidfs(t)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run", "^TestIPCIdentityHelperProcess$")
	cmd.Env = append(os.Environ(),
		identityRoleEnv+"=init",
		identitySocketEnv+"="+filepath.Join(t.TempDir(), "gatewayd.sock"))
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWPID,
		Pdeathsig:  syscall.SIGKILL,
	}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), identityPassed) {
		t.Fatalf("pid-reuse case: %v\n%s", err, out)
	}
}

// requireIdentityPidfs skips on a kernel without pidfs, where the IPC
// refuses every connection (supervisor.md (f), "Older kernels fail closed").
func requireIdentityPidfs(t *testing.T) {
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

// TestIPCIdentityHelperProcess is each process of the pid-reuse case, by
// its role; it is skipped in the suite itself.
func TestIPCIdentityHelperProcess(t *testing.T) {
	role, path := os.Getenv(identityRoleEnv), os.Getenv(identitySocketEnv)
	if role == "" {
		t.Skip("helper process only")
	}
	var err error
	switch role {
	case "init":
		err = runIdentityInit(path)
	case "connect":
		err = runIdentityConnector(path)
	case "hold":
		err = runIdentityHolder()
	case "registered":
		err = runIdentityRegistered(path)
	default:
		err = fmt.Errorf("unknown role %q", role)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ipc-identity %s: %v\n", role, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// identityHelper starts this test binary in role, with files as fd 3 on.
func identityHelper(role, path string, files ...*os.File) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run", "^TestIPCIdentityHelperProcess$")
	cmd.Env = append(os.Environ(), identityRoleEnv+"="+role, identitySocketEnv+"="+path)
	cmd.ExtraFiles = files
	cmd.Stderr = os.Stderr
	return cmd
}

// runIdentityInit is the namespace's first process: it serves the IPC,
// arranges the reuse, registers the reusing process and checks both calls.
func runIdentityInit(path string) error {
	identity, err := ipc.NewIdentity(nil)
	if err != nil {
		return err
	}
	srv := ipc.NewServer(nil, ipc.Policy{Identity: identity, VPNPlane: true, VPNPeers: []string{identityPeer}})
	if err := srv.Listen(path, 0o600, -1); err != nil {
		return err
	}

	// The holder receives the connector's connection and waits for go.
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	connEnd, holdEnd := os.NewFile(uintptr(pair[0]), "connector"), os.NewFile(uintptr(pair[1]), "holder")
	goR, goW, err := os.Pipe()
	if err != nil {
		return err
	}
	var holderOut bytes.Buffer
	holder := identityHelper("hold", path, holdEnd, goR)
	holder.Stdout = &holderOut
	if err := holder.Start(); err != nil {
		return err
	}
	_, _ = holdEnd.Close(), goR.Close()
	defer func() { _ = holder.Process.Kill(); _ = holder.Wait() }()

	// The connector connects while the server accepts nothing yet, passes
	// the connection to the holder and exits: the connection stays queued.
	connector := identityHelper("connect", path, connEnd)
	if err := connector.Start(); err != nil {
		return err
	}
	_ = connEnd.Close()
	if err := connector.Wait(); err != nil {
		return fmt.Errorf("connector: %w", err)
	}
	oldPid := connector.Process.Pid

	// The registered service is started under the connector's old pid.
	regIn, regGo, err := os.Pipe()
	if err != nil {
		return err
	}
	var regOut bytes.Buffer
	registered, err := startAtPid(oldPid, func() *exec.Cmd {
		cmd := identityHelper("registered", path)
		cmd.Stdin, cmd.Stdout = regIn, &regOut
		return cmd
	})
	if err != nil {
		return err
	}
	_ = regIn.Close()
	defer func() { _ = registered.Process.Kill(); _ = registered.Wait() }()
	pidfd, err := unix.PidfdOpen(registered.Process.Pid, 0)
	if err != nil {
		return err
	}
	regID, err := peercred.PidfdIdentityOf(pidfd)
	_ = unix.Close(pidfd)
	if err != nil {
		return err
	}
	if err := identity.SetPeers(map[string]peercred.PidfdIdentity{identityPeer: regID}); err != nil {
		return err
	}

	go func() { _ = srv.Serve() }()
	defer srv.Stop()

	// The holder calls a method the registered service is admitted to,
	// on the connection the connector opened under the same pid.
	if _, err := goW.Write([]byte{1}); err != nil {
		return err
	}
	if err := holder.Wait(); err != nil {
		return fmt.Errorf("holder: %w", err)
	}
	held := strings.TrimSpace(holderOut.String())
	switch held {
	case codes.PermissionDenied.String(), codes.Unauthenticated.String(), codes.Unavailable.String():
	default:
		return fmt.Errorf("a connection whose connector's pid %d now names %q was answered %s, want refused", oldPid, identityPeer, held)
	}

	// The registered service itself is admitted on a connection it opens.
	if _, err := regGo.Write([]byte{1}); err != nil {
		return err
	}
	if err := registered.Wait(); err != nil {
		return fmt.Errorf("registered: %w", err)
	}
	if own := strings.TrimSpace(regOut.String()); own != codes.OK.String() {
		return fmt.Errorf("the registered %q on its own connection was answered %s, want OK", identityPeer, own)
	}
	fmt.Printf("%s: pid %d reused, held connection %s, registered service OK\n", identityPassed, oldPid, held)
	return nil
}

// startAtPid starts the command newCmd builds as pid, through ns_last_pid;
// a runtime thread may take the number first, so it tries a few times.
func startAtPid(pid int, newCmd func() *exec.Cmd) (*exec.Cmd, error) {
	for range 10 {
		f, err := os.OpenFile(nsLastPid, os.O_WRONLY, 0)
		if err != nil {
			return nil, err
		}
		_, err = f.WriteString(strconv.Itoa(pid - 1))
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("write %s: %w", nsLastPid, err)
		}
		cmd := newCmd()
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		if cmd.Process.Pid == pid {
			return cmd, nil
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
	return nil, fmt.Errorf("no process could be started as pid %d", pid)
}

// runIdentityConnector connects and passes the connection to the holder.
func runIdentityConnector(path string) error {
	conn, err := net.Dial("unix", path)
	if err != nil {
		return err
	}
	f, err := conn.(*net.UnixConn).File()
	if err != nil {
		return err
	}
	return unix.Sendmsg(3, []byte{1}, unix.UnixRights(int(f.Fd())), nil, 0)
}

// runIdentityHolder receives the connector's connection, checks it is
// connected to the namespace's first process, waits for go and calls
// InstallVPNPeer on it, printing the status code.
func runIdentityHolder() error {
	buf, oob := make([]byte, 1), make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := unix.Recvmsg(3, buf, oob, 0)
	if err != nil {
		return err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) != 1 {
		return fmt.Errorf("control message: %w (%d)", err, len(msgs))
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		return fmt.Errorf("rights: %w (%d)", err, len(fds))
	}
	server, err := unix.GetsockoptUcred(fds[0], unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return err
	}
	if server.Pid != 1 {
		return fmt.Errorf("the held connection's server is pid %d, want 1", server.Pid)
	}
	f := os.NewFile(uintptr(fds[0]), "held")
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return err
	}
	if _, err := os.NewFile(4, "go").Read(buf); err != nil {
		return err
	}
	used := false
	code := callInstallVPNPeer(func(context.Context, string) (net.Conn, error) {
		if used {
			return nil, errors.New("the held connection is used once")
		}
		used = true
		return conn, nil
	})
	fmt.Println(code.String())
	return nil
}

// runIdentityRegistered waits for go, then calls InstallVPNPeer on a
// connection of its own, printing the status code.
func runIdentityRegistered(path string) error {
	buf := make([]byte, 1)
	if _, err := os.Stdin.Read(buf); err != nil {
		return err
	}
	code := callInstallVPNPeer(func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	})
	fmt.Println(code.String())
	return nil
}

// callInstallVPNPeer calls VPNPlaneService.InstallVPNPeer through dial. A
// process with no VPN plane answers it OK with a refusal in the body, so
// OK means admitted.
func callInstallVPNPeer(dial func(context.Context, string) (net.Conn, error)) codes.Code {
	cc, err := grpc.NewClient("passthrough:///gatewayd",
		grpc.WithTransportCredentials(peercred.NewUnixTransportCredentials()),
		grpc.WithContextDialer(dial))
	if err != nil {
		return codes.Internal
	}
	defer func() { _ = cc.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = ipcv1.NewVPNPlaneServiceClient(cc).InstallVPNPeer(ctx, &ipcv1.InstallVPNPeerRequest{})
	return status.Code(err)
}
