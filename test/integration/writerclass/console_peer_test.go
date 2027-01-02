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

//go:build integration

package writerclass

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/local"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc/rmcpsim"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	bmcsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/bmc"
)

const (
	// envConsoleClient names the daemon's socket to this test binary when it
	// runs as the console client and not as the suite.
	envConsoleClient = "PLATFORM_WRITERCLASS_CONSOLE_CLIENT"
	// consoleProfile is the profile the client opens the console of.
	consoleProfile = 1
	// otherAccount is an account that is neither root nor the daemon's.
	otherAccount = 65534
	// countContacts is the datagram that asks a contactCounter for its count.
	countContacts = "count"
)

// TestMain runs the suite, or the console client in a process the suite
// started for it.
func TestMain(m *testing.M) {
	if socket := os.Getenv(envConsoleClient); socket != "" {
		if err := json.NewEncoder(os.Stdout).Encode(openConsoleAt(socket)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

// clientReport is what the console client found.
type clientReport struct {
	// UID is the account the client ran as.
	UID int
	// Connected reports that connect(2) to the socket succeeded.
	Connected bool
	// Code and Message are the daemon's answer to AttachConsole.
	Code    codes.Code
	Message string
	// Echo is what the machine's console returned for the client's input.
	Echo string
}

// openConsoleAt connects to socket, then opens the console and types on it.
func openConsoleAt(socket string) clientReport {
	const typed = "hostname\r"
	report := clientReport{UID: os.Geteuid()}
	failed := func(err error) clientReport {
		report.Code, report.Message = status.Code(err), err.Error()
		return report
	}
	plain, err := net.Dial("unix", socket)
	if err != nil {
		return failed(err)
	}
	report.Connected = true
	_ = plain.Close()

	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(local.NewCredentials()))
	if err != nil {
		return failed(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()
	console, err := bmcsvc.NewClientFromGRPC(platformv1.NewBMCServiceClient(conn)).AttachConsole(ctx, consoleProfile)
	if err != nil {
		return failed(err)
	}
	defer func() { _ = console.Close() }()
	if _, err := io.WriteString(console, typed); err != nil {
		return failed(err)
	}
	echo := make([]byte, len(typed))
	n, err := io.ReadFull(console, echo)
	report.Echo = string(echo[:n])
	if err != nil {
		return failed(err)
	}
	if err := console.Close(); err != nil {
		return failed(err)
	}
	return report
}

// consoleClient is a copy of this test binary that every account can run.
type consoleClient struct {
	path   string
	socket string
}

// runAs runs the client in its own process under uid and returns its report.
func (c consoleClient) runAs(t *testing.T, uid uint32) clientReport {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), c.path)
	cmd.Dir = filepath.Dir(c.path)
	cmd.Env = []string{envConsoleClient + "=" + c.socket}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	require.NoError(t, cmd.Run(), "the console client under uid %d: %s", uid, &stderr)
	var report clientReport
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &report), "the client's report: %s", &stdout)
	require.EqualValues(t, uid, report.UID, "the client ran as another account")
	return report
}

// contactCounter stands before the simulated controller, carries the datagrams
// both ways and counts those the daemon sends.
type contactCounter struct {
	socket   *net.UDPConn
	contacts atomic.Int64
}

// startContactCounter returns a counter before the controller at upstream.
func startContactCounter(t *testing.T, upstream *net.UDPAddr) *contactCounter {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(loopback)})
	require.NoError(t, err)
	controller, err := net.DialUDP("udp4", nil, upstream)
	require.NoError(t, err)
	c := &contactCounter{socket: socket}
	var client atomic.Pointer[netip.AddrPort]
	var carriers sync.WaitGroup
	carriers.Go(func() {
		packet := make([]byte, 64<<10)
		for {
			n, from, err := socket.ReadFromUDPAddrPort(packet)
			if err != nil {
				return
			}
			if string(packet[:n]) == countContacts {
				_, _ = socket.WriteToUDPAddrPort(strconv.AppendInt(nil, c.contacts.Load(), 10), from)
				continue
			}
			c.contacts.Add(1)
			client.Store(&from)
			_, _ = controller.Write(packet[:n])
		}
	})
	carriers.Go(func() {
		packet := make([]byte, 64<<10)
		for {
			n, err := controller.Read(packet)
			if err != nil {
				return
			}
			if to := client.Load(); to != nil {
				_, _ = socket.WriteToUDPAddrPort(packet[:n], *to)
			}
		}
	})
	t.Cleanup(func() {
		_ = socket.Close()
		_ = controller.Close()
		carriers.Wait()
	})
	return c
}

// count returns how many datagrams the daemon has sent. It asks through the
// socket the daemon sends to, so every earlier datagram is counted first.
func (c *contactCounter) count(t *testing.T) int {
	t.Helper()
	conn, err := net.Dial("udp4", c.socket.LocalAddr().String())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = io.WriteString(conn, countContacts)
	require.NoError(t, err)
	answer := make([]byte, 32)
	n, err := conn.Read(answer)
	require.NoError(t, err)
	count, err := strconv.Atoi(string(answer[:n]))
	require.NoError(t, err)
	return count
}

// controllerProfile is a profile store whose every profile is one controller.
type controllerProfile struct {
	port               int
	username, password string
}

func (p controllerProfile) Get(ctx context.Context, id uint64) (*bmc.Config, error) {
	return p.Account(ctx, id, func(*bmc.Config) error { return nil })
}

func (p controllerProfile) Endpoint(context.Context, uint64) (*bmc.Config, error) {
	return &bmc.Config{Address: loopback, Port: p.port, Protocol: bmc.ProtocolIPMI, SOLPayloadInstance: 1}, nil
}

func (p controllerProfile) Account(ctx context.Context, id uint64, check func(*bmc.Config) error) (*bmc.Config, error) {
	config, err := p.Endpoint(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := check(config); err != nil {
		return nil, err
	}
	config.Username, config.Password = p.username, p.password
	return config, nil
}

// consoleTrail is the audit trail of the daemon's console.
type consoleTrail struct {
	mu     sync.Mutex
	events []iamsdk.AuditEvent
}

func (a *consoleTrail) Record(_ context.Context, event *iamsdk.AuditEvent) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, *event)
	return event.CorrelationID, nil
}

// records returns "action by actor" of each record.
func (a *consoleTrail) records() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, 0, len(a.events))
	for _, e := range a.events {
		actor := "nobody"
		if e.Actor != nil {
			actor = e.Actor.ID
		}
		out = append(out, e.Action+" by "+actor)
	}
	return out
}

// startConsoleDaemon starts the daemon in this process with its Unix listener
// alone, serving the console of the controller behind contacts. The socket
// admits every account, so only the daemon can refuse one.
func startConsoleDaemon(t *testing.T, socket string, trail *consoleTrail) *contactCounter {
	t.Helper()
	profile := controllerProfile{
		username: "operator",
		password: base64.RawStdEncoding.EncodeToString([]byte("sol console")),
	}
	simulator, err := rmcpsim.New(rmcpsim.Options{
		Addr: loopback + ":0", Username: profile.username, Password: profile.password,
	})
	require.NoError(t, err)
	require.NoError(t, simulator.Start())
	t.Cleanup(simulator.Stop)
	contacts := startContactCounter(t, simulator.LocalAddr())
	profile.port = contacts.socket.LocalAddr().(*net.UDPAddr).Port

	config := daemon.DefaultConfig()
	config.EnableREST, config.EnableGRPCTCP = false, false
	config.SkipIAMValidation = true // no network transport is served
	config.SocketPath, config.GRPCSocketPath = socket, socket
	config.SocketMode = 0o666
	d, err := daemon.New(config)
	require.NoError(t, err)
	service, err := bmc.NewService(bmc.ServiceParams{
		Factory:  bmc.NewDefaultClientFactory(slog.Default()),
		Profiles: profile,
	})
	require.NoError(t, err)
	require.NotNil(t, d.BMCService(), "the daemon serves no BMC service")
	d.BMCService().SetConsole(service, trail)
	require.NoError(t, d.Start(t.Context()))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), stopTimeout)
		defer cancel()
		assert.NoError(t, d.Stop(ctx))
	})
	return contacts
}

// TestConsolePeer_AnotherAccountIsRefused connects to the daemon's Unix
// listener from a process of another account. The kernel lets it connect and
// the daemon refuses it the console, with no audit record and nothing sent to
// the controller. The same client under the daemon's own account has the
// console.
func TestConsolePeer_AnotherAccountIsRefused(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatalf("this test starts a process under another account and needs root; it runs as uid %d", os.Geteuid())
	}
	// A socket path has a length limit, and every account must reach this one.
	dir, err := os.MkdirTemp("", "u")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	require.NoError(t, os.Chmod(dir, 0o755))
	client := consoleClient{path: filepath.Join(dir, "client"), socket: filepath.Join(dir, "d.sock")}
	self, err := os.Executable()
	require.NoError(t, err)
	binary, err := os.ReadFile(self)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(client.path, binary, 0o755))
	require.NoError(t, os.Chmod(client.path, 0o755))

	trail := &consoleTrail{}
	contacts := startConsoleDaemon(t, client.socket, trail)

	refused := client.runAs(t, otherAccount)
	assert.True(t, refused.Connected, "the socket itself refused the other account: %s", refused.Message)
	assert.Equal(t, codes.PermissionDenied, refused.Code, "the answer to the other account: %s", refused.Message)
	assert.Contains(t, refused.Message, daemon.ErrUnboundCallerUID{UID: otherAccount}.Error(),
		"the refusal does not name the account the kernel reported")
	assert.Empty(t, trail.records(), "the other account left an audit record")
	assert.Zero(t, contacts.count(t), "the other account reached the controller")

	own := client.runAs(t, uint32(os.Geteuid()))
	assert.Equal(t, codes.OK, own.Code, "the answer to the daemon's own account: %s", own.Message)
	assert.Equal(t, "hostname\r", own.Echo)
	actor := "uid:" + strconv.Itoa(os.Geteuid())
	assert.Equal(t, []string{"bmc_console_open by " + actor, "bmc_console_close by " + actor}, trail.records())
	assert.NotZero(t, contacts.count(t), "the daemon's own account did not reach the controller")
}
