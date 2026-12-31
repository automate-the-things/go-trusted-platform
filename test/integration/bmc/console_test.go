// This file tests the serial console over each transport that carries it.

//go:build integration

package bmc_integration

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc/rmcpsim"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	pb "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	bmcsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/bmc"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
)

// vbmcProfile is the profile store of the embedded host: every profile is the
// machine of the simulated controller.
type vbmcProfile struct{}

func (vbmcProfile) Get(context.Context, uint64) (*bmc.Config, error) {
	host, port := IPMIEndpoint(VBMCFlavorDell)
	return &bmc.Config{
		Address:            host,
		Port:               port,
		Username:           getEnvOrDefault("VBMC_IPMI_USER", "ADMIN"),
		Password:           getEnvOrDefault("VBMC_IPMI_PASSWORD", "ADMIN"),
		Protocol:           bmc.ProtocolIPMI,
		SOLPayloadInstance: 1,
	}, nil
}

// consoleTrail is the audit trail of the embedded host.
type consoleTrail struct {
	mu      sync.Mutex
	actions []string
}

func (a *consoleTrail) Record(_ context.Context, event *iamsdk.AuditEvent) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.actions = append(a.actions, event.Action)
	return event.CorrelationID, nil
}

func (a *consoleTrail) recorded() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.actions...)
}

// newEmbeddedBMC hosts the daemon's BMC service in this process, and returns
// its client and its audit trail.
func newEmbeddedBMC(t *testing.T) (*bmcsvc.Client, *consoleTrail) {
	t.Helper()
	service, err := bmc.NewService(bmc.ServiceParams{
		Factory:  bmc.NewIPMIClientFactory(slog.Default()),
		Profiles: vbmcProfile{},
	})
	if err != nil {
		t.Fatalf("bmc.NewService: %v", err)
	}
	trail := &consoleTrail{}
	host := daemon.NewBMCGRPCService(service, nil, slog.Default())
	host.SetConsole(service, trail)
	adapter, err := embedded.New(&embedded.ServiceRegistry{
		BMC:           host,
		CallerContext: peercred.ContextWithProcessCredentials,
	})
	if err != nil {
		t.Fatalf("embedded.New: %v", err)
	}
	return bmcsvc.NewClientFromGRPC(pb.NewBMCServiceClient(adapter.Conn())), trail
}

// expectConsole reads console output until it holds all of want.
func expectConsole(t *testing.T, console io.Reader, want string) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(console, got); err != nil {
		t.Fatalf("read the console: %v (got %q)", err, bytes.TrimRight(got, "\x00"))
	}
	if string(got) != want {
		t.Fatalf("console output = %q, want %q", got, want)
	}
}

// TestBMCConsole_GRPCUnixEmbedded types and reads on the console of the
// simulated controller over each transport that carries it, and checks that
// the machine has one console session, which is free after the close.
func TestBMCConsole_GRPCUnixEmbedded(t *testing.T) {
	ctx, cancel := DefaultTestContext()
	t.Cleanup(cancel)

	grpcAdapter, unixAdapter := NewGRPCAdapter(), NewUnixAdapter()
	setUpAdapter(t, ctx, grpcAdapter)
	setUpAdapter(t, ctx, unixAdapter)
	embeddedClient, trail := newEmbeddedBMC(t)

	for _, tc := range []struct {
		name   string
		client *bmcsvc.Client
	}{
		{grpcAdapter.Name(), grpcAdapter.client},
		{unixAdapter.Name(), unixAdapter.client},
		{"Embedded", embeddedClient},
	} {
		t.Run(tc.name, func(t *testing.T) {
			console, err := tc.client.AttachConsole(ctx, DefaultTestProfileID)
			if err != nil {
				t.Fatalf("AttachConsole: %v", err)
			}
			t.Cleanup(func() { _ = console.Close() })
			if _, err := io.WriteString(console, "uname -a\r"); err != nil {
				t.Fatalf("Write: %v", err)
			}
			expectConsole(t, console, "uname -a\r")
			if err := console.SendBreak(); err != nil {
				t.Fatalf("SendBreak: %v", err)
			}
			expectConsole(t, console, rmcpsim.ConsoleBreakEcho)

			second, err := tc.client.AttachConsole(ctx, DefaultTestProfileID)
			if err == nil {
				_ = second.Close()
				t.Fatal("a second console session opened")
			}
			if got := status.Code(err); got != codes.FailedPrecondition {
				t.Errorf("a second session = %v (%v), want FailedPrecondition", got, err)
			}

			// The next transport opens the same console.
			if err := console.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
		})
	}

	recorded := trail.recorded()
	if len(recorded) != 2 || recorded[0] != "bmc_console_open" || recorded[1] != "bmc_console_close" {
		t.Errorf("audit records = %v, want one open and one close", recorded)
	}
}
