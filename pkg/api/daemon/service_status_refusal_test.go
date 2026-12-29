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

package daemon

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// newDaemonParityFixture returns the PlatformDaemon gRPC service with a tpm
// service registered, and an MCP provider reading the same service.
func newDaemonParityFixture(t *testing.T) (*Service, *MCPServiceProvider) {
	t.Helper()
	svc, err := NewService(DefaultConfig())
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if err := svc.RegisterService(newMockService("tpm")); err != nil {
		t.Fatalf("RegisterService: %v", err)
	}
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		HealthService: svc,
		Logger:        slog.Default(),
	})
	return svc, provider
}

// TestDaemonMCPGetServiceRefusesUnknownName proves platform_daemon_get_service
// refuses a name the daemon does not know with NotFound naming it, as REST
// refuses GET /api/v1/services/{service} (#3381).
func TestDaemonMCPGetServiceRefusesUnknownName(t *testing.T) {
	_, provider := newDaemonParityFixture(t)
	_, err := provider.DaemonGetService(context.Background(), "no-such-service")
	if got := status.Code(err); got != codes.NotFound {
		t.Fatalf("code = %v, want NotFound (err: %v)", got, err)
	}
	if !strings.Contains(err.Error(), "no-such-service") {
		t.Fatalf("error %q does not name the service", err)
	}
}
