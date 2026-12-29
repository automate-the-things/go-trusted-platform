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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// TestDaemonGetService_UnknownNameIsNotFoundOnEveryRoute pins the
// name-lookup contract: a name the daemon does not know (ghost) is a
// missing service, 404 on the daemon REST route, NotFound over MCP and
// StatusNotFound over QUIC, as the webservice route answers it (#3463).
func TestDaemonGetService_UnknownNameIsNotFoundOnEveryRoute(t *testing.T) {
	svc, _ := newServiceReadsFixture(t)

	t.Run("REST", func(t *testing.T) {
		s := newTestRESTServerForPhase35(t)
		require.NoError(t, s.service.RegisterService(&recordingManagedService{name: "tpm"}))
		allowServiceRoutes(t, s)
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, servicesRequest(http.MethodGet, "/api/v1/services/ghost", nil))
		require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
		require.True(t, strings.Contains(rec.Body.String(), "ghost"), "body %s names the service", rec.Body.String())
	})

	t.Run("MCP", func(t *testing.T) {
		provider := NewMCPServiceProvider(&MCPServiceProviderConfig{HealthService: svc, Logger: slog.Default()})
		_, err := provider.DaemonGetService(context.Background(), "ghost")
		require.Equal(t, codes.NotFound, status.Code(err), "%v", err)
		require.ErrorContains(t, err, "ghost")
	})

	t.Run("QUIC", func(t *testing.T) {
		bundle := testutil.GenerateTestTLSBundle(t)
		h := newTestQUICServiceHandler(logging.DefaultLogger(), mtlsQUICAuth(t, bundle), WithQUICDaemonService(svc))
		payload, err := quicwire.EncodePayload(&QUICDaemonServiceRequest{Name: "ghost"})
		require.NoError(t, err)
		resp := h.handleDaemonOperation(context.Background(), &quicwire.Request{Opcode: quicwire.OpDaemonGetService, Payload: payload})
		require.Equal(t, quicwire.StatusNotFound, resp.Status)
	})
}
