// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"errors"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// newTestQUICServiceHandler builds a handler for tests that exercise the
// dispatch and the service handlers rather than authentication. Its
// middleware treats every caller as a certificate-authenticated peer, so
// tokenless requests reach any classified operation; unclassified operations
// are still refused, as in production. A test passing its own
// WithQUICAuthMiddleware overrides it.
func newTestQUICServiceHandler(logger *logging.Logger, opts ...QUICServiceHandlerOption) *QUICServiceHandler {
	// The explicit testing opt-out: a peer-authenticated middleware with no
	// claims and no checker has no decision point and is refused (#1988).
	authOff := WithQUICAuthMiddleware(quic.NewAuthMiddleware(quic.WithQUICRequireAuth(false)))
	h, err := NewQUICServiceHandler(logger, append([]QUICServiceHandlerOption{authOff}, opts...)...)
	if err != nil {
		panic(err) // unreachable: a middleware is always installed above
	}
	return h
}

// quicScopeValidator is a quic.ClaimsTokenValidator double that accepts any
// token and grants a fixed scope set.
type quicScopeValidator struct {
	scopes  []string
	tenant  string
	subject string // the verified caller's subject; "test" when empty
}

func (v *quicScopeValidator) ValidateToken(ctx context.Context, token string) (bool, error) {
	return true, nil
}

func (v *quicScopeValidator) AuthorizeToken(ctx context.Context, token, requiredPerm, dpopProof, htm, htu string) (*platformtoken.AuthorizedContext, error) {
	subject := v.subject
	if subject == "" {
		subject = "test"
	}
	authCtx := &platformtoken.AuthorizedContext{Subject: subject, Scopes: v.scopes, TenantID: v.tenant}
	if requiredPerm != "" {
		if err := authCtx.RequireScope(requiredPerm); err != nil {
			return nil, err
		}
	}
	return authCtx, nil
}

func TestNewQUICServiceHandler_RequiresAuthMiddleware(t *testing.T) {
	cases := map[string][]QUICServiceHandlerOption{
		"no middleware option": nil,
		"nil middleware":       {WithQUICAuthMiddleware(nil)},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			h, err := NewQUICServiceHandler(logging.DefaultLogger(), opts...)
			if h != nil {
				t.Fatal("a handler without an auth middleware must not be built")
			}
			var want ErrQUICAuthMiddlewareRequired
			if !errors.As(err, &want) {
				t.Fatalf("error = %v, want ErrQUICAuthMiddlewareRequired", err)
			}
		})
	}
}

func TestNewQUICServiceHandler_WithMiddleware(t *testing.T) {
	mw := quic.NewAuthMiddleware()
	h, err := NewQUICServiceHandler(nil, WithQUICAuthMiddleware(mw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if h.authMiddleware != mw {
		t.Fatal("the configured middleware was not installed")
	}
	if h.logger == nil {
		t.Fatal("a nil logger must fall back to the default logger")
	}
}

func TestQUICServiceHandler_HandleRequest_WithoutMiddlewareServesNothing(t *testing.T) {
	// A handler built as a bare literal bypasses the constructor; it must
	// still refuse, not dispatch unauthorized.
	h := &QUICServiceHandler{logger: logging.DefaultLogger()}

	resp := h.HandleRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpHealth})

	if resp.Status != quicwire.StatusUnavailable {
		t.Fatalf("status = 0x%02X, want StatusUnavailable", resp.Status)
	}
}

func TestQUICServiceHandler_HandleRequest_AuthorizesBeforeDispatch(t *testing.T) {
	validator := &quicScopeValidator{scopes: []string{"kms:read"}}
	h, err := NewQUICServiceHandler(logging.DefaultLogger(),
		WithQUICAuthMiddleware(quic.NewAuthMiddleware(quic.WithQUICTokenValidator(validator))))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	cases := []struct {
		name string
		req  *quicwire.Request
		want byte
	}{
		{"no token", &quicwire.Request{Opcode: quicwire.OpKMSDeleteKey}, quicwire.StatusUnauthorized},
		{"missing scope", &quicwire.Request{Opcode: quicwire.OpKMSDeleteKey, Token: "tok"}, quicwire.StatusPermissionDenied},
		{"unclassified opcode", &quicwire.Request{Opcode: quicwire.OpJWTVerify, Token: "tok"}, quicwire.StatusPermissionDenied},
		{"unclassified sub-opcode", &quicwire.Request{Opcode: quicwire.OpSecretsCategory, Token: "tok", Payload: []byte{0x7F}}, quicwire.StatusPermissionDenied},
		{"category without sub-opcode", &quicwire.Request{Opcode: quicwire.OpSecretsCategory, Token: "tok"}, quicwire.StatusInvalidRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := h.HandleRequest(context.Background(), tc.req)
			if resp.Status != tc.want {
				t.Fatalf("status = 0x%02X, want 0x%02X (payload %q)", resp.Status, tc.want, resp.Payload)
			}
		})
	}

	// With the scope the request passes the guard and reaches the KMS
	// dispatch, which reports the unconfigured service.
	resp := h.HandleRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpKMSGetKey, Token: "tok"})
	if resp.Status == quicwire.StatusUnauthorized || resp.Status == quicwire.StatusPermissionDenied {
		t.Fatalf("a granted scope was refused: status 0x%02X payload %q", resp.Status, resp.Payload)
	}
}

func TestCoverageFinalNormalizeSystemStatusEnum(t *testing.T) {
	t.Parallel()

	tests := []struct {
		input    string
		expected string
	}{
		{"SYSTEM_STATUS_READY", "ready"},
		{"SYSTEM_STATUS_INITIALIZING", "initializing"},
		{"SYSTEM_STATUS_DEGRADED", "degraded"},
		{"SYSTEM_STATUS_UNAVAILABLE", "unavailable"},
		{"SYSTEM_STATUS_SHUTTING_DOWN", "shutting_down"},
		{"SYSTEM_STATUS_CUSTOM", "custom"},
		{"unknown", "unknown"},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			t.Parallel()
			got := normalizeSystemStatusEnum(tc.input)
			if got != tc.expected {
				t.Errorf("normalizeSystemStatusEnum(%q) = %q, want %q", tc.input, got, tc.expected)
			}
		})
	}
}

func TestCoverageFinalNormalizeServiceStatusEnum(t *testing.T) {
	t.Parallel()

	tests := []struct {
		input    string
		expected string
	}{
		{"SERVICE_STATUS_RUNNING", "running"},
		{"SERVICE_STATUS_STOPPED", "stopped"},
		{"SERVICE_STATUS_STARTING", "starting"},
		{"SERVICE_STATUS_STOPPING", "stopping"},
		{"SERVICE_STATUS_ERROR", "error"},
		{"SERVICE_STATUS_CUSTOM", "custom"},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			t.Parallel()
			got := normalizeServiceStatusEnum(tc.input)
			if got != tc.expected {
				t.Errorf("normalizeServiceStatusEnum(%q) = %q, want %q", tc.input, got, tc.expected)
			}
		})
	}
}

func TestCoverageFinalBuildProtocolInfo(t *testing.T) {
	t.Parallel()

	t.Run("valid_address", func(t *testing.T) {
		t.Parallel()
		info := buildProtocolInfo("gRPC", true, "0.0.0.0:10443", true)
		if info.Name != "gRPC" {
			t.Errorf("Name = %q, want gRPC", info.Name)
		}
		if info.Port != 10443 {
			t.Errorf("Port = %d, want 10443", info.Port)
		}
		if info.Status != "enabled" {
			t.Errorf("Status = %q, want enabled", info.Status)
		}
		if !info.TLS {
			t.Error("TLS should be true")
		}
	})

	t.Run("invalid_address", func(t *testing.T) {
		t.Parallel()
		info := buildProtocolInfo("Unix", false, "/run/sock", false)
		if info.Port != 0 {
			t.Errorf("Port = %d, want 0", info.Port)
		}
		if info.Status != "disabled" {
			t.Errorf("Status = %q, want disabled", info.Status)
		}
	})
}

func TestCoverageFinalProtocolStatus(t *testing.T) {
	t.Parallel()

	if protocolStatus(true) != "enabled" {
		t.Error("protocolStatus(true) should be enabled")
	}
	if protocolStatus(false) != "disabled" {
		t.Error("protocolStatus(false) should be disabled")
	}
}

func TestCoverageFinalConvertServiceInfoToQUIC(t *testing.T) {
	t.Parallel()

	t.Run("nil_input", func(t *testing.T) {
		t.Parallel()
		result := convertServiceInfoToQUIC(nil)
		if result.Name != "" {
			t.Errorf("expected empty name for nil input, got %q", result.Name)
		}
	})

	t.Run("full_info", func(t *testing.T) {
		t.Parallel()
		now := timestamppb.Now()
		info := &platformv1.ServiceInfo{
			Name:          "tpm",
			Status:        platformv1.ServiceStatus_SERVICE_STATUS_RUNNING,
			StartedAt:     now,
			UptimeSeconds: 3600,
			Metadata: map[string]string{
				"start_count": "5",
				"stop_count":  "2",
				"last_error":  "timeout",
			},
		}
		result := convertServiceInfoToQUIC(info)
		if result.Name != "tpm" {
			t.Errorf("Name = %q, want tpm", result.Name)
		}
		if result.Status != "running" {
			t.Errorf("Status = %q, want running", result.Status)
		}
		if result.StartCount != 5 {
			t.Errorf("StartCount = %d, want 5", result.StartCount)
		}
		if result.StopCount != 2 {
			t.Errorf("StopCount = %d, want 2", result.StopCount)
		}
		if result.LastError != "timeout" {
			t.Errorf("LastError = %q, want timeout", result.LastError)
		}
		if result.StartedAt == 0 {
			t.Error("StartedAt should not be 0")
		}
	})

	t.Run("no_metadata", func(t *testing.T) {
		t.Parallel()
		info := &platformv1.ServiceInfo{
			Name:   "sdn",
			Status: platformv1.ServiceStatus_SERVICE_STATUS_STOPPED,
		}
		result := convertServiceInfoToQUIC(info)
		if result.StartCount != 0 {
			t.Errorf("StartCount = %d, want 0", result.StartCount)
		}
	})
}

func TestCoverageFinalHandleRequestNilRequest(t *testing.T) {
	t.Parallel()
	h := newTestQUICServiceHandler(logging.DefaultLogger())
	resp := h.HandleRequest(context.Background(), nil)
	if resp.Status != quicwire.StatusInvalidRequest {
		t.Errorf("Status = 0x%02X, want 0x%02X", resp.Status, quicwire.StatusInvalidRequest)
	}
}

func TestCoverageFinalHandleRequestUnknownOpcode(t *testing.T) {
	t.Parallel()
	h := newTestQUICServiceHandler(logging.DefaultLogger())
	req := &quicwire.Request{Opcode: 0xFE} // Unlikely to be assigned
	resp := h.HandleRequest(context.Background(), req)
	// Might hit a PXE extended range; if so it returns unavailable. Either way, not panic.
	if resp == nil {
		t.Fatal("response should not be nil")
	}
}

func TestCoverageFinalQUICHandlerSetters(t *testing.T) {
	t.Parallel()

	h := newTestQUICServiceHandler(logging.DefaultLogger())

	// Test all setters don't panic
	h.SetCAHandler(nil)
	h.SetVTPMService(nil)
	h.SetDeviceService(nil)
	h.SetDNSService(nil)
	h.SetSDNService(nil)
	h.SetIAMService(nil)
	h.SetKMSService(nil)
	h.SetCryptoService(nil)
	h.SetTPM2Service(nil)
	h.SetContainerHandler(nil)
	h.SetContainerOrchestrator(nil)
	h.SetAttestationHandler(nil)
	h.SetAttestationService(nil)
	h.SetDaemonService(nil)
	h.SetOverlayHandler(nil)
	h.SetGatewayHandler(nil)
}

func TestCoverageFinalQUICHandlerErrorResponse(t *testing.T) {
	t.Parallel()
	h := newTestQUICServiceHandler(logging.DefaultLogger())
	resp := h.errorResponse(quicwire.StatusInternalError, ErrQUICNilRequest{})
	if resp.Status != quicwire.StatusInternalError {
		t.Errorf("Status = 0x%02X", resp.Status)
	}
	if string(resp.Payload) != "QUIC request cannot be nil" {
		t.Errorf("Payload = %q", string(resp.Payload))
	}
}

func TestCoverageFinalQUICHandlerRouting(t *testing.T) {
	t.Parallel()

	h := newTestQUICServiceHandler(logging.DefaultLogger())
	ctx := context.Background()

	// Test that requests to various opcodes return unavailable when services are nil
	routeTests := []struct {
		name   string
		opcode byte
	}{
		{"health_check", quicwire.OpHealth},
		{"liveness", quicwire.OpLiveness},
		{"readiness", quicwire.OpReadiness},
		{"device_nil", quicwire.OpDeviceRegister},
		{"cert_nil", quicwire.OpCertIssue},
		{"ca_nil", quicwire.OpCAInfo},
		{"daemon_nil", quicwire.OpDaemonStatus},
	}

	for _, tc := range routeTests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			resp := h.HandleRequest(ctx, &quicwire.Request{Opcode: tc.opcode})
			if resp == nil {
				t.Fatal("response should not be nil")
			}
		})
	}
}

func TestCoverageFinalQUICHandlerOverlayCategory(t *testing.T) {
	t.Parallel()

	h := newTestQUICServiceHandler(logging.DefaultLogger())
	ctx := context.Background()

	t.Run("nil_handler", func(t *testing.T) {
		t.Parallel()
		resp := h.HandleRequest(ctx, &quicwire.Request{Opcode: quicwire.OpOverlayCategory, Payload: []byte{0x01}})
		if resp.Status != quicwire.StatusUnavailable {
			t.Errorf("Status = 0x%02X, want StatusUnavailable", resp.Status)
		}
	})

	t.Run("empty_payload", func(t *testing.T) {
		t.Parallel()
		// A category request without a sub-opcode cannot be classified, so
		// the authorization guard rejects it before any dispatch.
		resp := h.HandleRequest(ctx, &quicwire.Request{Opcode: quicwire.OpOverlayCategory})
		if resp.Status != quicwire.StatusInvalidRequest {
			t.Errorf("Status = 0x%02X, want StatusInvalidRequest", resp.Status)
		}
	})
}

func TestCoverageFinalQUICHandlerGatewayCategory(t *testing.T) {
	t.Parallel()

	h := newTestQUICServiceHandler(logging.DefaultLogger())
	ctx := context.Background()

	resp := h.HandleRequest(ctx, &quicwire.Request{Opcode: quicwire.OpGatewayCategory, Payload: []byte{0x01}})
	if resp.Status != quicwire.StatusUnavailable {
		t.Errorf("Status = 0x%02X, want StatusUnavailable", resp.Status)
	}
}

func TestCoverageFinalQUICHandlerIPAMCategory(t *testing.T) {
	t.Parallel()

	h := newTestQUICServiceHandler(logging.DefaultLogger())
	ctx := context.Background()

	resp := h.HandleRequest(ctx, &quicwire.Request{Opcode: quicwire.OpIPAMCategory, Payload: []byte{quicwire.OpGatewayListIPAMPools}})
	if resp.Status != quicwire.StatusUnavailable {
		t.Errorf("Status = 0x%02X, want StatusUnavailable", resp.Status)
	}
}

// expectedHealthHandlerStatus returns the status code expected from the QUIC
// health/liveness/readiness handlers. When a payload codec is compiled into the
// build (e.g. -tags codec_json) the handlers return StatusOK. When no codec is
// registered the handlers correctly surface the encoding failure as
// StatusInternalError. Tests must tolerate both so they pass under plain
// `go test` and under tagged builds like `make test`.
func expectedHealthHandlerStatus() byte {
	if len(quicwire.SupportedCodecs()) == 0 {
		return quicwire.StatusInternalError
	}
	return quicwire.StatusOK
}

func TestCoverageFinalQUICHandlerHealthCheck(t *testing.T) {
	t.Parallel()

	h := newTestQUICServiceHandler(logging.DefaultLogger())
	ctx := context.Background()

	// Health check without registry
	resp := h.HandleRequest(ctx, &quicwire.Request{Opcode: quicwire.OpHealth})
	want := expectedHealthHandlerStatus()
	if resp.Status != want {
		t.Errorf("Health check without registry: Status = 0x%02X, want 0x%02X", resp.Status, want)
	}
}

func TestCoverageFinalQUICHandlerLiveness(t *testing.T) {
	t.Parallel()

	h := newTestQUICServiceHandler(logging.DefaultLogger())
	resp := h.HandleRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpLiveness})
	want := expectedHealthHandlerStatus()
	if resp.Status != want {
		t.Errorf("Liveness: Status = 0x%02X, want 0x%02X", resp.Status, want)
	}
}

func TestCoverageFinalQUICHandlerReadiness(t *testing.T) {
	t.Parallel()

	h := newTestQUICServiceHandler(logging.DefaultLogger())
	resp := h.HandleRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpReadiness})
	want := expectedHealthHandlerStatus()
	if resp.Status != want {
		t.Errorf("Readiness: Status = 0x%02X, want 0x%02X", resp.Status, want)
	}
}

func TestQUICServiceHandler_SetMethods(t *testing.T) {
	logger := logging.DefaultLogger()
	handler := newTestQUICServiceHandler(logger)

	// Test all set methods
	handler.SetCAHandler(nil)
	handler.SetVTPMService(nil)
	handler.SetDeviceService(nil)
	handler.SetDNSService(nil)
	handler.SetSDNService(nil)
	handler.SetIAMService(nil)
	handler.SetKMSService(nil)
	handler.SetCryptoService(nil)
	handler.SetTPM2Service(nil)
}
