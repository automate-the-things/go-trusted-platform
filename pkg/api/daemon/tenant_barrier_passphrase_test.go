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

//go:build codec_msgpack

package daemon

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/prototext"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdkgrpc "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/grpc"
	sdkunix "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/unix"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// barrierCall makes one barrier call that carries a secret, and answers the
// whole reply as the caller sees it.
type barrierCall func(tenantID string, secret []byte) (reply string, code codes.Code)

// barrierTransport is the init and the unseal of one transport.
type barrierTransport struct {
	name         string
	init, unseal barrierCall
}

// barrierTransports serves the harness on every transport a caller of the
// system tenant reaches it by.
func barrierTransports(t *testing.T, h *tenantParityHarness) []barrierTransport {
	t.Helper()
	// The QUIC caller's tenant comes from its certificate, so the system
	// tenant is that one for every transport.
	quicConn := connectTenantQUIC(t, h, true)
	system := h.server.systemTenantID
	h.ids[paritySystemTenant] = system

	register := func(r grpc.ServiceRegistrar) { platformv1.RegisterTenantServiceServer(r, h.server) }
	bundle := testutil.GenerateTestTLSBundle(t)
	asSystem := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		return next(grpcapi.ContextWithAuthorizedContext(ctx, &platformtoken.AuthorizedContext{TenantID: system}), req)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	serveGRPCServices(t, lis, register,
		grpc.Creds(credentials.NewTLS(bundle.ServerTLSConfig())), grpc.UnaryInterceptor(asSystem))
	grpcAdapter, err := sdkgrpc.Connect(context.Background(), platform.NewOptions(
		platform.WithGRPCAddr(lis.Addr().String()),
		platform.WithTLSConfig(bundle.ClientTLSConfig()),
	))
	grpcConn := connection(t, grpcAdapter, err)

	socket := filepath.Join(shortSocketDir(t), "platformd.sock")
	unixLis, err := net.Listen("unix", socket)
	require.NoError(t, err)
	serveGRPCServices(t, unixLis, register, grpc.Creds(peercred.NewUnixTransportCredentials()),
		grpc.ChainUnaryInterceptor(peercred.UnixCredentialsUnaryInterceptor()))
	unixAdapter, err := sdkunix.Connect(context.Background(), platform.NewOptions(platform.WithUnixSocket(socket)))
	unixConn := connection(t, unixAdapter, err)

	overConn := func(name string, conn grpc.ClientConnInterface) barrierTransport {
		client := platformv1.NewTenantServiceClient(conn)
		return barrierTransport{
			name: name,
			init: func(tenantID string, secret []byte) (string, codes.Code) {
				resp, err := client.InitTenantBarrier(context.Background(),
					&platformv1.InitTenantBarrierRequest{TenantId: tenantID, Passphrase: bytes.Clone(secret)})
				return prototext.Format(resp) + fmt.Sprint(err), status.Code(err)
			},
			unseal: func(tenantID string, secret []byte) (string, codes.Code) {
				resp, err := client.UnsealTenantBarrier(context.Background(),
					&platformv1.UnsealTenantBarrierRequest{TenantId: tenantID, Key: bytes.Clone(secret)})
				return prototext.Format(resp) + fmt.Sprint(err), status.Code(err)
			},
		}
	}

	router := h.restRouter(t)
	return []barrierTransport{
		overConn("gRPC", grpcConn),
		overConn("Unix socket", unixConn),
		overConn("QUIC", quicConn),
		overConn("MCP", connectTenantMCP(t, h, paritySystemTenant)),
		{
			name: "REST",
			init: func(tenantID string, secret []byte) (string, codes.Code) {
				body, err := json.Marshal(restapi.InitTenantBarrierRequest{Passphrase: secret})
				require.NoError(t, err)
				return postBarrier(router, tenantID, "init", string(body))
			},
			unseal: func(tenantID string, secret []byte) (string, codes.Code) {
				body, err := json.Marshal(restapi.UnsealTenantBarrierRequest{Key: secret})
				require.NoError(t, err)
				return postBarrier(router, tenantID, "unseal", string(body))
			},
		},
	}
}

// postBarrier posts body to a barrier route of the daemon REST server as the
// system tenant. The code is the gRPC one the HTTP status stands for.
func postBarrier(router http.Handler, tenantID, action, body string) (string, codes.Code) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/"+tenantID+"/barrier/"+action, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+paritySystemTenant)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	reply := rec.Body.String() + fmt.Sprint(rec.Header())
	switch rec.Code {
	case http.StatusOK:
		return reply, codes.OK
	case http.StatusBadRequest:
		return reply, codes.InvalidArgument
	case http.StatusNotFound:
		return reply, codes.NotFound
	case http.StatusInternalServerError:
		return reply, codes.Internal
	default:
		return reply, codes.Unknown
	}
}

// TestTenantBarrier_PassphraseOnEveryTransport: the operator's passphrase
// reaches the barrier backend byte for byte on every transport, for the init
// and for the unseal, and an init without one is refused before the backend.
func TestTenantBarrier_PassphraseOnEveryTransport(t *testing.T) {
	h := newTenantParityHarness(t)
	b := h.id(parityTenantB)

	for _, tr := range barrierTransports(t, h) {
		t.Run(tr.name, func(t *testing.T) {
			passphrase := []byte("p\x00ss\xff\n over " + tr.name)

			reply, code := tr.init(b, passphrase)
			require.Equal(t, codes.OK, code, reply)
			assert.Equal(t, string(passphrase), h.barriers.initSecret(b))

			require.NoError(t, h.manager.SealTenantBarrier(context.Background(), b))
			reply, code = tr.unseal(b, passphrase)
			require.Equal(t, codes.OK, code, reply)
			assert.Equal(t, string(passphrase), h.barriers.unsealSecret(b))
			assert.Equal(t, "unsealed", h.barriers.state(b))

			calls := h.barriers.callsFor(b)
			reply, code = tr.init(b, nil)
			assert.Equal(t, codes.InvalidArgument, code, reply)
			assert.Contains(t, reply, "a passphrase is required to initialize the barrier")
			assert.Equal(t, calls, h.barriers.callsFor(b), "the barrier backend is not called")
		})
	}
}

// TestTenantBarrier_PassphraseReachesNoLogOrReply: no reply and no log line
// carries the passphrase, whether the call succeeds, is refused, fails in the
// backend or cannot be decoded, and the server wipes the buffers it was sent.
func TestTenantBarrier_PassphraseReachesNoLogOrReply(t *testing.T) {
	const secret = "correct horse barrier staple"
	logs := &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	previous := slog.Default()
	slog.SetDefault(logger)
	t.Cleanup(func() { slog.SetDefault(previous) })

	h := newLoggedTenantParityHarness(t, logger)
	b := h.id(parityTenantB)

	for _, tr := range barrierTransports(t, h) {
		for action, call := range map[string]barrierCall{"init": tr.init, "unseal": tr.unseal} {
			t.Run(tr.name+"/"+action, func(t *testing.T) {
				reply, code := call(b, []byte(secret))
				require.Equal(t, codes.OK, code, reply)
				assertNoSecret(t, "reply", reply, secret)

				reply, code = call(parityGhostTenant, []byte(secret))
				assert.Equal(t, codes.NotFound, code, reply)
				assertNoSecret(t, "refusal", reply, secret)

				h.barriers.fail(errors.New("barrier backend lost"))
				defer h.barriers.fail(nil)
				reply, code = call(b, []byte(secret))
				assert.Equal(t, codes.Internal, code, reply)
				assertNoSecret(t, "failure", reply, secret)
			})
		}
	}

	t.Run("REST/malformed", func(t *testing.T) {
		router := h.restRouter(t)
		for _, body := range []string{
			`{"passphrase":"` + secret + `"}`, `{"key":"` + secret + `"}`,
			`{"passphrase":{"` + secret + `":1}}`, secret,
		} {
			for _, action := range []string{"init", "unseal"} {
				reply, _ := postBarrier(router, b, action, body)
				assertNoSecret(t, "reply to "+action, reply, secret)
			}
		}
		// The first byte of a secret sent bare is a part of it.
		reply, code := postBarrier(router, b, "init", secret)
		assert.Equal(t, codes.InvalidArgument, code)
		assert.NotContains(t, reply, "'"+secret[:1]+"'")
	})

	t.Run("MCP/malformed", func(t *testing.T) {
		for tool, field := range map[string]string{
			"platform_tenant_barrier_init": "passphrase", "platform_tenant_barrier_unseal": "key",
		} {
			_, err := h.tools.ExecuteTool(mcpTokenCtx(h.id(paritySystemTenant), "tenant:write"), tool,
				map[string]interface{}{"tenant_id": b, field: secret})
			require.Error(t, err)
			assertNoSecret(t, "refusal", err.Error(), secret)
		}
	})

	t.Run("QUIC/malformed", func(t *testing.T) {
		handler := newTestQUICServiceHandler(logging.NewFromSlog(logger))
		handler.SetTenantGRPCServer(h.server)
		for _, sub := range []byte{quicwire.TenantBarrierSubInit, quicwire.TenantBarrierSubUnseal} {
			payload := append([]byte{sub}, secret...)
			resp := handler.handleTenantBarrierCategory(tokenCallerContext(h.id(paritySystemTenant)),
				&quicwire.Request{Opcode: quicwire.OpTenantBarrierCategory, Payload: payload})
			assert.NotEqual(t, quicwire.StatusOK, resp.Status)
			assert.Contains(t, string(resp.Payload), ErrTenantBarrierSecretDecode{}.Error())
			assertNoSecret(t, "refusal", string(resp.Payload), secret)
			assert.Equal(t, make([]byte, len(secret)), payload[1:], "the payload is wiped")
		}
	})

	t.Run("the server wipes the request", func(t *testing.T) {
		ctx := tokenCallerContext(h.id(paritySystemTenant))
		for _, tenantID := range []string{b, parityGhostTenant} {
			sent := []byte(secret)
			initReq := &platformv1.InitTenantBarrierRequest{TenantId: tenantID, Passphrase: sent}
			_, _ = h.server.InitTenantBarrier(ctx, initReq)
			assert.Equal(t, make([]byte, len(secret)), sent)
			assert.Empty(t, initReq.GetPassphrase())

			sent = []byte(secret)
			unsealReq := &platformv1.UnsealTenantBarrierRequest{TenantId: tenantID, Key: sent}
			_, _ = h.server.UnsealTenantBarrier(ctx, unsealReq)
			assert.Equal(t, make([]byte, len(secret)), sent)
			assert.Empty(t, unsealReq.GetKey())
		}
	})

	assert.NotEmpty(t, logs.String(), "the server logs to the captured logger")
	assertNoSecret(t, "log", logs.String(), secret)
}

// assertNoSecret asserts text holds secret in none of the forms a log or an
// error would print it in.
func assertNoSecret(t *testing.T, what, text, secret string) {
	t.Helper()
	for form, value := range map[string]string{
		"plain":       secret,
		"base64":      strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(secret)), "="),
		"hex":         hex.EncodeToString([]byte(secret)),
		"byte values": strings.Trim(fmt.Sprintf("%d", []byte(secret)), "[]"),
	} {
		assert.False(t, strings.Contains(text, value), "the %s holds the passphrase (%s): %s", what, form, text)
	}
}

// syncBuffer is a log destination the servers' goroutines write to.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

var _ io.Writer = (*syncBuffer)(nil)

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *memoryTenantBarriers) initSecret(tenantID string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.inits[tenantID]
}

func (b *memoryTenantBarriers) unsealSecret(tenantID string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.unseals[tenantID]
}

// fail makes init and unseal answer err, or succeed again when it is nil.
func (b *memoryTenantBarriers) fail(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.err = err
}
