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

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// newQEMUMachine creates a machine of tenant-a on the QEMU orchestrator, wired
// to the daemon's tenant-bound generator. The host tools a create runs do
// nothing, and the machine is not started, so its owner is told that it does
// not run.
func newQEMUMachine(t *testing.T) (*compute.QEMUOrchestrator, string) {
	t.Helper()
	orchestrator, machine, _ := newQEMUMachineWithManifest(t)
	return orchestrator, machine
}

// newQEMUMachineWithManifest is newQEMUMachine with the path of the manifest
// of the machine's bundle.
func newQEMUMachineWithManifest(t *testing.T) (*compute.QEMUOrchestrator, string, string) {
	t.Helper()
	tenants := newVTPMTenantFixture(t)
	bundles := &bundleStore{probingVTPMService: tenants.inner, t: t, config: &vtpm.Config{BaseDir: tenants.baseDir}}
	generator, err := vtpm.NewGenerator(nil, bundles, nil)
	require.NoError(t, err)

	host := t.TempDir()
	for _, tool := range []string{"qemu-img", "swtpm", "swtpm_setup"} {
		require.NoError(t, os.WriteFile(filepath.Join(host, tool), []byte("#!/bin/sh\nexit 0\n"), 0700))
	}
	t.Setenv("PATH", host)
	firmware := func(name string) string {
		path := filepath.Join(host, name)
		require.NoError(t, os.WriteFile(path, []byte("firmware"), 0600))
		return path
	}
	config := compute.DefaultOrchestratorConfig(compute.ComputeTypeVM)
	config.WorkDir = t.TempDir()
	config.OVSSocketPath = filepath.Join(host, "ovsdb.sock")
	config.OVMFCode = firmware("OVMF_CODE.fd")
	config.OVMFCodeSecure = firmware("OVMF_CODE.secboot.fd")
	config.OVMFVars = firmware("OVMF_VARS.fd")
	orchestrator, err := compute.NewQEMUOrchestrator(config, logging.DefaultLogger())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, orchestrator.Close()) })
	orchestrator.SetVTPMGenerator(NewTenantVTPMGenerator(generator, callSystemTenant))

	machine, err := orchestrator.Create(callerOf(vtpmTenantA)["gRPC"], &entities.DeviceProfile{Name: "machine-a"})
	require.NoError(t, err)
	require.Equal(t, "machine-"+vtpmTenantA, machine.Metadata["vtpm_bundle_id"])
	return orchestrator, machine.ID, filepath.Join(bundles.config.BundlePath(machine.Metadata["vtpm_bundle_id"]), "manifest.json")
}

// attestCall asks for the attestation of a machine, or for its verification,
// as a caller of tenant.
type attestCall func(t *testing.T, tenant, machine string) vtpmAnswer

// attestCalls returns both verbs on every transport.
func attestCalls(t *testing.T, orchestrator compute.Orchestrator) map[string]attestCall {
	t.Helper()
	service := NewComputeGRPCService(logging.DefaultLogger(), orchestrator)
	quote, signature, nonce := []byte("quote"), []byte("signature"), []byte("nonce")
	attest := func(id string) *platformv1.AttestVMRequest {
		return &platformv1.AttestVMRequest{VmId: id, Nonce: nonce}
	}
	verify := func(id string) *platformv1.VerifyVMAttestationRequest {
		return &platformv1.VerifyVMAttestationRequest{VmId: id, Quote: quote, Signature: signature, Nonce: nonce}
	}

	quicHandler := newTestQUICServiceHandler(logging.DefaultLogger())
	quicHandler.SetComputeGRPCService(service)
	overQUIC := func(opcode byte, request func(id string) any) attestCall {
		return func(t *testing.T, tenant, machine string) vtpmAnswer {
			t.Helper()
			payload, err := quicwire.EncodePayload(request(machine))
			require.NoError(t, err)
			resp := quicHandler.handleVMServiceOperation(callerOf(tenant)["QUIC"], &quicwire.Request{
				Opcode: quicwire.OpVMExtendedCategory, Payload: append([]byte{opcode}, payload...),
			})
			code := codes.Unknown
			switch resp.Status {
			case quicwire.StatusNotFound:
				code = codes.NotFound
			case quicwire.StatusInternalError:
				code = codes.Internal
			}
			return vtpmAnswer{code: code, text: string(resp.Payload)}
		}
	}

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{ComputeOrchestrator: orchestrator})
	overMCP := func(tool string, args map[string]any) attestCall {
		return func(t *testing.T, tenant, machine string) vtpmAnswer {
			t.Helper()
			args["vm_id"] = machine
			resp, _ := callMCPToolAs(t, provider, "vm:read", tenant, tool, args)
			require.NotNil(t, resp.Error)
			code := codes.Unknown
			switch resp.Error.Code {
			case mcpwire.NotFound:
				code = codes.NotFound
			case mcpwire.InternalError:
				code = codes.Internal
			}
			return vtpmAnswer{code: code, text: resp.Error.Message}
		}
	}

	ca := newClientCAs(t)
	guard := restapi.NewScopeGuard(nil, newTestMTLSPeerAuthenticator(t, ca.pool), slog.Default())
	router := mux.NewRouter()
	restapi.NewComputeHandlers(service, guard, slog.Default()).RegisterRoutes(router)
	encoded := base64.StdEncoding.EncodeToString
	overREST := func(path string, body map[string]string) attestCall {
		return func(t *testing.T, tenant, machine string) vtpmAnswer {
			t.Helper()
			data, err := json.Marshal(body)
			require.NoError(t, err)
			cert := ca.issue(t, tenant)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/compute/vms/"+machine+path, strings.NewReader(string(data)))
			req.TLS = &tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert, ca.cert}},
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			code := codes.Unknown
			switch rec.Code {
			case http.StatusNotFound:
				code = codes.NotFound
			case http.StatusInternalServerError:
				code = codes.Internal
			}
			return vtpmAnswer{code: code, text: bodyTimestamp.ReplaceAllString(rec.Body.String(), "")}
		}
	}
	evidence := map[string]string{"quote": encoded(quote), "signature": encoded(signature), "nonce": encoded(nonce)}

	return map[string]attestCall{
		"gRPC attest": func(_ *testing.T, tenant, machine string) vtpmAnswer {
			return errorAnswer(service.AttestVM(callerOf(tenant)["gRPC"], attest(machine)))
		},
		"gRPC verify": func(_ *testing.T, tenant, machine string) vtpmAnswer {
			return errorAnswer(service.VerifyVMAttestation(callerOf(tenant)["gRPC"], verify(machine)))
		},
		"QUIC attest": overQUIC(quicwire.OpVMAttest, func(id string) any { return attest(id) }),
		"QUIC verify": overQUIC(quicwire.OpVMVerifyAttest, func(id string) any { return verify(id) }),
		"MCP attest":  overMCP("vm_attest", map[string]any{"nonce": encoded(nonce)}),
		"MCP verify": overMCP("vm_attest_verify", map[string]any{
			"quote": encoded(quote), "signature": encoded(signature), "nonce": encoded(nonce),
		}),
		"REST attest": overREST("/attest", map[string]string{"nonce": encoded(nonce)}),
		"REST verify": overREST("/attest/verify", evidence),
	}
}

// A bundle that cannot be read is a fault of the server on every transport, not
// a machine that does not exist. Another tenant learns nothing of it, and a
// bundle that is gone is answered like an absent machine.
func TestAttestMachine_UnreadableBundleIsNotAbsent(t *testing.T) {
	orchestrator, machine, manifest := newQEMUMachineWithManifest(t)
	calls := attestCalls(t, orchestrator)
	service := NewComputeGRPCService(logging.DefaultLogger(), orchestrator)
	start := func() vtpmAnswer {
		return errorAnswer(service.StartVM(callerOf(vtpmTenantA)["gRPC"], &platformv1.StartVMRequest{Id: machine}))
	}
	good, err := os.ReadFile(manifest)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(manifest, good[:len(good)/2], 0600))
	for name, call := range calls {
		answer := call(t, vtpmTenantA, machine)
		assert.Equal(t, codes.Internal, answer.code, "%s: %s", name, answer.text)
		assert.Contains(t, answer.text, compute.ErrVTPMBundleUnreadable.Error(), name)
		answer = call(t, vtpmTenantB, machine)
		assert.Equal(t, codes.NotFound, answer.code, "%s: %s", name, answer.text)
	}
	assert.Equal(t, codes.Internal, start().code)

	require.NoError(t, os.RemoveAll(filepath.Dir(manifest)))
	for name, call := range calls {
		answer := call(t, vtpmTenantA, machine)
		assert.Equal(t, codes.NotFound, answer.code, "%s: %s", name, answer.text)
	}
	refused := start()
	assert.Equal(t, codes.FailedPrecondition, refused.code)
	assert.Contains(t, refused.text, compute.ErrVTPMBundleChanged.Error())
}

// TestAttestMachine_OtherTenantsMachineNotFound: on every transport, the
// machine of another tenant is attested and verified with the answer for a
// machine that does not exist, for the system administrator too. The machine's
// own tenant gets past that check.
func TestAttestMachine_OtherTenantsMachineNotFound(t *testing.T) {
	orchestrator, machine := newQEMUMachine(t)
	const absent = "absent"
	for name, call := range attestCalls(t, orchestrator) {
		for _, tenant := range []string{vtpmTenantB, callSystemTenant} {
			t.Run(name+" by "+tenant, func(t *testing.T) {
				unknown := call(t, tenant, absent)
				require.Equal(t, codes.NotFound, unknown.code, unknown.text)
				answer := call(t, tenant, machine)
				answer.text = strings.ReplaceAll(answer.text, machine, absent)
				assert.Equal(t, unknown, answer)
			})
		}
		t.Run(name+" by the owner", func(t *testing.T) {
			answer := call(t, vtpmTenantA, machine)
			assert.NotEqual(t, codes.NotFound, answer.code, answer.text)
			assert.Contains(t, answer.text, compute.ErrInstanceNotRunning.Error())
		})
	}
	service := NewComputeGRPCService(logging.DefaultLogger(), orchestrator)
	for who, ctx := range map[string]context.Context{"the operator": operatorContext(), "no identity": context.Background()} {
		_, known := service.AttestVM(ctx, &platformv1.AttestVMRequest{VmId: machine})
		_, unknown := service.AttestVM(ctx, &platformv1.AttestVMRequest{VmId: absent})
		assert.Equal(t, errorAnswer(nil, unknown), errorAnswer(nil, known), who)
	}
}
