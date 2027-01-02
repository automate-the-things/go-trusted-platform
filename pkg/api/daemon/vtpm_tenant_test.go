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
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	webvtpm "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/vtpm"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

const (
	vtpmTenantA = "tenant-a"
	vtpmTenantB = "tenant-b"
)

// vtpmAnswer is what a transport answers to one call.
type vtpmAnswer struct {
	code codes.Code
	text string
}

// vtpmTarget names the things a call is about.
type vtpmTarget struct {
	bundle, template string
	archive          []byte
}

// vtpmCall makes one call on one transport.
type vtpmCall func(ctx context.Context, target vtpmTarget) vtpmAnswer

// vtpmTenantFixture is a vTPM service on a directory of its own, behind the
// tenant service the daemon gives the transports. tenant-a owns the bundle
// "vm-a" and the template "base-a"; every tenant owns a bundle "probe-<tenant>".
type vtpmTenantFixture struct {
	real    *vtpm.Service
	service vtpm.VTPMService
	inner   *probingVTPMService
	baseDir string
	archive []byte
}

// probingVTPMService records the tenant a create is bound to. The tenant of a
// context is private to pkg/vtpm, so it is found by the probe bundle the
// context may read.
type probingVTPMService struct {
	vtpm.VTPMService
	bound []string
}

func (s *probingVTPMService) probe(ctx context.Context) {
	for _, tenant := range []string{vtpmTenantA, vtpmTenantB, callSystemTenant} {
		if _, err := s.GetBundle(ctx, "probe-"+tenant); err == nil {
			s.bound = append(s.bound, tenant)
		}
	}
}

func (s *probingVTPMService) CreateBundle(ctx context.Context, _ *vtpm.CreateBundleOptions) (*vtpm.Bundle, error) {
	s.probe(ctx)
	return &vtpm.Bundle{ID: "new", Manifest: &vtpm.Manifest{ID: "new"}}, nil
}

func (s *probingVTPMService) CreateTemplate(ctx context.Context, _ *vtpm.CreateTemplateOptions) (*vtpm.Template, error) {
	s.probe(ctx)
	return &vtpm.Template{ID: "new"}, nil
}

func newVTPMTenantFixture(t *testing.T) *vtpmTenantFixture {
	t.Helper()
	// No swtpm is found, so a call that reaches the emulator fails at once.
	t.Setenv("PATH", t.TempDir())
	cfg := &vtpm.Config{BaseDir: t.TempDir()}
	real, err := vtpm.NewService(cfg, nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, real.Close()) })

	writeOwnedManifest(t, cfg.BundlePath("vm-a"), "vm-a", vtpmTenantA, vtpm.BundleModePreAssigned)
	writeOwnedManifest(t, cfg.TemplatePath(vtpmTenantA, "base-a"), "base-a", vtpmTenantA, vtpm.BundleModeTemplate)
	for _, tenant := range []string{vtpmTenantA, vtpmTenantB, callSystemTenant} {
		id := "probe-" + tenant
		writeOwnedManifest(t, cfg.BundlePath(id), id, tenant, vtpm.BundleModePreAssigned)
	}
	inner := &probingVTPMService{VTPMService: real}
	fixture := &vtpmTenantFixture{real: real, inner: inner, baseDir: cfg.BaseDir, service: newTenantVTPMService(inner, callSystemTenant)}

	var archive bytes.Buffer
	require.NoError(t, fixture.service.ExportBundle(callerOf(vtpmTenantA)["gRPC"], "vm-a", &archive))
	fixture.archive = archive.Bytes()
	return fixture
}

func writeOwnedManifest(t *testing.T, dir, id, tenantID string, mode vtpm.BundleMode) {
	t.Helper()
	for _, sub := range []string{"tpm", "ovmf"} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, sub), 0700))
	}
	data, err := json.Marshal(&vtpm.Manifest{
		Version: vtpm.ManifestVersion, ID: id, TenantID: tenantID, Mode: mode, Hostname: id,
		EKAlgorithm: vtpm.EKAlgorithmRSA, CreatedAt: time.Now(), Checksums: map[string]string{},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0600))
}

// transports are the calls of each transport, by the name of the service
// method they reach.
func (f *vtpmTenantFixture) transports(t *testing.T) map[string]map[string]vtpmCall {
	t.Helper()
	return map[string]map[string]vtpmCall{
		"gRPC": grpcVTPMCalls(f.service),
		"QUIC": quicVTPMCalls(t, f.service),
		"MCP":  mcpVTPMCalls(f.service),
		"REST": restVTPMCalls(f.service),
		"web":  webVTPMCalls(f.service),
	}
}

// vtpmCallers returns the caller of each transport for one tenant.
func vtpmCallers(tenantID string) map[string]context.Context {
	callers := callerOf(tenantID)
	callers["web"] = callers["REST"]
	return callers
}

// errorAnswer reads the code of an error the way gRPC and the MCP server do. An
// error the transport did not map has the code Unknown.
func errorAnswer(value any, err error) vtpmAnswer {
	if err == nil {
		text, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			return vtpmAnswer{code: codes.Unknown, text: marshalErr.Error()}
		}
		return vtpmAnswer{code: codes.OK, text: string(text)}
	}
	return vtpmAnswer{code: status.Code(err), text: err.Error()}
}

func grpcAnswer[Req, Resp any](call func(context.Context, *Req) (*Resp, error), request func(vtpmTarget) *Req) vtpmCall {
	return func(ctx context.Context, target vtpmTarget) vtpmAnswer {
		resp, err := call(ctx, request(target))
		return errorAnswer(resp, err)
	}
}

func grpcVTPMCalls(svc vtpm.VTPMService) map[string]vtpmCall {
	s := NewVTPMServiceServer(svc, slog.New(slog.DiscardHandler))
	return map[string]vtpmCall{
		"CreateBundle": grpcAnswer(s.CreateBundle, func(vtpmTarget) *platformv1.CreateBundleRequest {
			return &platformv1.CreateBundleRequest{Options: &platformv1.CreateBundleOptions{Hostname: "vm"}}
		}),
		"GetBundle": grpcAnswer(s.GetBundle, func(g vtpmTarget) *platformv1.GetBundleRequest {
			return &platformv1.GetBundleRequest{Id: g.bundle}
		}),
		"DeleteBundle": grpcAnswer(s.DeleteBundle, func(g vtpmTarget) *platformv1.DeleteBundleRequest {
			return &platformv1.DeleteBundleRequest{Id: g.bundle}
		}),
		"ListBundles": grpcAnswer(s.ListBundles, func(vtpmTarget) *platformv1.ListBundlesRequest {
			return &platformv1.ListBundlesRequest{}
		}),
		"CreateTemplate": grpcAnswer(s.CreateTemplate, func(vtpmTarget) *platformv1.CreateTemplateRequest {
			return &platformv1.CreateTemplateRequest{Options: &platformv1.CreateTemplateOptions{Id: "new"}}
		}),
		"CloneTemplate": grpcAnswer(s.CloneTemplate, func(g vtpmTarget) *platformv1.CloneTemplateRequest {
			return &platformv1.CloneTemplateRequest{Options: &platformv1.CloneOptions{TemplateId: g.template, Hostname: "vm"}}
		}),
		"GetTemplate": grpcAnswer(s.GetTemplate, func(g vtpmTarget) *platformv1.GetTemplateRequest {
			return &platformv1.GetTemplateRequest{Id: g.template}
		}),
		"DeleteTemplate": grpcAnswer(s.DeleteTemplate, func(g vtpmTarget) *platformv1.DeleteTemplateRequest {
			return &platformv1.DeleteTemplateRequest{Id: g.template}
		}),
		"ListTemplates": grpcAnswer(s.ListTemplates, func(vtpmTarget) *platformv1.ListTemplatesRequest {
			return &platformv1.ListTemplatesRequest{}
		}),
		"ExportBundle": func(ctx context.Context, g vtpmTarget) vtpmAnswer {
			return errorAnswer(nil, s.ExportBundle(&platformv1.ExportBundleRequest{Id: g.bundle}, &mockExportStream{ctx: ctx}))
		},
		"ImportBundle": func(ctx context.Context, g vtpmTarget) vtpmAnswer {
			return errorAnswer(nil, s.ImportBundle(&mockImportStream{ctx: ctx, chunks: [][]byte{g.archive}}))
		},
		"ValidateBundle": grpcAnswer(s.ValidateBundle, func(g vtpmTarget) *platformv1.ValidateBundleRequest {
			return &platformv1.ValidateBundleRequest{Id: g.bundle}
		}),
		"Start": grpcAnswer(s.StartVTPM, func(g vtpmTarget) *platformv1.StartVTPMRequest {
			return &platformv1.StartVTPMRequest{BundleId: g.bundle}
		}),
		"Stop": grpcAnswer(s.StopVTPM, func(g vtpmTarget) *platformv1.StopVTPMRequest {
			return &platformv1.StopVTPMRequest{BundleId: g.bundle}
		}),
		"IsRunning": grpcAnswer(s.IsVTPMRunning, func(g vtpmTarget) *platformv1.IsVTPMRunningRequest {
			return &platformv1.IsVTPMRunningRequest{BundleId: g.bundle}
		}),
		"Quote": grpcAnswer(s.QuoteVTPM, func(g vtpmTarget) *platformv1.QuoteVTPMRequest {
			return &platformv1.QuoteVTPMRequest{BundleId: g.bundle, Nonce: []byte("nonce")}
		}),
		"Seal": grpcAnswer(s.SealVTPM, func(g vtpmTarget) *platformv1.SealVTPMRequest {
			return &platformv1.SealVTPMRequest{BundleId: g.bundle, Data: []byte("data")}
		}),
		"Unseal": grpcAnswer(s.UnsealVTPM, func(g vtpmTarget) *platformv1.UnsealVTPMRequest {
			return &platformv1.UnsealVTPMRequest{BundleId: g.bundle, SealedData: []byte("sealed")}
		}),
		"ExtendPCR": grpcAnswer(s.ExtendVTPMPCR, func(g vtpmTarget) *platformv1.ExtendVTPMPCRRequest {
			return &platformv1.ExtendVTPMPCRRequest{BundleId: g.bundle, PcrIndex: 16, Data: []byte("data")}
		}),
		"ReadPCR": grpcAnswer(s.ReadVTPMPCR, func(g vtpmTarget) *platformv1.ReadVTPMPCRRequest {
			return &platformv1.ReadVTPMPCRRequest{BundleId: g.bundle, PcrIndex: 16}
		}),
		"GetBundlePath": grpcAnswer(s.GetBundlePath, func(g vtpmTarget) *platformv1.GetBundlePathRequest {
			return &platformv1.GetBundlePathRequest{Id: g.bundle}
		}),
		"GetTPMSocketPath": grpcAnswer(s.GetTPMSocketPath, func(g vtpmTarget) *platformv1.GetTPMSocketPathRequest {
			return &platformv1.GetTPMSocketPathRequest{Id: g.bundle}
		}),
		"GetNVRAMPath": grpcAnswer(s.GetNVRAMPath, func(g vtpmTarget) *platformv1.GetNVRAMPathRequest {
			return &platformv1.GetNVRAMPathRequest{Id: g.bundle}
		}),
	}
}

func quicVTPMCalls(t *testing.T, svc vtpm.VTPMService) map[string]vtpmCall {
	t.Helper()
	h := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICVTPMService(svc))
	call := func(opcode byte, request func(vtpmTarget) any) vtpmCall {
		return func(ctx context.Context, target vtpmTarget) vtpmAnswer {
			payload, err := quicwire.EncodePayload(request(target))
			if err != nil {
				return vtpmAnswer{code: codes.Unknown, text: err.Error()}
			}
			resp := h.handleVTPMOperation(ctx, &quicwire.Request{Opcode: opcode, Payload: payload})
			code := codes.Unknown
			switch resp.Status {
			case quicwire.StatusOK:
				code = codes.OK
			case quicwire.StatusNotFound:
				code = codes.NotFound
			case quicwire.StatusPermissionDenied:
				code = codes.PermissionDenied
			case quicwire.StatusInternalError:
				code = codes.Internal
			}
			return vtpmAnswer{code: code, text: string(resp.Payload)}
		}
	}
	path := func(g vtpmTarget) any { return VTPMGetPathRequest{ID: g.bundle} }
	return map[string]vtpmCall{
		"CreateBundle":   call(quicwire.OpVTPMCreate, func(vtpmTarget) any { return VTPMCreateRequest{Hostname: "vm", EKAlgorithm: "RSA"} }),
		"GetBundle":      call(quicwire.OpVTPMGetBundle, func(g vtpmTarget) any { return VTPMGetBundleRequest{ID: g.bundle} }),
		"DeleteBundle":   call(quicwire.OpVTPMDelete, func(g vtpmTarget) any { return VTPMDeleteRequest{BundleID: g.bundle} }),
		"ListBundles":    call(quicwire.OpVTPMList, func(vtpmTarget) any { return VTPMListRequest{} }),
		"CreateTemplate": call(quicwire.OpVTPMCreateTemplate, func(vtpmTarget) any { return VTPMCreateTemplateRequest{ID: "new", EKAlgorithm: "RSA"} }),
		"CloneTemplate": call(quicwire.OpVTPMCloneTemplate, func(g vtpmTarget) any {
			return VTPMCloneTemplateRequest{TemplateID: g.template, Hostname: "vm"}
		}),
		"GetTemplate":    call(quicwire.OpVTPMGetTemplate, func(g vtpmTarget) any { return VTPMGetTemplateRequest{ID: g.template} }),
		"DeleteTemplate": call(quicwire.OpVTPMDeleteTemplate, func(g vtpmTarget) any { return VTPMDeleteTemplateRequest{ID: g.template} }),
		"ListTemplates":  call(quicwire.OpVTPMListTemplates, func(vtpmTarget) any { return VTPMListTemplatesRequest{} }),
		"ExportBundle":   call(quicwire.OpVTPMExportBundle, func(g vtpmTarget) any { return VTPMExportBundleRequest{ID: g.bundle} }),
		"ImportBundle":   call(quicwire.OpVTPMImportBundle, func(g vtpmTarget) any { return VTPMImportBundleRequest{Data: g.archive} }),
		"ValidateBundle": call(quicwire.OpVTPMValidateBundle, func(g vtpmTarget) any { return VTPMValidateBundleRequest{ID: g.bundle} }),
		"Start":          call(quicwire.OpVTPMStart, func(g vtpmTarget) any { return VTPMStartRequest{BundleID: g.bundle} }),
		"Stop":           call(quicwire.OpVTPMStop, func(g vtpmTarget) any { return VTPMStopRequest{BundleID: g.bundle} }),
		"IsRunning":      call(quicwire.OpVTPMIsRunning, func(g vtpmTarget) any { return VTPMIsRunningRequest{BundleID: g.bundle} }),
		"state":          call(quicwire.OpVTPMGetState, func(g vtpmTarget) any { return VTPMGetBundleRequest{ID: g.bundle} }),
		"Quote":          call(quicwire.OpVTPMQuote, func(g vtpmTarget) any { return VTPMQuoteRequest{BundleID: g.bundle, Nonce: []byte("nonce")} }),
		"Seal":           call(quicwire.OpVTPMSeal, func(g vtpmTarget) any { return VTPMSealRequest{BundleID: g.bundle, Data: []byte("data")} }),
		"Unseal":         call(quicwire.OpVTPMUnseal, func(g vtpmTarget) any { return VTPMUnsealRequest{BundleID: g.bundle, SealedData: []byte("sealed")} }),
		"ExtendPCR": call(quicwire.OpVTPMExtendPCR, func(g vtpmTarget) any {
			return VTPMExtendPCRRequest{BundleID: g.bundle, PCRIndex: 16, Data: []byte("data")}
		}),
		"ReadPCR":          call(quicwire.OpVTPMReadPCR, func(g vtpmTarget) any { return VTPMReadPCRRequest{BundleID: g.bundle, PCRIndex: 16} }),
		"GetBundlePath":    call(quicwire.OpVTPMGetBundlePath, path),
		"GetTPMSocketPath": call(quicwire.OpVTPMGetSocketPath, path),
		"GetNVRAMPath":     call(quicwire.OpVTPMGetNVRAMPath, path),
	}
}

func mcpVTPMCalls(svc vtpm.VTPMService) map[string]vtpmCall {
	p := NewMCPServiceProvider(&MCPServiceProviderConfig{VTPMService: svc})
	bundle := func(call func(context.Context, string) (interface{}, error)) vtpmCall {
		return func(ctx context.Context, g vtpmTarget) vtpmAnswer { return errorAnswer(call(ctx, g.bundle)) }
	}
	return map[string]vtpmCall{
		"CreateBundle": func(ctx context.Context, _ vtpmTarget) vtpmAnswer {
			return errorAnswer(p.VTPMCreate(ctx, "vm", "RSA", false, nil))
		},
		"GetBundle": bundle(p.VTPMGet),
		"DeleteBundle": func(ctx context.Context, g vtpmTarget) vtpmAnswer {
			err := p.VTPMDelete(ctx, g.bundle)
			answer := errorAnswer(nil, err)
			// The MCP server classes this error; the test of the dispatcher
			// reads the code it sends.
			if _, absent := err.(vtpm.ErrBundleNotFound); absent {
				answer.code = codes.NotFound
			}
			return answer
		},
		"ListBundles": func(ctx context.Context, _ vtpmTarget) vtpmAnswer {
			return errorAnswer(p.VTPMList(ctx, nil))
		},
		"CreateTemplate": func(ctx context.Context, _ vtpmTarget) vtpmAnswer {
			return errorAnswer(p.VTPMCreateTemplate(ctx, "new", "", "RSA", false))
		},
		"CloneTemplate": func(ctx context.Context, g vtpmTarget) vtpmAnswer {
			return errorAnswer(p.VTPMCloneTemplate(ctx, g.template, "vm", nil))
		},
		"GetTemplate": func(ctx context.Context, g vtpmTarget) vtpmAnswer {
			return errorAnswer(p.VTPMGetTemplate(ctx, g.template))
		},
		"DeleteTemplate": func(ctx context.Context, g vtpmTarget) vtpmAnswer {
			return errorAnswer(nil, p.VTPMDeleteTemplate(ctx, g.template))
		},
		"ListTemplates": func(ctx context.Context, _ vtpmTarget) vtpmAnswer {
			return errorAnswer(p.VTPMListTemplates(ctx))
		},
		"ExportBundle": bundle(p.VTPMExport),
		"ImportBundle": func(ctx context.Context, g vtpmTarget) vtpmAnswer {
			return errorAnswer(p.VTPMImport(ctx, g.archive))
		},
		"ValidateBundle": bundle(p.VTPMValidate),
		"Start":          bundle(p.VTPMStart),
		"Stop": func(ctx context.Context, g vtpmTarget) vtpmAnswer {
			return errorAnswer(nil, p.VTPMStop(ctx, g.bundle))
		},
		"IsRunning": bundle(p.VTPMIsRunning),
		"Quote": func(ctx context.Context, g vtpmTarget) vtpmAnswer {
			return errorAnswer(p.VTPMQuote(ctx, g.bundle, []byte("nonce"), nil))
		},
		"Seal": func(ctx context.Context, g vtpmTarget) vtpmAnswer {
			return errorAnswer(p.VTPMSeal(ctx, g.bundle, []byte("data"), nil, ""))
		},
		"Unseal": func(ctx context.Context, g vtpmTarget) vtpmAnswer {
			return errorAnswer(p.VTPMUnseal(ctx, g.bundle, []byte("sealed"), ""))
		},
		"ExtendPCR": func(ctx context.Context, g vtpmTarget) vtpmAnswer {
			return errorAnswer(nil, p.VTPMExtendPCR(ctx, g.bundle, 16, []byte("data")))
		},
		"ReadPCR": func(ctx context.Context, g vtpmTarget) vtpmAnswer {
			return errorAnswer(p.VTPMReadPCR(ctx, g.bundle, 16))
		},
		"GetBundlePath":    bundle(p.VTPMGetBundlePath),
		"GetTPMSocketPath": bundle(p.VTPMGetTPMSocketPath),
		"GetNVRAMPath":     bundle(p.VTPMGetNVRAMPath),
	}
}

// httpVTPMCalls are the calls REST and the web service share; base is the path
// of the vTPM routes.
func httpVTPMCalls(router http.Handler, base string) (map[string]vtpmCall, func(method, path string, body any) vtpmCall) {
	call := func(method, path string, body any) vtpmCall {
		return func(ctx context.Context, g vtpmTarget) vtpmAnswer {
			var reader io.Reader = http.NoBody
			switch b := body.(type) {
			case nil:
			case archiveBody:
				reader = bytes.NewReader(g.archive)
			default:
				data, err := json.Marshal(b)
				if err != nil {
					return vtpmAnswer{code: codes.Unknown, text: err.Error()}
				}
				reader = bytes.NewReader(data)
			}
			target := base + strings.NewReplacer("{bundle}", g.bundle, "{template}", g.template).Replace(path)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, method, target, reader))
			code := codes.Unknown
			switch {
			case rec.Code < http.StatusMultipleChoices:
				code = codes.OK
			case rec.Code == http.StatusNotFound:
				code = codes.NotFound
			case rec.Code == http.StatusForbidden:
				code = codes.PermissionDenied
			case rec.Code == http.StatusInternalServerError:
				code = codes.Internal
			}
			return vtpmAnswer{code: code, text: bodyTimestamp.ReplaceAllString(rec.Body.String(), "")}
		}
	}
	data := base64.StdEncoding.EncodeToString([]byte("data"))
	return map[string]vtpmCall{
		"CreateBundle":     call(http.MethodPost, "/bundles", map[string]string{"mode": "pre-assigned", "hostname": "vm", "ek_algorithm": "RSA"}),
		"GetBundle":        call(http.MethodGet, "/bundles/{bundle}", nil),
		"DeleteBundle":     call(http.MethodDelete, "/bundles/{bundle}", nil),
		"ListBundles":      call(http.MethodGet, "/bundles", nil),
		"CreateTemplate":   call(http.MethodPost, "/templates", map[string]string{"id": "new", "ek_algorithm": "RSA"}),
		"CloneTemplate":    call(http.MethodPost, "/templates/{template}/clone", map[string]string{"hostname": "vm"}),
		"GetTemplate":      call(http.MethodGet, "/templates/{template}", nil),
		"DeleteTemplate":   call(http.MethodDelete, "/templates/{template}", nil),
		"ListTemplates":    call(http.MethodGet, "/templates", nil),
		"ExportBundle":     call(http.MethodGet, "/bundles/{bundle}/export", nil),
		"ImportBundle":     call(http.MethodPost, "/bundles/import", archiveBody{}),
		"ValidateBundle":   call(http.MethodPost, "/bundles/{bundle}/validate", nil),
		"Start":            call(http.MethodPost, "/bundles/{bundle}/start", nil),
		"Stop":             call(http.MethodPost, "/bundles/{bundle}/stop", nil),
		"IsRunning":        call(http.MethodGet, "/bundles/{bundle}/state", nil),
		"Quote":            call(http.MethodPost, "/bundles/{bundle}/quote", map[string]string{"nonce": data}),
		"Seal":             call(http.MethodPost, "/bundles/{bundle}/seal", map[string]string{"data": data}),
		"Unseal":           call(http.MethodPost, "/bundles/{bundle}/unseal", map[string]string{"sealed_data": data}),
		"GetBundlePath":    call(http.MethodGet, "/bundles/{bundle}/path", nil),
		"GetTPMSocketPath": call(http.MethodGet, "/bundles/{bundle}/tpm-socket", nil),
		"GetNVRAMPath":     call(http.MethodGet, "/bundles/{bundle}/nvram", nil),
	}, call
}

// bodyTimestamp is the time a REST body was made at.
var bodyTimestamp = regexp.MustCompile(`,"timestamp":"[^"]*"`)

// archiveBody stands for the package of the target as the body of a request.
type archiveBody struct{}

func restVTPMCalls(svc vtpm.VTPMService) map[string]vtpmCall {
	router := mux.NewRouter()
	rest.NewVTPMHandlers(svc, slog.New(slog.DiscardHandler)).RegisterRoutes(router)
	calls, call := httpVTPMCalls(router, "/api/v1/vtpm")
	calls["ReadPCR"] = call(http.MethodGet, "/bundles/{bundle}/pcr/16", nil)
	calls["ExtendPCR"] = call(http.MethodPost, "/bundles/{bundle}/pcr/16/extend", map[string]string{"data": "ZGF0YQ=="})
	return calls
}

func webVTPMCalls(svc vtpm.VTPMService) map[string]vtpmCall {
	router := mux.NewRouter()
	logger := logging.DefaultLogger()
	webvtpm.NewVTPMRouter(logger, svc, response.NewResponseWriter(logger, nil)).RegisterRoutes(router)
	calls, call := httpVTPMCalls(router, "/vtpm")
	calls["ReadPCR"] = call(http.MethodGet, "/bundles/{bundle}/pcrs?pcr_index=16", nil)
	calls["ExtendPCR"] = call(http.MethodPost, "/bundles/{bundle}/pcrs/extend", map[string]any{"pcr_index": 16, "data": "ZGF0YQ=="})
	return calls
}

// targetedVTPMVerb says whether a call names a bundle or a template.
func targetedVTPMVerb(name string) bool {
	switch name {
	case "CreateBundle", "ListBundles", "CreateTemplate", "ListTemplates", "ImportBundle":
		return false
	}
	return true
}

// Each transport has a call for every method of the vTPM service, so a method
// added to the service is missed here until its transports are tested.
func TestVTPMVerbs_EveryMethodIsTested(t *testing.T) {
	service := reflect.TypeFor[vtpm.VTPMService]()
	for transport, calls := range newVTPMTenantFixture(t).transports(t) {
		for i := range service.NumMethod() {
			name := service.Method(i).Name
			if name == "Close" || name == "HoldBundle" { // TestTenantVTPMService_HoldBundle
				continue
			}
			assert.Contains(t, calls, name, transport)
		}
	}
}

func TestTenantVTPMService_HoldBundle(t *testing.T) {
	f := newVTPMTenantFixture(t)
	runtime, release, err := f.service.HoldBundle(callerOf(vtpmTenantA)["gRPC"], "vm-a")
	require.NoError(t, err)
	defer release()
	assert.Equal(t, "vm-a", runtime.Binding.BundleID)
	assert.Equal(t, vtpmTenantA, runtime.Binding.TenantID)
	for who, ctx := range map[string]context.Context{"tenant": callerOf(vtpmTenantB)["gRPC"], "operator": operatorContext()} {
		_, _, err := f.service.HoldBundle(ctx, "vm-a")
		assert.ErrorIs(t, err, vtpm.ErrBundleNotFound{ID: "vm-a"}, who)
	}
	_, _, err = f.service.HoldBundle(context.Background(), "vm-a")
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestVTPMVerbs_EveryVerbIsHeldToTheTenant(t *testing.T) {
	assertVTPMTargetsHidden(t, vtpmTenantB)
}

// The system administrator reads another tenant's bundle no more than any other
// tenant does.
func TestVTPMVerbs_SystemAdministratorNotFound(t *testing.T) {
	assertVTPMTargetsHidden(t, callSystemTenant)
	f := newVTPMTenantFixture(t)
	for transport, calls := range f.transports(t) {
		for name, call := range calls {
			if !targetedVTPMVerb(name) {
				continue
			}
			t.Run("operator/"+transport+"/"+name, func(t *testing.T) {
				answer := call(operatorContext(), vtpmTarget{bundle: "vm-a", template: "base-a"})
				assert.Equal(t, codes.NotFound, answer.code, answer.text)
			})
		}
	}
}

// assertVTPMTargetsHidden checks that the tenant gets, for the things of
// tenant-a, the answer it gets for things that do not exist, while tenant-a is
// answered.
func assertVTPMTargetsHidden(t *testing.T, tenantID string) {
	t.Helper()
	f := newVTPMTenantFixture(t)
	others, owners := vtpmCallers(tenantID), vtpmCallers(vtpmTenantA)
	existing := vtpmTarget{bundle: "vm-a", template: "base-a", archive: f.archive}
	absent := vtpmTarget{bundle: "vm-x", template: "base-x"}
	for transport, calls := range f.transports(t) {
		for name, call := range calls {
			if !targetedVTPMVerb(name) {
				continue
			}
			t.Run(transport+"/"+name, func(t *testing.T) {
				answer := call(others[transport], existing)
				assert.Equal(t, codes.NotFound, answer.code, answer.text)
				if transport != "web" { // its errors carry an ID of their own
					unknown := call(others[transport], absent)
					names := strings.NewReplacer("vm-a", "vm-x", "base-a", "base-x")
					assert.Equal(t, unknown.text, names.Replace(answer.text), "the answer for a thing that does not exist")
				}
				if strings.HasPrefix(name, "Delete") {
					return
				}
				own := call(owners[transport], existing)
				assert.NotEqual(t, codes.NotFound, own.code, own.text)
				assert.NotEqual(t, codes.PermissionDenied, own.code, own.text)
			})
		}
		// The delete of another tenant left both in place.
		for _, name := range []string{"DeleteBundle", "DeleteTemplate"} {
			t.Run(transport+"/"+name+" by the owner", func(t *testing.T) {
				fixture := newVTPMTenantFixture(t)
				answer := fixture.transports(t)[transport][name](owners[transport], existing)
				assert.Equal(t, codes.OK, answer.code, answer.text)
			})
		}
	}
	_, err := f.service.GetBundle(owners["gRPC"], "vm-a")
	assert.NoError(t, err)
	_, err = f.service.GetTemplate(owners["gRPC"], "base-a")
	assert.NoError(t, err)
}

// A manifest that does not parse, or whose tenant is no text, names no owner,
// so no caller is told that the bundle is invalid: the validation could not
// run, on every transport.
func TestVTPMVerbs_ValidateWithAnUnknownOwnerIsAnError(t *testing.T) {
	f := newVTPMTenantFixture(t)
	manifests := map[string]string{
		"truncated":     `{"version":`,
		"other-version": `{"version":"99.0","tenant_id":7}`,
	}
	for id, manifest := range manifests {
		dir := f.real.GetBundlePath(id)
		require.NoError(t, os.MkdirAll(dir, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0600))
	}
	for transport, calls := range f.transports(t) {
		for _, tenant := range []string{vtpmTenantA, vtpmTenantB} {
			for id := range manifests {
				t.Run(transport+"/"+tenant+"/"+id, func(t *testing.T) {
					answer := calls["ValidateBundle"](vtpmCallers(tenant)[transport], vtpmTarget{bundle: id})
					assert.Equal(t, codes.Internal, answer.code, answer.text)
					assert.NotContains(t, answer.text, f.baseDir)
				})
			}
		}
	}
}

// The MCP server answers each tool for a bundle or template of another tenant,
// and for one that does not exist, with the JSON-RPC code of not found.
func TestMCPDispatcher_OtherTenantsVTPMIsNotFound(t *testing.T) {
	f := newVTPMTenantFixture(t)
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{VTPMService: f.service})
	data := base64.StdEncoding.EncodeToString([]byte("data"))
	tools := []struct {
		name, scope string
		args        map[string]any
	}{
		{"vtpm_get", "vtpm:read", nil},
		{"vtpm_delete", "vtpm:delete", nil},
		{"vtpm_validate", "vtpm:read", nil},
		{"vtpm_export", "vtpm:read", nil},
		{"vtpm_start", "vtpm:write", nil},
		{"vtpm_stop", "vtpm:write", nil},
		{"vtpm_is_running", "vtpm:read", nil},
		{"vtpm_quote", "vtpm:read", map[string]any{"nonce": data}},
		{"vtpm_seal", "vtpm:write", map[string]any{"data": data}},
		{"vtpm_unseal", "vtpm:read", map[string]any{"sealed": data}},
		{"vtpm_read_pcr", "vtpm:read", map[string]any{"pcr": 16}},
		{"vtpm_extend_pcr", "vtpm:write", map[string]any{"pcr": 16, "data": data}},
		{"vtpm_get_bundle_path", "vtpm:read", nil},
		{"vtpm_get_tpm_socket_path", "vtpm:read", nil},
		{"vtpm_get_nvram_path", "vtpm:read", nil},
		{"vtpm_template_get", "vtpm:read", nil},
		{"vtpm_template_delete", "vtpm:delete", nil},
		{"vtpm_template_clone", "vtpm:write", map[string]any{"hostname": "vm"}},
	}
	notFound := mcpwire.CodeForClass(codes.NotFound)
	require.NotEqual(t, mcpwire.InternalError, notFound)
	for _, tool := range tools {
		key, existing, absent := "name", "vm-a", "vm-x"
		if strings.HasPrefix(tool.name, "vtpm_template_") {
			key, existing, absent = "id", "base-a", "base-x"
		}
		if tool.name == "vtpm_template_clone" {
			key = "template_id"
		}
		for _, id := range []string{existing, absent} {
			t.Run(tool.name+"/"+id, func(t *testing.T) {
				args := map[string]any{key: id}
				maps.Copy(args, tool.args)
				resp, _ := callMCPToolAs(t, provider, tool.scope, vtpmTenantB, tool.name, args)
				assert.Equal(t, notFound, mcpToolErrorCode(t, resp), resp.Error.Message)
			})
		}
	}
}

func TestVTPMVerbs_ImportOfAnotherTenantsPackageRefused(t *testing.T) {
	f := newVTPMTenantFixture(t)
	target := vtpmTarget{archive: f.archive}
	require.NoError(t, f.service.DeleteBundle(callerOf(vtpmTenantA)["gRPC"], "vm-a"))
	for transport, calls := range f.transports(t) {
		for _, tenant := range []string{vtpmTenantB, callSystemTenant} {
			answer := calls["ImportBundle"](vtpmCallers(tenant)[transport], target)
			assert.Equal(t, codes.PermissionDenied, answer.code, "%s, %s: %s", transport, tenant, answer.text)
		}
		answer := calls["ImportBundle"](vtpmCallers(vtpmTenantA)[transport], target)
		assert.Equal(t, codes.OK, answer.code, "%s: %s", transport, answer.text)
		bundles, err := f.service.ListBundles(callerOf(vtpmTenantA)["gRPC"], nil)
		require.NoError(t, err)
		for _, b := range bundles {
			if b.ID != "probe-"+vtpmTenantA {
				require.NoError(t, f.service.DeleteBundle(callerOf(vtpmTenantA)["gRPC"], b.ID))
			}
		}
	}
}

func TestListBundles_OwnTenantOnly(t *testing.T) {
	f := newVTPMTenantFixture(t)
	for transport, calls := range f.transports(t) {
		t.Run(transport, func(t *testing.T) {
			ownerCtx, otherCtx := vtpmCallers(vtpmTenantA)[transport], vtpmCallers(vtpmTenantB)[transport]
			for verb, thing := range map[string]string{"ListBundles": "vm-a", "ListTemplates": "base-a"} {
				own, other := calls[verb](ownerCtx, vtpmTarget{}), calls[verb](otherCtx, vtpmTarget{})
				require.Equal(t, codes.OK, own.code, own.text)
				require.Equal(t, codes.OK, other.code, other.text)
				assert.Contains(t, own.text, thing, verb)
				assert.NotContains(t, own.text, "probe-"+vtpmTenantB, verb)
				assert.NotContains(t, other.text, thing, verb)
				assert.NotContains(t, other.text, "probe-"+vtpmTenantA, verb)
			}
			assert.Contains(t, calls["ListBundles"](otherCtx, vtpmTarget{}).text, "probe-"+vtpmTenantB)
		})
	}
}

// A QUIC list request with a limit and an offset gets that page of the bundles
// of its tenant and mode, and the request of a client that knows neither field
// gets them all.
func TestVTPMList_QUICPages(t *testing.T) {
	f := newVTPMTenantFixture(t)
	for i, tenant := range []string{vtpmTenantA, vtpmTenantB, vtpmTenantA, vtpmTenantB, vtpmTenantA} {
		id := fmt.Sprintf("page-%d", i)
		manifest, err := json.Marshal(&vtpm.Manifest{
			Version: vtpm.ManifestVersion, ID: id, TenantID: tenant, Mode: vtpm.BundleModeTemplate,
		})
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll(f.real.GetBundlePath(id), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(f.real.GetBundlePath(id), "manifest.json"), manifest, 0600))
	}
	h := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICVTPMService(f.service))
	list := func(request any) []string {
		t.Helper()
		payload, err := quicwire.EncodePayload(request)
		require.NoError(t, err)
		resp := h.handleVTPMOperation(vtpmCallers(vtpmTenantA)["QUIC"], &quicwire.Request{Opcode: quicwire.OpVTPMList, Payload: payload})
		require.Equal(t, quicwire.StatusOK, resp.Status)
		var answer VTPMListResponse
		require.NoError(t, quicwire.DecodePayload(resp.Payload, &answer))
		ids := []string{}
		for _, bundle := range answer.Bundles {
			ids = append(ids, bundle.ID)
		}
		assert.Equal(t, len(ids), answer.Total)
		return ids
	}

	mode := string(vtpm.BundleModeTemplate)
	own := []string{"page-0", "page-2", "page-4"}
	assert.Equal(t, own, list(struct{ Mode string }{mode}), "a request without the fields")
	assert.Equal(t, own[:2], list(VTPMListRequest{Mode: mode, Limit: 2}))
	assert.Equal(t, own[2:], list(VTPMListRequest{Mode: mode, Limit: 2, Offset: 2}))
	assert.Empty(t, list(VTPMListRequest{Mode: mode, Limit: 2, Offset: 4}))
}

func TestCloneTemplate_OtherTenantsTemplateNotFound(t *testing.T) {
	f := newVTPMTenantFixture(t)
	before, err := f.service.ListBundles(callerOf(vtpmTenantB)["gRPC"], nil)
	require.NoError(t, err)
	for transport, calls := range f.transports(t) {
		answer := calls["CloneTemplate"](vtpmCallers(vtpmTenantB)[transport], vtpmTarget{template: "base-a"})
		assert.Equal(t, codes.NotFound, answer.code, "%s: %s", transport, answer.text)
	}
	after, err := f.service.ListBundles(callerOf(vtpmTenantB)["gRPC"], nil)
	require.NoError(t, err)
	assert.Len(t, after, len(before), "a refused clone leaves no bundle")
}

// A create is bound to the tenant of its caller, and to the system tenant for
// the local operator.
func TestVTPMVerbs_CreateIsBoundToTheCaller(t *testing.T) {
	f := newVTPMTenantFixture(t)
	for transport, calls := range f.transports(t) {
		callers := map[string]context.Context{
			vtpmTenantA:      vtpmCallers(vtpmTenantA)[transport],
			vtpmTenantB:      vtpmCallers(vtpmTenantB)[transport],
			callSystemTenant: operatorContext(),
		}
		for tenant, ctx := range callers {
			for _, verb := range []string{"CreateBundle", "CreateTemplate"} {
				f.inner.bound = nil
				answer := calls[verb](ctx, vtpmTarget{})
				assert.Equal(t, codes.OK, answer.code, "%s %s: %s", transport, verb, answer.text)
				assert.Equal(t, []string{tenant}, f.inner.bound, "%s %s", transport, verb)
			}
		}
	}
}

func TestVTPMVerbs_NoTenantRefused(t *testing.T) {
	f := newVTPMTenantFixture(t)
	target := vtpmTarget{bundle: "vm-a", template: "base-a", archive: f.archive}
	for transport, calls := range f.transports(t) {
		refused := map[string]context.Context{
			"no identity":               context.Background(),
			"identity without a tenant": vtpmCallers("")[transport],
		}
		for who, ctx := range refused {
			for name, call := range calls {
				t.Run(transport+"/"+who+"/"+name, func(t *testing.T) {
					answer := call(ctx, target)
					assert.Equal(t, codes.PermissionDenied, answer.code, answer.text)
				})
			}
		}
	}
	assert.Empty(t, f.inner.bound)
}

func TestNewTenantVTPMService_NoService(t *testing.T) {
	assert.Nil(t, newTenantVTPMService(nil, callSystemTenant))
	assert.Nil(t, NewTenantVTPMGenerator(nil, callSystemTenant))
}

// boundGenerator answers each call with the error of a read of tenant-a's
// bundle under the context the call arrived with.
type boundGenerator struct {
	svc    vtpm.VTPMService
	held   []vtpm.BundleBinding
	closed bool
}

func (g *boundGenerator) read(ctx context.Context) error {
	_, err := g.svc.GetBundle(ctx, "vm-a")
	return err
}

func (g *boundGenerator) Generate(ctx context.Context, _ *vtpm.GenerateOptions) (*vtpm.VTPMInstance, error) {
	return nil, g.read(ctx)
}

func (g *boundGenerator) GenerateForProfile(ctx context.Context, _ *entities.DeviceProfile, _ *vtpm.GenerateOptions) (*vtpm.VTPMInstance, error) {
	return nil, g.read(ctx)
}

func (g *boundGenerator) Get(ctx context.Context, _ string) (*vtpm.VTPMInstance, error) {
	return nil, g.read(ctx)
}

func (g *boundGenerator) GetByProfile(ctx context.Context, _ uint64) (*vtpm.VTPMInstance, error) {
	return nil, g.read(ctx)
}

func (g *boundGenerator) Delete(ctx context.Context, _ string) error { return g.read(ctx) }

func (g *boundGenerator) List(ctx context.Context) ([]*vtpm.VTPMInstance, error) {
	return nil, g.read(ctx)
}

func (g *boundGenerator) Start(ctx context.Context, _ string) error { return g.read(ctx) }

func (g *boundGenerator) Stop(ctx context.Context, _ string) error { return g.read(ctx) }

func (g *boundGenerator) CallerTenant(ctx context.Context) (string, error) { return "", g.read(ctx) }

// HoldBinding records the binding: the call carries no caller to read for.
func (g *boundGenerator) HoldBinding(_ context.Context, binding vtpm.BundleBinding) (func(), error) {
	g.held = append(g.held, binding)
	return func() {}, nil
}

func (g *boundGenerator) IsRunning(id string) bool { return id == "vm-a" }

func (g *boundGenerator) ExportEKCertificate(ctx context.Context, _ string) (*x509.Certificate, error) {
	return nil, g.read(ctx)
}

func (g *boundGenerator) GetEKFingerprint(ctx context.Context, _ string) (string, error) {
	return "", g.read(ctx)
}

func (g *boundGenerator) Close() error {
	g.closed = true
	return nil
}

func TestTenantVTPMGenerator_BindsTheCallersTenant(t *testing.T) {
	inner := &boundGenerator{svc: newVTPMTenantFixture(t).real}
	gen := NewTenantVTPMGenerator(inner, callSystemTenant)
	calls := map[string]func(ctx context.Context) error{
		"Generate": func(ctx context.Context) error { _, err := gen.Generate(ctx, nil); return err },
		"GenerateForProfile": func(ctx context.Context) error {
			_, err := gen.GenerateForProfile(ctx, nil, nil)
			return err
		},
		"Get":                 func(ctx context.Context) error { _, err := gen.Get(ctx, "vm-a"); return err },
		"GetByProfile":        func(ctx context.Context) error { _, err := gen.GetByProfile(ctx, 1); return err },
		"Delete":              func(ctx context.Context) error { return gen.Delete(ctx, "vm-a") },
		"List":                func(ctx context.Context) error { _, err := gen.List(ctx); return err },
		"Start":               func(ctx context.Context) error { return gen.Start(ctx, "vm-a") },
		"Stop":                func(ctx context.Context) error { return gen.Stop(ctx, "vm-a") },
		"ExportEKCertificate": func(ctx context.Context) error { _, err := gen.ExportEKCertificate(ctx, "vm-a"); return err },
		"GetEKFingerprint":    func(ctx context.Context) error { _, err := gen.GetEKFingerprint(ctx, "vm-a"); return err },
		"CallerTenant":        func(ctx context.Context) error { _, err := gen.CallerTenant(ctx); return err },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			assert.NoError(t, call(callerOf(vtpmTenantA)["gRPC"]))
			assert.ErrorIs(t, call(callerOf(vtpmTenantB)["gRPC"]), vtpm.ErrBundleNotFound{ID: "vm-a"})
			assert.ErrorIs(t, call(operatorContext()), vtpm.ErrBundleNotFound{ID: "vm-a"})
			assert.Equal(t, codes.PermissionDenied, status.Code(call(context.Background())))
		})
	}
	binding := vtpm.BundleBinding{BundleID: "vm-a", TenantID: vtpmTenantA, Generation: "first"}
	release, err := gen.HoldBinding(context.Background(), binding)
	require.NoError(t, err)
	release()
	assert.Equal(t, []vtpm.BundleBinding{binding}, inner.held)
	assert.True(t, gen.IsRunning("vm-a"))
	assert.False(t, gen.IsRunning("vm-x"))
	require.NoError(t, gen.Close())
	assert.True(t, inner.closed)
}
