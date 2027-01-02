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
	"context"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"

	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
)

// replacedVTPMService answers as a service whose bundle is replaced as soon as
// a call ends: an operation returns the runtime of the bundle it held, and a
// later question by ID is answered for the next bundle.
type replacedVTPMService struct {
	vtpm.VTPMService
	running bool
	asked   []string
}

func (s *replacedVTPMService) held() *vtpm.BundleRuntime {
	return &vtpm.BundleRuntime{
		Binding:    vtpm.BundleBinding{BundleID: "vm-a", TenantID: vtpmTenantA},
		Running:    s.running,
		BundlePath: "/held/bundle", SocketPath: "/held/socket", NVRAMPath: "/held/nvram",
	}
}

func (s *replacedVTPMService) bundle() *vtpm.Bundle {
	return &vtpm.Bundle{
		ID: "vm-a", TenantID: vtpmTenantA, Mode: vtpm.BundleModePreAssigned,
		Manifest: &vtpm.Manifest{ID: "vm-a", TenantID: vtpmTenantA},
		Runtime:  *s.held(),
	}
}

func (s *replacedVTPMService) HoldBundle(context.Context, string) (*vtpm.BundleRuntime, func(), error) {
	return s.held(), func() {}, nil
}

func (s *replacedVTPMService) Start(context.Context, string) (*vtpm.BundleRuntime, error) {
	return s.held(), nil
}

func (s *replacedVTPMService) Stop(context.Context, string) (*vtpm.BundleRuntime, error) {
	return s.held(), nil
}

func (s *replacedVTPMService) GetBundle(context.Context, string) (*vtpm.Bundle, error) {
	return s.bundle(), nil
}

func (s *replacedVTPMService) CreateBundle(context.Context, *vtpm.CreateBundleOptions) (*vtpm.Bundle, error) {
	return s.bundle(), nil
}

func (s *replacedVTPMService) CloneTemplate(context.Context, *vtpm.CloneOptions) (*vtpm.Bundle, error) {
	return s.bundle(), nil
}

func (s *replacedVTPMService) ImportBundle(context.Context, io.Reader) (*vtpm.Bundle, error) {
	return s.bundle(), nil
}

func (s *replacedVTPMService) ListBundles(context.Context, *vtpm.ListOptions) ([]*vtpm.Bundle, error) {
	return []*vtpm.Bundle{s.bundle()}, nil
}

func (s *replacedVTPMService) later(question string) string {
	s.asked = append(s.asked, question)
	return "/later/" + question
}

func (s *replacedVTPMService) GetBundlePath(string) string    { return s.later("bundle") }
func (s *replacedVTPMService) GetTPMSocketPath(string) string { return s.later("socket") }
func (s *replacedVTPMService) GetNVRAMPath(string) string     { return s.later("nvram") }

func (s *replacedVTPMService) IsRunning(string) bool {
	s.later("running")
	return !s.running
}

// A reply describes the bundle its call checked, on every transport: no
// handler asks for the state or a path of an ID after the operation ended.
func TestVTPMVerbs_ReplyIsOfTheCheckedBundle(t *testing.T) {
	transports := map[string]func(vtpm.VTPMService) map[string]vtpmCall{
		"gRPC": grpcVTPMCalls,
		"QUIC": func(svc vtpm.VTPMService) map[string]vtpmCall { return quicVTPMCalls(t, svc) },
		"MCP":  mcpVTPMCalls,
		"REST": restVTPMCalls,
		"web":  webVTPMCalls,
	}
	// The text every transport has in its reply, and what some add to it.
	always := map[string]string{
		"Start":            `/held/socket`,
		"GetBundlePath":    `/held/bundle`,
		"GetTPMSocketPath": `/held/socket`,
		"GetNVRAMPath":     `/held/nvram`,
	}
	also := map[string]map[string]string{
		"gRPC": {"Stop": `"stopped":true`},
		"QUIC": {"Stop": "Stopped\xc3", "ListBundles": "Running\xc3", "CreateBundle": `/held/socket`},
		"REST": {
			"IsRunning": `/held/socket`, "GetBundle": `/held/socket`, "ListBundles": `/held/socket`,
			"CreateBundle": `/held/socket`, "CloneTemplate": `/held/socket`, "ImportBundle": `/held/socket`,
		},
		"web": {"Stop": `"stopped":true`, "IsRunning": `/held/socket`},
	}
	target := vtpmTarget{bundle: "vm-a", template: "base-a", archive: []byte("package")}
	for transport, calls := range transports {
		for _, name := range []string{
			"Start", "Stop", "IsRunning", "GetBundlePath", "GetTPMSocketPath", "GetNVRAMPath",
			"GetBundle", "ListBundles", "CreateBundle", "CloneTemplate", "ImportBundle",
		} {
			svc := &replacedVTPMService{running: name != "Stop"}
			answer := calls(svc)[name](operatorContext(), target)
			what := transport + " " + name
			assert.Equal(t, codes.OK, answer.code, "%s: %s", what, answer.text)
			assert.Empty(t, svc.asked, what)
			assert.Contains(t, answer.text, always[name], what)
			assert.Contains(t, answer.text, also[transport][name], what)
			if name == "Start" || name == "IsRunning" {
				running := `"running":true`
				if transport == "QUIC" {
					running = "Running\xc3" // true in the binary form
				}
				assert.Contains(t, answer.text, running, what)
			}
		}
	}
}
