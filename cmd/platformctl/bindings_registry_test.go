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

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
)

// registryServer records each registry request and answers with the
// configured response, or with err when it is set.
type registryServer struct {
	platformv1.UnimplementedRegistryServiceServer
	err error

	listReq    *platformv1.ListArtifactsRequest
	listResp   *platformv1.ListArtifactsResponse
	inspectReq *platformv1.InspectArtifactRequest
	inspect    *platformv1.InspectArtifactResponse
	deleteReq  *platformv1.DeleteArtifactRequest
	deleteResp *platformv1.DeleteArtifactResponse
	statusResp *platformv1.RegistryStatusResponse
}

func (s *registryServer) List(_ context.Context, req *platformv1.ListArtifactsRequest) (*platformv1.ListArtifactsResponse, error) {
	s.listReq = req
	if s.err != nil {
		return nil, s.err
	}
	return s.listResp, nil
}

func (s *registryServer) Inspect(_ context.Context, req *platformv1.InspectArtifactRequest) (*platformv1.InspectArtifactResponse, error) {
	s.inspectReq = req
	if s.err != nil {
		return nil, s.err
	}
	return s.inspect, nil
}

func (s *registryServer) Delete(_ context.Context, req *platformv1.DeleteArtifactRequest) (*platformv1.DeleteArtifactResponse, error) {
	s.deleteReq = req
	if s.err != nil {
		return nil, s.err
	}
	return s.deleteResp, nil
}

func (s *registryServer) Status(_ context.Context, _ *platformv1.RegistryStatusRequest) (*platformv1.RegistryStatusResponse, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.statusResp, nil
}

// registryBindingOver returns a RegistryBinding whose client reaches server
// through the SDK's embedded transport.
func registryBindingOver(t *testing.T, server platformv1.RegistryServiceServer) *RegistryBinding {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn := NewConnectionBinding(logger)
	cl, err := platform.NewClient(
		context.Background(),
		platform.WithOnlyProtocol(platform.ProtocolEmbedded),
		platform.WithEmbeddedServices(&embedded.ServiceRegistry{
			Daemon:   platformv1.UnimplementedPlatformDaemonServer{},
			Registry: server,
		}),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		if err := cl.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	conn.SetClient(&cl)
	return NewRegistryBinding(logger, conn)
}

// The Registry view reads artifacts and total from List, and the binding
// sends the view's repository, limit and offset unchanged.
func TestRegistryBinding_ListSendsThePageAndReturnsArtifacts(t *testing.T) {
	server := &registryServer{listResp: &platformv1.ListArtifactsResponse{
		Artifacts: []*platformv1.Artifact{
			{Repository: "platform/agent", Tag: "v1", Digest: "sha256:aa"},
			{Repository: "platform/agent", Tag: "v2", Digest: "sha256:bb"},
		},
		Total: 120,
	}}
	binding := registryBindingOver(t, server)

	result, err := binding.List("platform/agent", 50, 100)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if server.listReq.GetRepository() != "platform/agent" || server.listReq.GetLimit() != 50 || server.listReq.GetOffset() != 100 {
		t.Fatalf("request = %v, want platform/agent, limit 50, offset 100", server.listReq)
	}
	artifacts, ok := result["artifacts"].([]interface{})
	if !ok || len(artifacts) != 2 {
		t.Fatalf("artifacts = %#v, want two", result["artifacts"])
	}
	first, _ := artifacts[0].(map[string]interface{})
	if first["digest"] != "sha256:aa" || first["tag"] != "v1" {
		t.Fatalf("first artifact = %#v, want digest sha256:aa tag v1", first)
	}
	if result["total"] != float64(120) {
		t.Fatalf("total = %#v, want 120", result["total"])
	}
}

func TestRegistryBinding_InspectSendsTheReferenceAndReturnsTheDetail(t *testing.T) {
	server := &registryServer{inspect: &platformv1.InspectArtifactResponse{
		Detail: &platformv1.ArtifactDetail{
			Artifact:   &platformv1.Artifact{Repository: "platform/agent", Digest: "sha256:aa"},
			Tags:       []string{"v1", "latest"},
			Signatures: []*platformv1.ArtifactSignature{{}},
		},
	}}
	binding := registryBindingOver(t, server)

	result, err := binding.Inspect("platform/agent", "v1", "sha256:aa")
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	req := server.inspectReq
	if req.GetRepository() != "platform/agent" || req.GetReference() != "v1" || req.GetDigest() != "sha256:aa" {
		t.Fatalf("request = %v, want platform/agent v1 sha256:aa", req)
	}
	detail, ok := result["detail"].(map[string]interface{})
	if !ok {
		t.Fatalf("detail = %#v, want an object", result["detail"])
	}
	artifact, _ := detail["artifact"].(map[string]interface{})
	if artifact["digest"] != "sha256:aa" {
		t.Fatalf("detail.artifact = %#v, want digest sha256:aa", detail["artifact"])
	}
	if tags, _ := detail["tags"].([]interface{}); len(tags) != 2 || tags[0] != "v1" {
		t.Fatalf("detail.tags = %#v, want [v1 latest]", detail["tags"])
	}
	if sigs, _ := detail["signatures"].([]interface{}); len(sigs) != 1 {
		t.Fatalf("detail.signatures = %#v, want one", detail["signatures"])
	}
}

func TestRegistryBinding_DeleteSendsTheReference(t *testing.T) {
	server := &registryServer{deleteResp: &platformv1.DeleteArtifactResponse{Digest: "sha256:aa", BytesFreed: 42}}
	binding := registryBindingOver(t, server)

	result, err := binding.Delete("platform/agent", "v1", "sha256:aa")
	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	req := server.deleteReq
	if req.GetRepository() != "platform/agent" || req.GetReference() != "v1" || req.GetDigest() != "sha256:aa" {
		t.Fatalf("request = %v, want platform/agent v1 sha256:aa", req)
	}
	if result["digest"] != "sha256:aa" {
		t.Fatalf("digest = %#v, want sha256:aa", result["digest"])
	}
}

// The view disables Delete when Status reports readOnly.
func TestRegistryBinding_StatusReturnsReadOnly(t *testing.T) {
	server := &registryServer{statusResp: &platformv1.RegistryStatusResponse{ReadOnly: true, Version: "1.2.3"}}
	binding := registryBindingOver(t, server)

	result, err := binding.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if result["readOnly"] != true {
		t.Fatalf("readOnly = %#v, want true", result["readOnly"])
	}
	if result["version"] != "1.2.3" {
		t.Fatalf("version = %#v, want 1.2.3", result["version"])
	}
}

// A refusal from the registry reaches the GUI with its gRPC status intact
// and no half-built result.
func TestRegistryBinding_ReturnsTheRefusal(t *testing.T) {
	server := &registryServer{err: status.Error(codes.PermissionDenied, "registry:delete required")}
	binding := registryBindingOver(t, server)

	calls := map[string]func() (map[string]interface{}, error){
		"List":    func() (map[string]interface{}, error) { return binding.List("r", 50, 0) },
		"Inspect": func() (map[string]interface{}, error) { return binding.Inspect("r", "v1", "") },
		"Delete":  func() (map[string]interface{}, error) { return binding.Delete("r", "v1", "") },
		"Status":  binding.Status,
	}
	for name, call := range calls {
		result, err := call()
		if result != nil {
			t.Errorf("%s result = %#v, want nil", name, result)
		}
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s err = %v, want PermissionDenied", name, err)
		}
	}
}

// A client that has been closed serves no services: Registry() is nil, and
// every method refuses instead of dereferencing it.
func TestRegistryBinding_NeedsTheRegistryService(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn := NewConnectionBinding(logger)
	cl, err := platform.NewClient(
		context.Background(),
		platform.WithOnlyProtocol(platform.ProtocolEmbedded),
		platform.WithEmbeddedServices(&embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}}),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := cl.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	conn.SetClient(&cl)
	binding := NewRegistryBinding(logger, conn)

	calls := map[string]func() (map[string]interface{}, error){
		"List":    func() (map[string]interface{}, error) { return binding.List("r", 50, 0) },
		"Inspect": func() (map[string]interface{}, error) { return binding.Inspect("r", "v1", "") },
		"Delete":  func() (map[string]interface{}, error) { return binding.Delete("r", "v1", "") },
		"Status":  binding.Status,
	}
	for name, call := range calls {
		var unavailable *ServiceUnavailableError
		_, err := func() (result map[string]interface{}, err error) {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s panicked: %v", name, r)
				}
			}()
			return call()
		}()
		if !errors.As(err, &unavailable) || unavailable.Service != "Registry" {
			t.Errorf("%s err = %v, want ServiceUnavailableError{Registry}", name, err)
		}
	}
}

func TestRegistryBinding_NeedsAConnection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	binding := NewRegistryBinding(logger, NewConnectionBinding(logger))

	_, err := binding.List("r", 50, 0)
	var notConnected *NotConnectedError
	if !errors.As(err, &notConnected) {
		t.Fatalf("err = %v, want NotConnectedError", err)
	}
}
