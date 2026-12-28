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

//go:build integration

package ca

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	restca "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/ca"
	pb "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// lifecycleService answers the CA lifecycle calls as platformd does for an
// initialised CA.
type lifecycleService struct {
	pb.UnimplementedCAServiceServer
}

func (lifecycleService) InitCA(_ context.Context, req *pb.InitCARequest) (*pb.InitCAResponse, error) {
	if req.GetForce() {
		return nil, status.Error(codes.FailedPrecondition, "refused")
	}
	return &pb.InitCAResponse{
		Status: &pb.Status{Success: true, Message: "init answer"},
		CaInfo: &pb.CAInfo{IsInitialized: true},
	}, nil
}

func (lifecycleService) InstallCACertificates(_ context.Context, req *pb.InstallCACertificatesRequest) (*pb.InstallCACertificatesResponse, error) {
	resp := &pb.InstallCACertificatesResponse{
		Status:                &pb.Status{Success: true, Message: "install answer"},
		CertificatesInstalled: 1,
		InstallPath:           "/trust/ca.crt",
	}
	if req.GetIncludeIntermediates() {
		resp.CertificatesInstalled = 2
	}
	return resp, nil
}

func (lifecycleService) UninstallCACertificates(_ context.Context, req *pb.UninstallCACertificatesRequest) (*pb.UninstallCACertificatesResponse, error) {
	resp := &pb.UninstallCACertificatesResponse{
		Status:              &pb.Status{Success: true, Message: "uninstall answer"},
		CertificatesRemoved: 1,
	}
	if req.GetIncludeIntermediates() {
		resp.CertificatesRemoved = 2
	}
	return resp, nil
}

// TestRESTAdapterCALifecycle runs the adapter against the REST handlers
// platformd mounts, so the adapter reads the answers they really write.
func TestRESTAdapterCALifecycle(t *testing.T) {
	logger := logging.DefaultLogger()
	handlers := restca.NewCAHandlers(logger, nil, response.NewResponseWriter(logger, nil)).WithService(lifecycleService{})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/ca/init", handlers.InitCA)
	mux.HandleFunc("POST /api/v1/ca/trust/install", handlers.InstallCACertificates)
	mux.HandleFunc("POST /api/v1/ca/trust/uninstall", handlers.UninstallCACertificates)
	server := httptest.NewServer(mux)
	defer server.Close()

	adapter := &RESTAdapter{baseURL: server.URL, httpClient: server.Client()}
	ctx := context.Background()

	initialised, err := adapter.Init(ctx, InitOptions{})
	require.NoError(t, err)
	assert.Equal(t, &InitResult{Success: true, IsInitialized: true, Message: "init answer"}, initialised)

	_, err = adapter.Init(ctx, InitOptions{Force: true})
	requireFailedPrecondition(t, adapter, err)

	installed, err := adapter.InstallCACertificates(ctx)
	require.NoError(t, err)
	assert.Equal(t, &InstallCACertificatesResult{
		Success:               true,
		CertificatesInstalled: 2,
		InstallPath:           "/trust/ca.crt",
		Message:               "install answer",
	}, installed)

	removed, err := adapter.UninstallCACertificates(ctx)
	require.NoError(t, err)
	assert.Equal(t, &UninstallCACertificatesResult{
		Success:             true,
		CertificatesRemoved: 2,
		Message:             "uninstall answer",
	}, removed)
}

// TestRESTAdapterRefusesAnAnswerWithoutAPayload checks that an empty answer is
// an error, not a result with zero values.
func TestRESTAdapterRefusesAnAnswerWithoutAPayload(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"code":200,"success":true}`))
	}))
	defer server.Close()

	adapter := &RESTAdapter{baseURL: server.URL, httpClient: server.Client()}
	_, err := adapter.Init(context.Background(), InitOptions{})
	var parse ErrRESTResponseParseFailed
	require.ErrorAs(t, err, &parse)
}
