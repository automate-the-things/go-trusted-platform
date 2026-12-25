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

//go:build integration

package iam

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// requireGroupsRefused fails the test unless err is the server's refusal of
// a group operation.
func requireGroupsRefused(t *testing.T, err error) {
	t.Helper()
	if !groupsRefused(err) {
		t.Fatalf("group operation: got error %v, want the not-supported refusal %q", err, restiam.ErrGroupsNotSupported)
	}
}

// groupsRefused reports whether err carries the text of
// restiam.ErrGroupsNotSupported and, on a transport that answers with a
// status, the not-implemented one: 501 on REST, Unimplemented on gRPC and the
// Unix socket, NotImplemented on QUIC. The CLI and MCP carry the text only.
func groupsRefused(err error) bool {
	if err == nil || !strings.Contains(err.Error(), restiam.ErrGroupsNotSupported.Error()) {
		return false
	}
	var restErr *RESTAdapterError
	if errors.As(err, &restErr) {
		return restErr.StatusCode == http.StatusNotImplemented
	}
	var quicErr ErrQUICStatus
	if errors.As(err, &quicErr) {
		return quicErr.Status == quicwire.StatusNotImplemented
	}
	if st, ok := status.FromError(err); ok {
		return st.Code() == codes.Unimplemented
	}
	return true
}

func TestGroupsRefused(t *testing.T) {
	refusal := restiam.ErrGroupsNotSupported.Error()
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"success", nil, false},
		{"other error", errors.New("connection refused"), false},
		{"REST 501", &RESTAdapterError{StatusCode: http.StatusNotImplemented, Body: refusal}, true},
		{"REST 500", &RESTAdapterError{StatusCode: http.StatusInternalServerError, Body: refusal}, false},
		{"REST 501 of a missing route", &RESTAdapterError{StatusCode: http.StatusNotImplemented, Body: "no such route"}, false},
		{"QUIC not implemented", ErrQUICStatus{Status: quicwire.StatusNotImplemented, Message: refusal}, true},
		{"QUIC internal error", ErrQUICStatus{Status: quicwire.StatusInternalError, Message: refusal}, false},
		{"gRPC Unimplemented", ErrGRPCCallFailed{Method: "CreateGroup", Err: status.Error(codes.Unimplemented, refusal)}, true},
		{"gRPC Internal", ErrGRPCCallFailed{Method: "CreateGroup", Err: status.Error(codes.Internal, refusal)}, false},
		{"Unix Unimplemented", ErrUnixRPCFailed{Method: "CreateGroup", Err: status.Error(codes.Unimplemented, refusal)}, true},
		{"Unix Internal", ErrUnixRPCFailed{Method: "CreateGroup", Err: status.Error(codes.Internal, refusal)}, false},
		{"CLI", &CLIAdapterError{Operation: "iam group create", Message: "exit status 1", Output: refusal}, true},
		{"MCP", &MCPAdapterError{Operation: "tools/call", Message: refusal}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := groupsRefused(tc.err); got != tc.want {
				t.Errorf("groupsRefused(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
