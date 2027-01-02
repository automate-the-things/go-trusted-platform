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

package tpm

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestRunEventlogWithClient_BinaryJSON(t *testing.T) {
	flags := &cli.CommonFlags{OutputFormat: cli.OutputFormatJSON, NoColor: true}
	base := newMockTPMBaseCommand(flags, &mockTPMServiceClient{
		getEventLogFunc: func(ctx context.Context, req *platformv1.GetEventLogRequest, opts ...grpc.CallOption) (*platformv1.GetEventLogResponse, error) {
			return &platformv1.GetEventLogResponse{Format: "binary", EventCount: 5, EventLog: []byte{0xDE, 0xAD}}, nil
		},
	})
	err := runEventlogWithClient(base, "binary")
	require.NoError(t, err)
	assert.Contains(t, base.output.String(), "dead")
}

func TestRunEventlogWithClient_TableBinary(t *testing.T) {
	flags := &cli.CommonFlags{OutputFormat: cli.OutputFormatTable, NoColor: true}
	base := newMockTPMBaseCommand(flags, &mockTPMServiceClient{
		getEventLogFunc: func(ctx context.Context, req *platformv1.GetEventLogRequest, opts ...grpc.CallOption) (*platformv1.GetEventLogResponse, error) {
			return &platformv1.GetEventLogResponse{Format: "binary", EventCount: 3, EventLog: []byte{0x01}}, nil
		},
	})
	err := runEventlogWithClient(base, "binary")
	require.NoError(t, err)
}

func TestRunEventlogWithClient_TableText(t *testing.T) {
	flags := &cli.CommonFlags{OutputFormat: cli.OutputFormatTable, NoColor: true}
	base := newMockTPMBaseCommand(flags, &mockTPMServiceClient{
		getEventLogFunc: func(ctx context.Context, req *platformv1.GetEventLogRequest, opts ...grpc.CallOption) (*platformv1.GetEventLogResponse, error) {
			return &platformv1.GetEventLogResponse{Format: "text", EventCount: 2, EventLog: []byte("event1\n")}, nil
		},
	})
	err := runEventlogWithClient(base, "text")
	require.NoError(t, err)
}
