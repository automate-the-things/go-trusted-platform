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
	"fmt"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func newQUICLogHandler(svc *ComputeGRPCService) *QUICServiceHandler {
	h := newTestQUICServiceHandler(logging.DefaultLogger())
	h.SetComputeGRPCService(svc)
	return h
}

func TestQUICVMLogs_GivesThePage(t *testing.T) {
	at := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
	orch := &vmLogOrchestrator{grpcMockOrchestrator: newGRPCMockOrchestrator(), page: &compute.VMLogPage{
		Entries:    []compute.LogEntry{{Timestamp: at, Level: "INFO", Message: "booted", Source: "serial"}},
		NextCursor: "next",
		End:        true,
	}}
	h := newQUICLogHandler(NewComputeGRPCService(logging.DefaultLogger(), orch))

	resp := sendVMLifecycle(t, h, quicwire.OpVMLogs, encodeVMLifecycle(t, &platformv1.ReadVMLogsRequest{
		Id: "vm-1", Since: timestamppb.New(at), Until: timestamppb.New(at.Add(time.Hour)), Lines: 7, Cursor: "here",
	}))
	require.Equal(t, quicwire.StatusOK, resp.Status, string(resp.Payload))

	var page platformv1.ReadLogsResponse
	require.NoError(t, quicwire.DecodePayload(resp.Payload, &page))
	require.Len(t, page.GetEntries(), 1)
	assert.Equal(t, "booted", page.GetEntries()[0].GetMessage())
	assert.True(t, at.Equal(page.GetEntries()[0].GetTimestamp().AsTime()))
	assert.Equal(t, "next", page.GetNextCursor())
	assert.True(t, page.GetEnd())

	assert.True(t, at.Equal(orch.got.Since))
	assert.True(t, at.Add(time.Hour).Equal(orch.got.Until))
	assert.Equal(t, 7, orch.got.Lines)
	assert.Equal(t, "here", orch.got.Cursor)
}

func TestQUICVMLogs_Errors(t *testing.T) {
	id := &platformv1.ReadVMLogsRequest{Id: "vm-1"}
	tests := []struct {
		name string
		req  *platformv1.ReadVMLogsRequest
		err  error
		want byte
		text string
	}{
		{"missing id", &platformv1.ReadVMLogsRequest{}, nil, quicwire.StatusInvalidArgument, "VM ID is required"},
		{"unknown vm", id, compute.ErrInstanceNotFound, quicwire.StatusNotFound, ""},
		{"bad request", id, compute.ErrInvalidLogRequest, quicwire.StatusInvalidArgument, ""},
		{"no log", id, compute.ErrVMLogsUnavailable, quicwire.StatusFailedPrecondition, ""},
		{"position gone", id, &compute.LogPositionGoneError{Oldest: "oldest-1"}, quicwire.StatusOutOfRange, "the oldest position left is oldest-1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			orch := &vmLogOrchestrator{grpcMockOrchestrator: newGRPCMockOrchestrator(), err: tt.err}
			h := newQUICLogHandler(NewComputeGRPCService(logging.DefaultLogger(), orch))
			resp := sendVMLifecycle(t, h, quicwire.OpVMLogs, encodeVMLifecycle(t, tt.req))
			assert.Equal(t, tt.want, resp.Status, string(resp.Payload))
			assert.Contains(t, string(resp.Payload), tt.text)
		})
	}
}

func TestQUICContainerLogs_CursorReadsTheWhole(t *testing.T) {
	svc, backend := newContainerLogService(t)
	var want []string
	for i := range 700 {
		line := fmt.Sprintf("line %d", i)
		want = append(want, line)
		backend.stdout += line + "\n"
	}
	h := newQUICLogHandler(svc)

	var got []string
	req := &platformv1.ReadContainerLogsRequest{Id: logContainerID, Lines: 300}
	for range 10 {
		resp := sendVMLifecycle(t, h, quicwire.OpContainerLogs, encodeVMLifecycle(t, req))
		require.Equal(t, quicwire.StatusOK, resp.Status, string(resp.Payload))
		var page platformv1.ReadLogsResponse
		require.NoError(t, quicwire.DecodePayload(resp.Payload, &page))
		got = append(got, logMessages(page.GetEntries())...)
		if page.GetEnd() {
			break
		}
		req.Cursor = page.GetNextCursor()
	}
	assert.Equal(t, want, got)
}

func TestQUICContainerLogs_Errors(t *testing.T) {
	svc, backend := newContainerLogService(t)
	backend.stdout = "one\ntwo\n"
	h := newQUICLogHandler(svc)

	first := sendVMLifecycle(t, h, quicwire.OpContainerLogs, encodeVMLifecycle(t, &platformv1.ReadContainerLogsRequest{Id: logContainerID, Lines: 1}))
	require.Equal(t, quicwire.StatusOK, first.Status, string(first.Payload))
	var page platformv1.ReadLogsResponse
	require.NoError(t, quicwire.DecodePayload(first.Payload, &page))
	backend.started = backend.started.Add(time.Hour)

	tests := []struct {
		name    string
		handler *QUICServiceHandler
		body    []byte
		want    byte
		text    string
	}{
		{"missing id", h, encodeVMLifecycle(t, &platformv1.ReadContainerLogsRequest{}), quicwire.StatusInvalidArgument, "container ID is required"},
		{"unknown container", h, encodeVMLifecycle(t, &platformv1.ReadContainerLogsRequest{Id: "other"}), quicwire.StatusNotFound, ""},
		{"position gone", h, encodeVMLifecycle(t, &platformv1.ReadContainerLogsRequest{Id: logContainerID, Cursor: page.GetNextCursor()}), quicwire.StatusOutOfRange, "the oldest position left is "},
		{"not a request", h, []byte{0xC1}, quicwire.StatusInvalidRequest, ""},
		{"no compute service", newTestQUICServiceHandler(logging.DefaultLogger()), nil, quicwire.StatusUnavailable, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := sendVMLifecycle(t, tt.handler, quicwire.OpContainerLogs, tt.body)
			assert.Equal(t, tt.want, resp.Status, string(resp.Payload))
			assert.Contains(t, string(resp.Payload), tt.text)
		})
	}
}
