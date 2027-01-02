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

package compute

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestReadLogs_RequestAndPage(t *testing.T) {
	since := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	until := since.Add(time.Minute)
	fake := &fakeComputeClient{readLogsResp: &platformv1.ReadLogsResponse{
		Entries: []*platformv1.LogEntry{
			{Timestamp: timestamppb.New(since), Source: "stderr", Message: "one"},
			{Message: "two"},
		},
		NextCursor: "next",
		End:        true,
	}}
	client := NewClientFromGRPC(fake)

	vmPage, err := client.ReadVMLogs(context.Background(), &ReadVMLogsParams{
		ID: "vm-1", Since: since, Until: until, Lines: 7, Cursor: "here",
	})
	if err != nil {
		t.Fatalf("ReadVMLogs: %v", err)
	}
	if want := (&platformv1.ReadVMLogsRequest{
		Id: "vm-1", Since: timestamppb.New(since), Until: timestamppb.New(until), Lines: 7, Cursor: "here",
	}); !proto.Equal(fake.readVMLogsReq, want) {
		t.Errorf("request = %v, want %v", fake.readVMLogsReq, want)
	}

	containerPage, err := client.ReadContainerLogs(context.Background(), &ReadContainerLogsParams{ID: "c-1", Stderr: true})
	if err != nil {
		t.Fatalf("ReadContainerLogs: %v", err)
	}
	if want := (&platformv1.ReadContainerLogsRequest{Id: "c-1", Stderr: true}); !proto.Equal(fake.readContainerLogsReq, want) {
		t.Errorf("request = %v, want %v", fake.readContainerLogsReq, want)
	}

	for _, page := range []*LogPage{vmPage, containerPage} {
		if page.NextCursor != "next" || !page.End || len(page.Entries) != 2 {
			t.Fatalf("page = %+v", page)
		}
		if first := page.Entries[0]; !first.Timestamp.Equal(since) || first.Stream != "stderr" || first.Message != "one" {
			t.Errorf("first entry = %+v", first)
		}
		if !page.Entries[1].Timestamp.IsZero() {
			t.Errorf("an entry without a time has %v", page.Entries[1].Timestamp)
		}
	}
}

func TestReadLogs_EntryKeepsLevelAndMetadata(t *testing.T) {
	metadata := map[string]string{"unit": "sshd"}
	client := NewClientFromGRPC(&fakeComputeClient{readLogsResp: &platformv1.ReadLogsResponse{
		Entries: []*platformv1.LogEntry{{Level: "WARN", Message: "one", Metadata: metadata}, {Message: "two", Metadata: map[string]string{}}},
		End:     true,
	}})
	vmPage, err := client.ReadVMLogs(context.Background(), &ReadVMLogsParams{ID: "vm-1"})
	if err != nil {
		t.Fatalf("ReadVMLogs: %v", err)
	}
	containerPage, err := client.ReadContainerLogs(context.Background(), &ReadContainerLogsParams{ID: "c-1"})
	if err != nil {
		t.Fatalf("ReadContainerLogs: %v", err)
	}
	for _, page := range []*LogPage{vmPage, containerPage} {
		want := []LogEntry{{Level: "WARN", Message: "one", Metadata: map[string]string{"unit": "sshd"}}, {Message: "two"}}
		if !reflect.DeepEqual(page.Entries, want) {
			t.Fatalf("entries = %+v, want %+v", page.Entries, want)
		}
		page.Entries[0].Metadata["unit"] = "changed"
		if metadata["unit"] != "sshd" {
			t.Fatal("the entry shares its metadata with the reply")
		}
	}
}

func TestReadLogs_Errors(t *testing.T) {
	const gone = "log position is gone: the oldest position left is oldest-1"
	cases := map[string]struct {
		err    error
		oldest string
	}{
		"gone":                      {status.Error(codes.OutOfRange, gone), "oldest-1"},
		"gone over REST":            {status.Error(codes.InvalidArgument, gone), "oldest-1"},
		"gone over MCP":             {status.Error(codes.Internal, "rpc error: code = OutOfRange desc = "+gone), "oldest-1"},
		"another internal error":    {status.Error(codes.Internal, "read failed"), ""},
		"another invalid argument":  {status.Error(codes.InvalidArgument, "log cursor is not valid"), ""},
		"the text under a new code": {status.Error(codes.PermissionDenied, gone), ""},
		"no position given":         {status.Error(codes.OutOfRange, "log position is gone: the oldest position left is "), ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			client := NewClientFromGRPC(&fakeComputeClient{readLogsErr: tc.err})
			_, vmErr := client.ReadVMLogs(context.Background(), &ReadVMLogsParams{ID: "vm-1"})
			_, containerErr := client.ReadContainerLogs(context.Background(), &ReadContainerLogsParams{ID: "c-1"})

			var vmFailed *ErrReadVMLogsFailed
			if !errors.As(vmErr, &vmFailed) || vmFailed.ID != "vm-1" {
				t.Errorf("ReadVMLogs error = %v", vmErr)
			}
			var containerFailed *ErrReadContainerLogsFailed
			if !errors.As(containerErr, &containerFailed) || containerFailed.ID != "c-1" {
				t.Errorf("ReadContainerLogs error = %v", containerErr)
			}
			for _, err := range []error{vmErr, containerErr} {
				if !errors.Is(err, tc.err) {
					t.Errorf("%v does not keep the transport's error", err)
				}
				var position *ErrLogPositionGone
				if found := errors.As(err, &position); found != (tc.oldest != "") {
					t.Fatalf("position gone = %v in %v", found, err)
				}
				if position != nil && position.Oldest != tc.oldest {
					t.Errorf("oldest = %q, want %q", position.Oldest, tc.oldest)
				}
			}
		})
	}
}

func TestReadLogs_MissingID(t *testing.T) {
	client := NewClientFromGRPC(&fakeComputeClient{})
	for _, params := range []*ReadVMLogsParams{nil, {}} {
		if _, err := client.ReadVMLogs(context.Background(), params); !errors.Is(err, ErrVMIDRequired) {
			t.Errorf("ReadVMLogs(%v) = %v", params, err)
		}
	}
	for _, params := range []*ReadContainerLogsParams{nil, {}} {
		if _, err := client.ReadContainerLogs(context.Background(), params); !errors.Is(err, ErrContainerIDRequired) {
			t.Errorf("ReadContainerLogs(%v) = %v", params, err)
		}
	}
}

func TestGetContainerLogsDomain_SinceUntilTimestamps(t *testing.T) {
	since := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	until := time.Now().UTC().Truncate(time.Second)

	fake := &fakeComputeClient{
		logsEntries: []*platformv1.LogEntry{
			{Message: "line-1"},
			{Message: "line-2"},
		},
	}
	client := NewClientFromGRPC(fake)

	entries, err := client.GetContainerLogsBatch(context.Background(), &GetContainerLogsParams{
		ID:         "c-1",
		Stdout:     true,
		Stderr:     true,
		TailLines:  10,
		Since:      since,
		Until:      until,
		Timestamps: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got: %d", len(entries))
	}
	if entries[0].Message != "line-1" || entries[1].Message != "line-2" {
		t.Errorf("unexpected entries: %+v", entries)
	}

	req := fake.logsReq
	if req == nil {
		t.Fatal("expected request captured")
	}
	if req.GetSince() == nil || !req.GetSince().AsTime().Equal(since) {
		t.Errorf("expected since %v, got: %v", since, req.GetSince())
	}
	if req.GetUntil() == nil || !req.GetUntil().AsTime().Equal(until) {
		t.Errorf("expected until %v, got: %v", until, req.GetUntil())
	}
	if !req.GetTimestamps() {
		t.Error("expected timestamps enabled in request")
	}
	if req.GetTailLines() != 10 {
		t.Errorf("expected tail_lines 10, got: %d", req.GetTailLines())
	}
}

func TestGetContainerLogsDomain_ZeroTimeBoundsOmitted(t *testing.T) {
	fake := &fakeComputeClient{}
	client := NewClientFromGRPC(fake)

	_, err := client.GetContainerLogsBatch(context.Background(), &GetContainerLogsParams{
		ID:     "c-1",
		Stdout: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := fake.logsReq
	if req == nil {
		t.Fatal("expected request captured")
	}
	if req.GetSince() != nil {
		t.Errorf("expected nil since for zero time, got: %v", req.GetSince())
	}
	if req.GetUntil() != nil {
		t.Errorf("expected nil until for zero time, got: %v", req.GetUntil())
	}
	if req.GetTimestamps() {
		t.Error("expected timestamps disabled by default")
	}
}

func TestGetContainerLogsDomain_MissingID(t *testing.T) {
	client := NewClientFromGRPC(&fakeComputeClient{})

	err := client.GetContainerLogsDomain(context.Background(), &GetContainerLogsParams{}, func(entry *LogEntry) error {
		return nil
	})
	if err == nil {
		t.Fatal("expected error for missing container ID")
	}
	if !errors.Is(err, ErrContainerIDRequired) {
		t.Errorf("expected ErrContainerIDRequired cause, got: %v", err)
	}
}

func TestGetContainerLogsDomain_RPCError(t *testing.T) {
	fake := &fakeComputeClient{logsErr: errors.New("rpc failed")}
	client := NewClientFromGRPC(fake)

	_, err := client.GetContainerLogsBatch(context.Background(), &GetContainerLogsParams{ID: "c-1"})
	if err == nil {
		t.Fatal("expected error")
	}
	var logsErr *ErrGetContainerLogsFailed
	if !errors.As(err, &logsErr) {
		t.Fatalf("expected ErrGetContainerLogsFailed, got: %T", err)
	}
}
