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
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// logServer serves one log in pages. Its cursor is the index of the next line.
type logServer struct {
	platformv1.UnimplementedComputeServiceServer

	lines []string
	err   error
	req   proto.Message
	calls int
}

func (s *logServer) ReadVMLogs(_ context.Context, req *platformv1.ReadVMLogsRequest) (*platformv1.ReadLogsResponse, error) {
	return s.page(req, req.GetCursor(), req.GetLines())
}

func (s *logServer) ReadContainerLogs(_ context.Context, req *platformv1.ReadContainerLogsRequest) (*platformv1.ReadLogsResponse, error) {
	return s.page(req, req.GetCursor(), req.GetLines())
}

func (s *logServer) page(req proto.Message, cursor string, count uint32) (*platformv1.ReadLogsResponse, error) {
	s.req = req
	s.calls++
	if s.err != nil {
		return nil, s.err
	}
	from := 0
	if cursor != "" {
		var err error
		if from, err = strconv.Atoi(cursor); err != nil {
			return nil, status.Error(codes.InvalidArgument, "cursor is not valid")
		}
	}
	to := min(from+int(count), len(s.lines))
	resp := &platformv1.ReadLogsResponse{NextCursor: strconv.Itoa(to), End: to == len(s.lines)}
	for _, line := range s.lines[from:to] {
		resp.Entries = append(resp.Entries, &platformv1.LogEntry{Message: line})
	}
	return resp, nil
}

// logTargets are the log routes of both kinds of instance.
var logTargets = []struct {
	name   string
	target string
	scope  string
	other  string
}{
	{"vm", "/api/v1/compute/vms/vm-1/logs", "vm:read", "container:read"},
	{"container", "/api/v1/compute/containers/ctr-1/logs", "container:read", "vm:read"},
}

// readLogPage reads one page of two lines through the REST route.
func readLogPage(t *testing.T, server *logServer, target, cursor string) (lines []string, page *platformv1.ReadLogsResponse) {
	t.Helper()
	rec := serveCompute(t, server, http.MethodGet, target+"?lines=2&cursor="+url.QueryEscape(cursor), "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	page = &platformv1.ReadLogsResponse{}
	decodeEnvelope(t, rec, page)
	for _, entry := range page.GetEntries() {
		lines = append(lines, entry.GetMessage())
	}
	return lines, page
}

func TestLogs_CursorReadsTheWhole(t *testing.T) {
	for _, tc := range logTargets {
		t.Run(tc.name, func(t *testing.T) {
			server := &logServer{}
			for i := range 7 {
				server.lines = append(server.lines, fmt.Sprintf("line %d", i))
			}

			var got []string
			cursor := ""
			for pages := 1; ; pages++ {
				require.LessOrEqual(t, pages, 4, "seven lines are four pages of two")
				lines, page := readLogPage(t, server, tc.target, cursor)
				got = append(got, lines...)
				cursor = page.GetNextCursor()
				if page.GetEnd() {
					break
				}
			}

			assert.Equal(t, server.lines, got, "each line once, in order")
		})
	}
}

func TestLogs_LineBetweenPages(t *testing.T) {
	for _, tc := range logTargets {
		t.Run(tc.name, func(t *testing.T) {
			server := &logServer{lines: []string{"a", "b", "c"}}

			first, page := readLogPage(t, server, tc.target, "")
			assert.Equal(t, []string{"a", "b"}, first)
			assert.False(t, page.GetEnd())

			server.lines = append(server.lines, "d")
			second, page := readLogPage(t, server, tc.target, page.GetNextCursor())
			assert.Equal(t, []string{"c", "d"}, second)
			require.True(t, page.GetEnd())

			// The cursor of the last page stays good for later lines.
			server.lines = append(server.lines, "e")
			third, _ := readLogPage(t, server, tc.target, page.GetNextCursor())
			assert.Equal(t, []string{"e"}, third)
		})
	}
}

func TestLogs_PermissionRefused(t *testing.T) {
	for _, tc := range logTargets {
		t.Run(tc.name, func(t *testing.T) {
			server := &logServer{lines: []string{"a"}}
			serve := func(granted string) int {
				router := NewComputeRouter(logging.NewLogger(slog.LevelError, io.Discard), server, newTestWriter())
				router.SetScopeAuthorizer(grantingAuthorizer{granted: granted})
				parent := mux.NewRouter()
				router.RegisterRoutes(parent.PathPrefix("/api/v1").Subrouter())
				rec := httptest.NewRecorder()
				parent.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.target, nil))
				return rec.Code
			}

			assert.Equal(t, http.StatusForbidden, serve(tc.other))
			assert.Zero(t, server.calls, "a refused read must not reach the compute service")

			assert.Equal(t, http.StatusOK, serve(tc.scope))
			assert.Equal(t, 1, server.calls)
		})
	}
}

func TestLogs_BadQueryRefused(t *testing.T) {
	bad := map[string][]string{
		"vm":        {"since=yesterday", "until=12", "lines=-1", "lines=many"},
		"container": {"since=yesterday", "until=12", "lines=-1", "lines=many", "stdout=maybe", "stderr=maybe"},
	}
	for _, tc := range logTargets {
		for _, query := range bad[tc.name] {
			t.Run(tc.name+" "+query, func(t *testing.T) {
				server := &logServer{}

				rec := serveCompute(t, server, http.MethodGet, tc.target+"?"+query, "")

				assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
				assert.Zero(t, server.calls, "a bad query must not reach the compute service")
			})
		}

		t.Run(tc.name+" cursor", func(t *testing.T) {
			rec := serveCompute(t, &logServer{}, http.MethodGet, tc.target+"?cursor=junk", "")

			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		})

		t.Run(tc.name+" position gone", func(t *testing.T) {
			server := &logServer{err: status.Error(codes.OutOfRange, "the oldest position is 42")}

			rec := serveCompute(t, server, http.MethodGet, tc.target+"?cursor=1", "")

			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "the oldest position is 42")
		})
	}
}

// A client tells a lost position from other refusals by the reason and the
// position in the body, never by the message.
func TestLogs_PositionGoneBody(t *testing.T) {
	const sentence = "log position is gone: the oldest position left is c9"
	gone, err := status.New(codes.OutOfRange, sentence).WithDetails(&errdetails.ErrorInfo{
		Reason:   response.ReasonLogPositionGone,
		Domain:   response.ErrorInfoDomain,
		Metadata: map[string]string{response.MetadataOldestPosition: "c9"},
	})
	require.NoError(t, err)

	for _, tc := range logTargets {
		refused := func(t *testing.T, query string) map[string]any {
			t.Helper()
			rec := serveCompute(t, &logServer{err: gone.Err()}, http.MethodGet, tc.target+query, "")
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			var body map[string]any
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
			assert.Contains(t, body["error"], sentence)
			return body
		}

		t.Run(tc.name+" lost position", func(t *testing.T) {
			body := refused(t, "?cursor=c2")
			assert.InDelta(t, http.StatusBadRequest, body["code"], 0)
			assert.Equal(t, "LOG_POSITION_GONE", body["reason"])
			assert.Equal(t, map[string]any{"context": map[string]any{"oldest_position": "c9"}}, body["details"])
		})

		t.Run(tc.name+" invalid since with the same sentence", func(t *testing.T) {
			body := refused(t, "?since="+url.QueryEscape(sentence))
			assert.NotContains(t, body, "reason")
			assert.NotContains(t, body, "details")
		})
	}
}

func TestLogs_QueryReachesTheService(t *testing.T) {
	since := timestamppb.New(time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC))
	until := timestamppb.New(time.Date(2026, 8, 1, 13, 0, 0, 0, time.UTC))
	query := "?since=2026-08-01T12:00:00Z&until=2026-08-01T13:00:00Z&lines=5&cursor=0"
	want := []proto.Message{
		&platformv1.ReadVMLogsRequest{Id: "vm-1", Since: since, Until: until, Lines: 5, Cursor: "0"},
		&platformv1.ReadContainerLogsRequest{Id: "ctr-1", Since: since, Until: until, Lines: 5, Cursor: "0", Stdout: true},
	}
	for i, target := range []string{logTargets[0].target + query, logTargets[1].target + query + "&stdout=true"} {
		server := &logServer{}

		rec := serveCompute(t, server, http.MethodGet, target, "")

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.True(t, proto.Equal(want[i], server.req), "want %v, got %v", want[i], server.req)
	}
}
