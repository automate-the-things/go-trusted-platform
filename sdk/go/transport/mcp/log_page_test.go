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

package mcp

import (
	"errors"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// logPageRequests is a request of each paged log read that names cursor.
func logPageRequests(cursor string) map[string]proto.Message {
	return map[string]proto.Message{
		platformv1.ComputeService_ReadVMLogs_FullMethodName:        &platformv1.ReadVMLogsRequest{Id: "w-1", Cursor: cursor},
		platformv1.ComputeService_ReadContainerLogs_FullMethodName: &platformv1.ReadContainerLogsRequest{Id: "w-1", Cursor: cursor},
	}
}

func TestLogPageReply_NeedsAPositionToReadOnFrom(t *testing.T) {
	tests := []struct {
		name    string
		cursor  string
		result  map[string]interface{}
		refused bool
	}{
		{"a tail without a cursor", "", map[string]interface{}{"count": 1, "entries": []interface{}{map[string]interface{}{"message": "one"}}}, true},
		{"text without a page", "", map[string]interface{}{"logs": "one\n"}, true},
		{"no cursor on a later page", "2", map[string]interface{}{"end": false}, true},
		{"the cursor asked for", "2", map[string]interface{}{"next_cursor": "2", "end": false}, true},
		{"a later cursor", "2", map[string]interface{}{"next_cursor": "4", "end": false}, false},
		{"the end at the cursor asked for", "2", map[string]interface{}{"next_cursor": "2", "end": true}, false},
		{"the end without a cursor", "", map[string]interface{}{"end": true}, false},
	}
	for _, tt := range tests {
		for method, request := range logPageRequests(tt.cursor) {
			t.Run(tt.name+" "+logPageTools[method].tool, func(t *testing.T) {
				_, err := invokePhase35(t, map[string]interface{}{logPageTools[method].tool: tt.result}, method, request, &platformv1.ReadLogsResponse{})
				if !tt.refused {
					if err != nil {
						t.Fatalf("Invoke: %v", err)
					}
					return
				}
				if status.Code(err) != codes.Internal || !strings.Contains(err.Error(), method) {
					t.Errorf("Invoke error = %v, want Internal naming %s", err, method)
				}
				var without errLogPageWithoutNext
				if err := mcpRequestReplyDecoders[method](request, tt.result, &platformv1.ReadLogsResponse{}); !errors.As(err, &without) || without.method != method {
					t.Errorf("decoder error = %v, want errLogPageWithoutNext for %s", err, method)
				}
			})
		}
	}
}

func TestLogPageReply_RefusesOtherTypes(t *testing.T) {
	for method, request := range logPageRequests("") {
		decode := mcpRequestReplyDecoders[method]
		result := map[string]interface{}{"end": true}
		var args ErrUnexpectedArgsType
		if err := decode(&platformv1.StartVMRequest{}, result, &platformv1.ReadLogsResponse{}); !errors.As(err, &args) || args.Method != method {
			t.Errorf("%s with a StartVMRequest = %v", method, err)
		}
		var reply ErrUnexpectedReplyType
		if err := decode(request, result, &platformv1.Status{}); !errors.As(err, &reply) || reply.Method != method {
			t.Errorf("%s into a Status = %v", method, err)
		}
		if err := decode(request, map[string]interface{}{"end": "maybe"}, &platformv1.ReadLogsResponse{}); err == nil {
			t.Errorf("%s took an end that is not a boolean", method)
		}
	}
}
