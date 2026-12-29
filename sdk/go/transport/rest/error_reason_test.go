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

package rest

import (
	"net/http"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestTranslateErrorToGRPC_HandsOnTheReason(t *testing.T) {
	err := translateErrorToGRPC(ErrHTTPStatus{
		StatusCode: http.StatusServiceUnavailable,
		Body:       `{"error":"no pxe here","reason":"SERVICE_NOT_CONFIGURED","service":"pxe"}`,
	})
	st := status.Convert(err)
	if st.Code() != codes.Unavailable || st.Message() != "no pxe here" {
		t.Fatalf("status = %v", st)
	}
	if len(st.Details()) != 1 {
		t.Fatalf("details = %v, want one", st.Details())
	}
	info, ok := st.Details()[0].(*errdetails.ErrorInfo)
	if !ok || info.GetReason() != "SERVICE_NOT_CONFIGURED" || info.GetDomain() != errorInfoDomain ||
		info.GetMetadata()["service"] != "pxe" {
		t.Errorf("detail = %v", st.Details()[0])
	}
}

// The node reports an absent service with 503 only. The same body under
// another status is a failure of a service that is there.
func TestTranslateErrorToGRPC_ReasonOfAnotherStatusIsDropped(t *testing.T) {
	for _, code := range []int{http.StatusInternalServerError, http.StatusBadGateway, http.StatusConflict} {
		err := translateErrorToGRPC(ErrHTTPStatus{
			StatusCode: code,
			Body:       `{"error":"broken","reason":"SERVICE_NOT_CONFIGURED","service":"pxe"}`,
		})
		st := status.Convert(err)
		if st.Code() == codes.OK || st.Message() != "broken" || len(st.Details()) != 0 {
			t.Errorf("HTTP %d: status = %v, details = %v; want an error without a detail", code, st, st.Details())
		}
	}
}

func TestTranslateErrorToGRPC_NoReasonNoDetail(t *testing.T) {
	for _, body := range []string{`{"error":"down"}`, "down", ""} {
		err := translateErrorToGRPC(ErrHTTPStatus{StatusCode: http.StatusServiceUnavailable, Body: body})
		if details := status.Convert(err).Details(); len(details) != 0 {
			t.Errorf("body %q: details = %v, want none", body, details)
		}
	}
}
