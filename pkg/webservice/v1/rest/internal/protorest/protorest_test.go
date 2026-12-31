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

package protorest_test

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/restwire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/internal/protorest"
)

func newWriter() response.HttpWriter {
	return response.NewResponseWriter(logging.NewLogger(slog.LevelError, io.Discard), nil)
}

func TestDecodeRequest_NilBody(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	msg := &wrapperspb.StringValue{}
	require.NoError(t, protorest.DecodeRequest(req, msg))
	assert.Equal(t, "", msg.Value)
}

func TestDecodeRequest_EmptyBody(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(""))
	msg := &wrapperspb.StringValue{}
	require.NoError(t, protorest.DecodeRequest(req, msg))
}

func TestDecodeRequest_ValidJSON(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(`"hello"`))
	msg := &wrapperspb.StringValue{}
	require.NoError(t, protorest.DecodeRequest(req, msg))
	assert.Equal(t, "hello", msg.Value)
}

func TestDecodeRequest_InvalidJSON(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader("not-json"))
	msg := &wrapperspb.StringValue{}
	err := protorest.DecodeRequest(req, msg)
	require.Error(t, err)
	var typed *protorest.ErrInvalidJSON
	assert.ErrorAs(t, err, &typed)
}

func TestDecodeRequest_DiscardsUnknownFields(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(`{"page":3,"unknown":99}`))
	msg := &platformv1.PaginationRequest{}
	require.NoError(t, protorest.DecodeRequest(req, msg))
	assert.Equal(t, uint32(3), msg.Page)
}

func TestWriteSuccess_NilEmits200(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	protorest.WriteSuccess(w, req, newWriter(), nil)
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestWriteSuccess_MarshalsProto(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	protorest.WriteSuccess(w, req, newWriter(), &platformv1.PaginationRequest{Page: 7, PageSize: 25})
	assert.Equal(t, http.StatusOK, w.Code)
	var env restwire.WebServiceResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
	assert.True(t, env.Success)
	assert.Equal(t, http.StatusOK, env.Code)
	body, err := json.Marshal(env.Payload)
	require.NoError(t, err)
	assert.Contains(t, string(body), `"page":7`)
}

func TestWriteSuccessStatus_201(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	protorest.WriteSuccessStatus(w, req, newWriter(), http.StatusCreated, &emptypb.Empty{})
	assert.Equal(t, http.StatusCreated, w.Code)
}

func TestWriteError_NilFallsBackTo500(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	protorest.WriteError(w, req, newWriter(), nil)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestWriteError_GRPCCodeMapping(t *testing.T) {
	cases := []struct {
		code   codes.Code
		status int
	}{
		{codes.NotFound, http.StatusNotFound},
		{codes.InvalidArgument, http.StatusBadRequest},
		{codes.OutOfRange, http.StatusBadRequest},
		{codes.Unauthenticated, http.StatusUnauthorized},
		{codes.AlreadyExists, http.StatusConflict},
		{codes.Aborted, http.StatusConflict},
		// A precondition the resource's current state fails is a conflict
		// with that state, not a malformed request (#665).
		{codes.FailedPrecondition, http.StatusConflict},
		{codes.Unavailable, http.StatusServiceUnavailable},
		{codes.DeadlineExceeded, http.StatusGatewayTimeout},
		{codes.Unimplemented, http.StatusNotImplemented},
		{codes.ResourceExhausted, http.StatusTooManyRequests},
		{codes.Internal, http.StatusInternalServerError},
	}
	for _, tc := range cases {
		t.Run(tc.code.String(), func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			protorest.WriteError(w, req, newWriter(), status.Error(tc.code, "boom"))
			assert.Equal(t, tc.status, w.Code)
		})
	}
}

func TestWriteError_PlainErrorIs500(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	protorest.WriteError(w, req, newWriter(), errors.New("plain"))
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestQueryUint32(t *testing.T) {
	cases := []struct {
		raw    string
		want   uint32
		hasErr bool
	}{
		{"", 0, false},
		{"10", 10, false},
		{"abc", 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/x?n="+tc.raw, nil)
			got, err := protorest.QueryUint32(r, "n")
			if tc.hasErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestQueryBool(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/x?b=true", nil)
	got, err := protorest.QueryBool(r, "b")
	require.NoError(t, err)
	assert.True(t, got)

	r = httptest.NewRequest(http.MethodGet, "/x?b=junk", nil)
	_, err = protorest.QueryBool(r, "b")
	assert.Error(t, err)
}

func TestQueryTime(t *testing.T) {
	want := time.Date(2026, 8, 1, 12, 0, 0, 500, time.UTC)
	for _, raw := range []string{"2026-08-01T12:00:00.0000005Z", "2026-08-01T13:00:00.0000005%2B01:00"} {
		r := httptest.NewRequest(http.MethodGet, "/x?t="+raw, nil)
		got, err := protorest.QueryTime(r, "t")
		require.NoError(t, err)
		assert.True(t, want.Equal(got.AsTime()), "%s gave %s", raw, got.AsTime())
	}

	got, err := protorest.QueryTime(httptest.NewRequest(http.MethodGet, "/x", nil), "t")
	require.NoError(t, err)
	assert.Nil(t, got, "a missing time is no bound, not the zero time")

	_, err = protorest.QueryTime(httptest.NewRequest(http.MethodGet, "/x?t=yesterday", nil), "t")
	var invalid *protorest.ErrInvalidQuery
	require.ErrorAs(t, err, &invalid)
	assert.Equal(t, "t", invalid.Name)
	assert.Equal(t, "yesterday", invalid.Value)
}

func TestErrorTypes(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{&protorest.ErrReadBodyFailed{Cause: errors.New("io")}, "failed to read request body: io"},
		{&protorest.ErrReadBodyFailed{}, "failed to read request body"},
		{&protorest.ErrInvalidJSON{Cause: errors.New("syntax")}, "invalid request body: syntax"},
		{&protorest.ErrInvalidJSON{}, "invalid request body"},
		{&protorest.ErrMarshalFailed{Cause: errors.New("oops")}, "failed to encode response: oops"},
		{&protorest.ErrUnknown{}, "unknown internal error"},
		{&protorest.ErrServiceUnavailable{Service: "svc"}, "svc service is not available"},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, tc.err.Error())
	}
}

// decodeEnvelope reads the JSON error body the writer produced.
func decodeEnvelope(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	return body
}

// notConfiguredStatus builds the status a daemon gRPC service returns
// when its backend is absent on this node — codes.Unavailable carrying
// the ErrorInfo detail. It mirrors
// pkg/api/daemon/service_not_configured.go without importing it, so the
// REST layer's contract is pinned independently of the producer.
func notConfiguredStatus(t *testing.T, service, msg string) error {
	t.Helper()
	st, err := status.New(codes.Unavailable, msg).WithDetails(&errdetails.ErrorInfo{
		Reason:   response.ReasonServiceNotConfigured,
		Domain:   response.ErrorInfoDomain,
		Metadata: map[string]string{"service": service},
	})
	require.NoError(t, err)
	return st.Err()
}

func TestWriteError_ServiceUnavailableCarriesDiscriminator(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	protorest.WriteError(w, req, newWriter(), &protorest.ErrServiceUnavailable{Service: "pxe"})

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	body := decodeEnvelope(t, w)
	assert.Equal(t, response.ReasonServiceNotConfigured, body["reason"])
	assert.Equal(t, "pxe", body["service"])
	assert.Equal(t, false, body["success"])
}

func TestWriteError_UnavailableWithErrorInfoCarriesDiscriminator(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	protorest.WriteError(w, req, newWriter(),
		notConfiguredStatus(t, "gateway", "gateway service is not configured on this node"))

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	body := decodeEnvelope(t, w)
	assert.Equal(t, response.ReasonServiceNotConfigured, body["reason"])
	assert.Equal(t, "gateway", body["service"])
}

func TestWriteError_UnavailableWithoutErrorInfoOmitsDiscriminator(t *testing.T) {
	// A configured service reporting a transient outage. It is still a
	// 503, but a client must NOT read it as "this node does not host
	// the service" — that distinction is the whole point of the
	// discriminator.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	protorest.WriteError(w, req, newWriter(),
		status.Error(codes.Unavailable, "gateway is not running"))

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	body := decodeEnvelope(t, w)
	_, hasReason := body["reason"]
	assert.False(t, hasReason, "transient 503 must not carry the not-configured discriminator")
}

func TestWriteError_UnavailableWithForeignErrorInfoOmitsDiscriminator(t *testing.T) {
	// An ErrorInfo from another API that happens to use the same reason
	// string is scoped out by the domain check, so it cannot be
	// mistaken for this platform's contract.
	st, err := status.New(codes.Unavailable, "upstream said so").WithDetails(&errdetails.ErrorInfo{
		Reason:   response.ReasonServiceNotConfigured,
		Domain:   "example.com",
		Metadata: map[string]string{"service": "gateway"},
	})
	require.NoError(t, err)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	protorest.WriteError(w, req, newWriter(), st.Err())

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	body := decodeEnvelope(t, w)
	_, hasReason := body["reason"]
	assert.False(t, hasReason, "a foreign ErrorInfo domain must not satisfy the contract")
}

func TestWriteError_NonUnavailableIgnoresErrorInfo(t *testing.T) {
	// isServiceNotConfigured requires the 503 status too; the server
	// must not emit the discriminator under any other status.
	st, err := status.New(codes.Internal, "backend blew up").WithDetails(&errdetails.ErrorInfo{
		Reason:   response.ReasonServiceNotConfigured,
		Domain:   response.ErrorInfoDomain,
		Metadata: map[string]string{"service": "pxe"},
	})
	require.NoError(t, err)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	protorest.WriteError(w, req, newWriter(), st.Err())

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	body := decodeEnvelope(t, w)
	_, hasReason := body["reason"]
	assert.False(t, hasReason)
}

func TestWriteError_UnavailableWithOtherReasonOmitsDiscriminator(t *testing.T) {
	// This platform's domain, but a different reason: the service is
	// present and reporting something else, so the not-configured
	// contract must not fire.
	st, err := status.New(codes.Unavailable, "gateway is draining").WithDetails(&errdetails.ErrorInfo{
		Reason:   "SERVICE_DRAINING",
		Domain:   response.ErrorInfoDomain,
		Metadata: map[string]string{"service": "gateway"},
	})
	require.NoError(t, err)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	protorest.WriteError(w, req, newWriter(), st.Err())

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	body := decodeEnvelope(t, w)
	_, hasReason := body["reason"]
	assert.False(t, hasReason, "a different reason must not satisfy the not-configured contract")
}

// failingBody is a request body whose Read always fails.
type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errBodyRead{} }

func (failingBody) Close() error { return nil }

// wrappedErr wraps another error, as service layers do around gRPC statuses.
type wrappedErr struct{ inner error }

func (e *wrappedErr) Error() string { return "wrapped: " + e.inner.Error() }

func (e *wrappedErr) Unwrap() error { return e.inner }

// okStatusErr is a non-nil error carrying a gRPC OK status.
type okStatusErr struct{}

func (okStatusErr) Error() string { return "ok" }

func (okStatusErr) GRPCStatus() *status.Status { return status.New(codes.OK, "ok") }

func coverageWriter() response.HttpWriter {
	return response.NewResponseWriter(logging.NewLogger(slog.LevelError, io.Discard), nil)
}

func coverageEnvelope(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	return body
}

func TestDecodeRequest_ReadFailureIsTyped(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	req.Body = failingBody{}

	err := protorest.DecodeRequest(req, &wrapperspb.StringValue{})

	var readErr *protorest.ErrReadBodyFailed
	require.ErrorAs(t, err, &readErr)
	assert.ErrorIs(t, err, errBodyRead{})
	assert.Contains(t, err.Error(), "body read failed")
}

func TestDecodeRequest_MalformedJSONUnwrapsCause(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(`{"value":`))

	err := protorest.DecodeRequest(req, &wrapperspb.StringValue{})

	var jsonErr *protorest.ErrInvalidJSON
	require.ErrorAs(t, err, &jsonErr)
	require.NotNil(t, errors.Unwrap(err))
	assert.Equal(t, jsonErr.Cause, errors.Unwrap(err))
}

func TestWriteSuccessStatus_NilMessage(t *testing.T) {
	tests := []struct {
		name   string
		status int
		want   int
	}{
		{name: "created", status: http.StatusCreated, want: http.StatusCreated},
		{name: "ok", status: http.StatusOK, want: http.StatusOK},
		{name: "accepted falls back to ok", status: http.StatusAccepted, want: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/x", nil)

			protorest.WriteSuccessStatus(w, req, coverageWriter(), tt.status, nil)

			assert.Equal(t, tt.want, w.Code)
			assert.Equal(t, true, coverageEnvelope(t, w)["success"])
		})
	}
}

func TestWriteSuccessStatus_MarshalFailureIs500(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)

	// protojson refuses a proto3 string field holding invalid UTF-8.
	protorest.WriteSuccessStatus(w, req, coverageWriter(), http.StatusOK, wrapperspb.String("\xff"))

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Equal(t, false, coverageEnvelope(t, w)["success"])
}

func TestWriteSuccessStatus_PayloadEnvelope(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/x", nil)

	protorest.WriteSuccessStatus(w, req, coverageWriter(), http.StatusCreated, wrapperspb.String("abc"))

	require.Equal(t, http.StatusCreated, w.Code)
	body := coverageEnvelope(t, w)
	assert.Equal(t, true, body["success"])
	assert.Equal(t, float64(http.StatusCreated), body["code"])
	assert.Equal(t, "abc", body["payload"])
}

func TestWriteError_StatusMapping(t *testing.T) {
	tests := []struct {
		code codes.Code
		want int
	}{
		{codes.InvalidArgument, http.StatusBadRequest},
		{codes.OutOfRange, http.StatusBadRequest},
		{codes.Unauthenticated, http.StatusUnauthorized},
		{codes.PermissionDenied, http.StatusForbidden},
		{codes.NotFound, http.StatusNotFound},
		{codes.AlreadyExists, http.StatusConflict},
		{codes.Aborted, http.StatusConflict},
		{codes.FailedPrecondition, http.StatusConflict},
		{codes.ResourceExhausted, http.StatusTooManyRequests},
		{codes.Unimplemented, http.StatusNotImplemented},
		{codes.Unavailable, http.StatusServiceUnavailable},
		{codes.DeadlineExceeded, http.StatusGatewayTimeout},
		{codes.Internal, http.StatusInternalServerError},
		{codes.Unknown, http.StatusInternalServerError},
	}
	for _, tt := range tests {
		t.Run(tt.code.String(), func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/x", nil)

			protorest.WriteError(w, req, coverageWriter(), status.Error(tt.code, "boom"))

			assert.Equal(t, tt.want, w.Code)
		})
	}
}

func TestWriteError_OKStatusIs200(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)

	// status.Error(codes.OK, ...) is nil, so an OK status only reaches
	// WriteError through an error that reports it via GRPCStatus.
	protorest.WriteError(w, req, coverageWriter(), okStatusErr{})

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, true, coverageEnvelope(t, w)["success"])
}

func TestWriteError_ConflictCarriesMessage(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)

	protorest.WriteError(w, req, coverageWriter(), status.Error(codes.FailedPrecondition, "sealed"))

	require.Equal(t, http.StatusConflict, w.Code)
	body := coverageEnvelope(t, w)
	assert.Equal(t, false, body["success"])
	assert.Equal(t, float64(http.StatusConflict), body["code"])
	assert.Contains(t, body["error"], "sealed")
}

func TestWriteError_WrappedStatusIsMapped(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)

	err := &wrappedErr{inner: status.Error(codes.NotFound, "missing")}
	protorest.WriteError(w, req, coverageWriter(), err)

	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestWriteError_WrappedServiceUnavailable(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)

	err := &wrappedErr{inner: &protorest.ErrServiceUnavailable{Service: "kms"}}
	protorest.WriteError(w, req, coverageWriter(), err)

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.Contains(t, w.Body.String(), "kms")
}

func TestQueryUint64(t *testing.T) {
	tests := []struct {
		name    string
		query   string
		want    uint64
		wantErr bool
	}{
		{name: "absent", query: "", want: 0},
		{name: "max", query: "n=18446744073709551615", want: 18446744073709551615},
		{name: "zero", query: "n=0", want: 0},
		{name: "overflow", query: "n=18446744073709551616", wantErr: true},
		{name: "negative", query: "n=-1", wantErr: true},
		{name: "not a number", query: "n=abc", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/x?"+tt.query, nil)

			got, err := protorest.QueryUint64(req, "n")

			if !tt.wantErr {
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
				return
			}
			var queryErr *protorest.ErrInvalidQuery
			require.ErrorAs(t, err, &queryErr)
			assert.Equal(t, "n", queryErr.Name)
			assert.Zero(t, got)
			var numErr *strconv.NumError
			assert.ErrorAs(t, err, &numErr)
		})
	}
}

func TestQueryBool_InvalidIsTyped(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/x?flag=maybe", nil)

	got, err := protorest.QueryBool(req, "flag")

	assert.False(t, got)
	var queryErr *protorest.ErrInvalidQuery
	require.ErrorAs(t, err, &queryErr)
	assert.Equal(t, "maybe", queryErr.Value)
	assert.Equal(t, `invalid query parameter "flag" ("maybe"): `+queryErr.Cause.Error(), err.Error())
}

func TestIsProtoMessage(t *testing.T) {
	tests := []struct {
		name string
		v    any
		want bool
	}{
		{name: "proto message", v: &emptypb.Empty{}, want: true},
		{name: "wrapper message", v: wrapperspb.Bool(true), want: true},
		{name: "plain struct", v: struct{}{}, want: false},
		{name: "string", v: "x", want: false},
		{name: "nil", v: nil, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, protorest.IsProtoMessage(tt.v))
		})
	}
}
