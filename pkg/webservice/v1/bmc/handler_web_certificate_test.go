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

package bmc

import (
	"context"
	"errors"
	"net/http"
	"testing"

	bmcpkg "github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

func TestGetWebCertificate_964(t *testing.T) {
	pick := func(h RestHandler) http.HandlerFunc { return h.GetWebCertificate }
	route := "/bmc/{profileID}/certificate"

	t.Run("success", func(t *testing.T) {
		var gotID uint64
		svc := &mockBMCService{getWebCertificateFn: func(_ context.Context, id uint64) (*bmcpkg.CertificateInfo, error) {
			gotID = id
			return &bmcpkg.CertificateInfo{Subject: "CN=bmc-42"}, nil
		}}
		rw := serveBMC(t, svc, http.MethodGet, route, "/bmc/42/certificate", "", pick)
		if rw.lastStatus != http.StatusOK {
			t.Fatalf("status = %d, want 200", rw.lastStatus)
		}
		if gotID != 42 {
			t.Errorf("profile id = %d, want 42", gotID)
		}
		info, ok := rw.lastBody.(*bmcpkg.CertificateInfo)
		if !ok || info.Subject != "CN=bmc-42" {
			t.Errorf("body = %#v, want certificate info for CN=bmc-42", rw.lastBody)
		}
	})

	t.Run("invalid_profile_id", func(t *testing.T) {
		rw := serveBMC(t, &mockBMCService{}, http.MethodGet, route, "/bmc/abc/certificate", "", pick)
		if rw.lastStatus != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rw.lastStatus)
		}
		if e := assertErrAs[ErrInvalidProfileID](t, rw.lastErr); e.ID != "abc" {
			t.Errorf("ID = %q, want abc", e.ID)
		}
	})

	t.Run("profile_not_found", func(t *testing.T) {
		svc := &mockBMCService{getWebCertificateFn: func(_ context.Context, id uint64) (*bmcpkg.CertificateInfo, error) {
			return nil, bmcpkg.ErrProfileNotFound{ProfileID: id}
		}}
		rw := serveBMC(t, svc, http.MethodGet, route, "/bmc/7/certificate", "", pick)
		if rw.lastStatus != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", rw.lastStatus)
		}
		if e := assertErrAs[bmcpkg.ErrProfileNotFound](t, rw.lastErr); e.ProfileID != 7 {
			t.Errorf("ProfileID = %d, want 7", e.ProfileID)
		}
	})

	t.Run("service_error", func(t *testing.T) {
		svc := &mockBMCService{getWebCertificateFn: func(context.Context, uint64) (*bmcpkg.CertificateInfo, error) {
			return nil, errFakeBMC{}
		}}
		rw := serveBMC(t, svc, http.MethodGet, route, "/bmc/7/certificate", "", pick)
		if rw.lastStatus != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rw.lastStatus)
		}
		e := assertErrAs[ErrServiceError](t, rw.lastErr)
		if e.Operation != "get web certificate" || !errors.Is(e.Cause, errFakeBMC{}) {
			t.Errorf("service error = %+v, want get web certificate caused by fake failure", e)
		}
	})
}

func TestReplaceWebCertificate_964(t *testing.T) {
	pick := func(h RestHandler) http.HandlerFunc { return h.ReplaceWebCertificate }
	route := "/bmc/{profileID}/certificate"

	t.Run("success_passes_pem_to_service", func(t *testing.T) {
		var gotID uint64
		var gotCert, gotKey []byte
		svc := &mockBMCService{replaceWebCertFn: func(_ context.Context, id uint64, certPEM, keyPEM []byte) error {
			gotID, gotCert, gotKey = id, certPEM, keyPEM
			return nil
		}}
		rw := serveBMC(t, svc, http.MethodPut, route, "/bmc/9/certificate",
			`{"cert_pem":"CERT","key_pem":"KEY"}`, pick)
		if rw.lastStatus != http.StatusOK {
			t.Fatalf("status = %d, want 200", rw.lastStatus)
		}
		if gotID != 9 || string(gotCert) != "CERT" || string(gotKey) != "KEY" {
			t.Errorf("service got id=%d cert=%q key=%q", gotID, gotCert, gotKey)
		}
	})

	badRequests := []struct {
		name  string
		path  string
		body  string
		check func(t *testing.T, err error)
	}{
		{"invalid_profile_id", "/bmc/x/certificate", `{}`, func(t *testing.T, err error) { assertErrAs[ErrInvalidProfileID](t, err) }},
		{"invalid_json", "/bmc/9/certificate", `{`, func(t *testing.T, err error) { assertErrAs[ErrInvalidRequestBody](t, err) }},
		{"missing_cert", "/bmc/9/certificate", `{"key_pem":"KEY"}`, func(t *testing.T, err error) { assertErrAs[ErrMissingCertPEM](t, err) }},
		{"missing_key", "/bmc/9/certificate", `{"cert_pem":"CERT"}`, func(t *testing.T, err error) { assertErrAs[ErrMissingKeyPEM](t, err) }},
	}
	for _, tc := range badRequests {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			svc := &mockBMCService{replaceWebCertFn: func(context.Context, uint64, []byte, []byte) error {
				called = true
				return nil
			}}
			rw := serveBMC(t, svc, http.MethodPut, route, tc.path, tc.body, pick)
			if rw.lastStatus != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rw.lastStatus)
			}
			tc.check(t, rw.lastErr)
			if called {
				t.Error("service called for a rejected request")
			}
		})
	}

	t.Run("service_error", func(t *testing.T) {
		svc := &mockBMCService{replaceWebCertFn: func(context.Context, uint64, []byte, []byte) error {
			return errFakeBMC{}
		}}
		rw := serveBMC(t, svc, http.MethodPut, route, "/bmc/9/certificate",
			`{"cert_pem":"CERT","key_pem":"KEY"}`, pick)
		if rw.lastStatus != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rw.lastStatus)
		}
		if e := assertErrAs[ErrServiceError](t, rw.lastErr); e.Operation != "replace web certificate" {
			t.Errorf("Operation = %q", e.Operation)
		}
	})
}
