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

package iam

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestRESTAdapterCheckPermissionEnvelope: the permissions/check route
// answers its decision inside the Success200 envelope; the adapter reads
// the allow from the payload, not from the envelope's top level.
func TestRESTAdapterCheckPermissionEnvelope(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"code":    http.StatusOK,
			"error":   "",
			"success": true,
			"payload": map[string]interface{}{
				"allowed":            true,
				"matched_policy":     "docs",
				"matched_rule":       "allow-read",
				"evaluation_time_ns": 1500,
			},
		})
	}))
	defer srv.Close()

	a := &RESTAdapter{endpoint: srv.URL, client: srv.Client()}
	res, err := a.CheckPermission(context.Background(), CheckPermissionOptions{
		TenantID: "acme", SubjectID: "alice", Action: "read", Resource: "doc/1",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotPath != "/api/v1/iam/tenants/acme/permissions/check" {
		t.Fatalf("path = %q", gotPath)
	}
	if !res.Allowed || res.MatchedPolicy != "docs" || res.MatchedRule != "allow-read" || res.EvaluationTimeNs != 1500 {
		t.Fatalf("enveloped allow not decoded: %+v", res)
	}
}

// TestRESTAdapterCheckPermissionNeedsDecision: a successful reply whose
// decision is missing or null is an error, never a denial; an explicit
// false is a denial.
func TestRESTAdapterCheckPermissionNeedsDecision(t *testing.T) {
	for name, tc := range map[string]struct {
		body    string
		wantErr bool
	}{
		"empty object":         {`{}`, true},
		"null payload":         {`{"code":200,"success":true,"payload":null}`, true},
		"empty payload":        {`{"code":200,"success":true,"payload":{}}`, true},
		"null decision":        {`{"code":200,"success":true,"payload":{"allowed":null}}`, true},
		"decision absent":      {`{"code":200,"success":true,"payload":{"matched_rule":"r"}}`, true},
		"explicit false":       {`{"code":200,"success":true,"payload":{"allowed":false}}`, false},
		"explicit false, flat": {`{"allowed":false}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			a := &RESTAdapter{endpoint: srv.URL, client: srv.Client()}
			res, err := a.CheckPermission(context.Background(), CheckPermissionOptions{
				TenantID: "acme", SubjectID: "alice", Action: "read", Resource: "doc/1",
			})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("a reply without a decision was accepted: %+v", res)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.Allowed {
				t.Fatalf("explicit false decoded as allowed")
			}
		})
	}
}
