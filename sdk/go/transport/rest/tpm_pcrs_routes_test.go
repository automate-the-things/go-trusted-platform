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
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestTPMGetPCRsRoute_SendsTheSelection pins GetPCRs to POST: the web
// server reads indices and bank from the body of a POST and ignores the body
// of a GET, so a selection sent with GET is lost.
func TestTPMGetPCRsRoute_SendsTheSelection(t *testing.T) {
	var method, path string
	var sent map[string]any
	a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health/live" {
			w.WriteHeader(http.StatusOK)
			return
		}
		method, path = r.Method, r.URL.Path
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &sent); err != nil {
				t.Errorf("decode request body: %v", err)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(envelope(`{}`)))
	})

	if err := a.Connection().Invoke(context.Background(), platformv1.TPMService_GetPCRs_FullMethodName,
		&platformv1.GetPCRsRequest{Indices: []uint32{23}, Bank: platformv1.PCRBank_PCR_BANK_SHA256},
		&platformv1.GetPCRsResponse{}); err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if method != http.MethodPost || path != "/api/v1/tpm/pcrs" {
		t.Errorf("request = %s %s, want POST /api/v1/tpm/pcrs", method, path)
	}
	indices, _ := sent["indices"].([]any)
	if len(indices) != 1 || indices[0] != float64(23) {
		t.Errorf("body indices = %v, want [23]", sent["indices"])
	}
	if sent["bank"] == nil {
		t.Errorf("body = %v, want the bank", sent)
	}
}
