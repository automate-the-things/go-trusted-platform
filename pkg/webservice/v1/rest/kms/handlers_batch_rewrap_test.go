// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.
package kms

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// batchRewrapCrypto answers the batch and rewrap calls the console KMS
// card makes, recording what reached the crypto service.
type batchRewrapCrypto struct {
	cryptoclient.Client
	encReq    *cryptoclient.EncryptBatchRequest
	decReq    *cryptoclient.DecryptBatchRequest
	rewrapReq *cryptoclient.RewrapRequest
}

func (f *batchRewrapCrypto) EncryptBatch(_ context.Context, req *cryptoclient.EncryptBatchRequest) (*cryptoclient.EncryptBatchResponse, error) {
	f.encReq = req
	out := &cryptoclient.EncryptBatchResponse{KeyID: req.KeyID, KeyVersion: 2}
	for _, it := range req.Items {
		out.Results = append(out.Results, cryptoclient.BatchEncryptResult{Ciphertext: append([]byte("ct:"), it.Plaintext...), Nonce: []byte("n")})
	}
	return out, nil
}

func (f *batchRewrapCrypto) DecryptBatch(_ context.Context, req *cryptoclient.DecryptBatchRequest) (*cryptoclient.DecryptBatchResponse, error) {
	f.decReq = req
	out := &cryptoclient.DecryptBatchResponse{KeyID: req.KeyID}
	for i := range req.Items {
		if i == 1 {
			out.Results = append(out.Results, cryptoclient.BatchDecryptResult{Error: "authentication failed"})
			continue
		}
		out.Results = append(out.Results, cryptoclient.BatchDecryptResult{Plaintext: []byte("pt")})
	}
	return out, nil
}

func (f *batchRewrapCrypto) Rewrap(_ context.Context, req *cryptoclient.RewrapRequest) (*cryptoclient.RewrapResponse, error) {
	f.rewrapReq = req
	return &cryptoclient.RewrapResponse{KeyID: req.KeyID, OldKeyVersion: 1, NewKeyVersion: 3, Ciphertext: []byte("new"), Nonce: []byte("n2")}, nil
}

// serveConsoleKMS sends one request through the console listener's KMS
// routes, as mounted under /api/v1.
func serveConsoleKMS(t *testing.T, crypto cryptoclient.Client, path, body string) map[string]any {
	t.Helper()
	logger := logging.DefaultLogger()
	root := mux.NewRouter()
	NewKMSRouter(logger, nil, crypto, nil, nil, response.NewResponseWriter(logger, nil)).
		RegisterRoutes(root.PathPrefix("/api/v1").Subrouter())
	rec := httptest.NewRecorder()
	root.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader([]byte(body))))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST %s = %d, want 200 (body: %s)", path, rec.Code, rec.Body.String())
	}
	var env map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	data, ok := env["payload"].(map[string]any)
	if !ok {
		t.Fatalf("POST %s: no payload object in %s", path, rec.Body.String())
	}
	return data
}

// The console KMS card's batch and rewrap operations reach the crypto
// service through the console listener, with the SDK's wire shapes (Codex
// P1 #2180).
func TestConsoleKMS_BatchEncrypt(t *testing.T) {
	crypto := &batchRewrapCrypto{}
	got := serveConsoleKMS(t, crypto, "/api/v1/kms/batch-encrypt",
		`{"key_id":"kek","items":[{"item_id":"a","plaintext":"`+b64("one")+`"},{"item_id":"b","plaintext":"`+b64("two")+`"}]}`)
	if crypto.encReq == nil || crypto.encReq.KeyID != "kek" || len(crypto.encReq.Items) != 2 || string(crypto.encReq.Items[1].Plaintext) != "two" {
		t.Fatalf("crypto request = %+v", crypto.encReq)
	}
	results, _ := got["results"].([]any)
	if got["key_id"] != "kek" || got["key_version"] != float64(2) || len(results) != 2 || got["success_count"] != float64(2) {
		t.Fatalf("response = %v", got)
	}
	first, _ := results[0].(map[string]any)
	if first["item_id"] != "a" || first["ciphertext"] != b64("ct:one") || first["nonce"] != b64("n") {
		t.Fatalf("results[0] = %v", first)
	}
}

func TestConsoleKMS_BatchDecrypt(t *testing.T) {
	crypto := &batchRewrapCrypto{}
	got := serveConsoleKMS(t, crypto, "/api/v1/kms/batch-decrypt",
		`{"key_id":"kek","items":[{"item_id":"a","ciphertext":"`+b64("x")+`","nonce":"`+b64("n")+`"},{"item_id":"b","ciphertext":"`+b64("y")+`"}]}`)
	if crypto.decReq == nil || len(crypto.decReq.Items) != 2 || string(crypto.decReq.Items[0].Nonce) != "n" {
		t.Fatalf("crypto request = %+v", crypto.decReq)
	}
	results, _ := got["results"].([]any)
	if len(results) != 2 || got["success_count"] != float64(1) || got["failure_count"] != float64(1) {
		t.Fatalf("response = %v", got)
	}
	second, _ := results[1].(map[string]any)
	if second["item_id"] != "b" || second["error"] != "authentication failed" {
		t.Fatalf("results[1] = %v", second)
	}
}

func TestConsoleKMS_Rewrap(t *testing.T) {
	crypto := &batchRewrapCrypto{}
	got := serveConsoleKMS(t, crypto, "/api/v1/kms/rewrap",
		`{"source_key_id":"kek","destination_key_id":"kek","ciphertext":"`+b64("old")+`","source_nonce":"`+b64("n")+`"}`)
	if crypto.rewrapReq == nil || crypto.rewrapReq.KeyID != "kek" || string(crypto.rewrapReq.Ciphertext) != "old" || string(crypto.rewrapReq.Nonce) != "n" {
		t.Fatalf("crypto request = %+v", crypto.rewrapReq)
	}
	if got["source_key_id"] != "kek" || got["destination_key_id"] != "kek" || got["ciphertext"] != b64("new") ||
		got["nonce"] != b64("n2") || got["dest_key_version"] != float64(3) {
		t.Fatalf("response = %v", got)
	}
}

// A rewrap to a different key is a cross-key re-encryption the crypto
// service's rewrap does not do: refuse it rather than re-encrypt under the
// source key.
func TestConsoleKMS_RewrapOtherDestinationRefused(t *testing.T) {
	crypto := &batchRewrapCrypto{}
	logger := logging.DefaultLogger()
	root := mux.NewRouter()
	NewKMSRouter(logger, nil, crypto, nil, nil, response.NewResponseWriter(logger, nil)).
		RegisterRoutes(root.PathPrefix("/api/v1").Subrouter())
	rec := httptest.NewRecorder()
	root.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/kms/rewrap",
		bytes.NewReader([]byte(`{"source_key_id":"kek","destination_key_id":"other","ciphertext":"`+b64("old")+`"}`))))
	if rec.Code != http.StatusBadRequest || crypto.rewrapReq != nil {
		t.Fatalf("status = %d, reached crypto = %v, want 400 and no call", rec.Code, crypto.rewrapReq != nil)
	}
}
