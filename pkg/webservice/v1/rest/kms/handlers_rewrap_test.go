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
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
)

const rewrapPath = "/api/v1/kms/rewrap"

// fakeRewrapCrypto records the rewrap request that reaches the crypto service
// and answers it with version 5, or with err. Every other call panics, so a
// handler that decrypts instead of rewrapping fails its test.
type fakeRewrapCrypto struct {
	cryptoclient.Client
	rewrapReq *cryptoclient.RewrapRequest
	err       error
}

func (f *fakeRewrapCrypto) Rewrap(_ context.Context, req *cryptoclient.RewrapRequest) (*cryptoclient.RewrapResponse, error) {
	f.rewrapReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &cryptoclient.RewrapResponse{KeyID: req.KeyID, OldKeyVersion: 4, NewKeyVersion: 5,
		Ciphertext: []byte("resealed"), Nonce: []byte("new-nonce")}, nil
}

// refuseRewrap sends body and requires a 400 that names field, with nothing
// sent to the crypto service.
func refuseRewrap(t *testing.T, body, field string) {
	t.Helper()
	crypto := &fakeRewrapCrypto{}
	w := serveDataKey(newSignTestHandlers(crypto).Rewrap, rewrapPath, body)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body: %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), field) {
		t.Errorf("body %s does not name %q", w.Body.String(), field)
	}
	if crypto.rewrapReq != nil {
		t.Fatalf("a refused rewrap reached the crypto service: %+v", crypto.rewrapReq)
	}
}

func TestRewrap_NewVersion(t *testing.T) {
	for name, destContext := range map[string]string{
		"dest context absent": "",
		"dest context equal":  `,"dest_context":"` + b64("aad") + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			crypto := &fakeRewrapCrypto{}
			w := serveDataKey(newSignTestHandlers(crypto).Rewrap, rewrapPath,
				`{"source_key_id":"kek","destination_key_id":"kek","ciphertext":"`+b64("sealed")+
					`","source_context":"`+b64("aad")+`","source_nonce":"`+b64("old-nonce")+`"`+destContext+`}`)

			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
			}
			req := crypto.rewrapReq
			if req.KeyID != "kek" || string(req.Ciphertext) != "sealed" || string(req.Context) != "aad" || string(req.Nonce) != "old-nonce" {
				t.Fatalf("service request = %+v", req)
			}
			var got RewrapResponse
			decodeEnvelope(t, w, &got)
			if got.SourceKeyID != "kek" || got.DestinationKeyID != "kek" || got.SourceKeyVersion != 4 || got.DestKeyVersion != 5 {
				t.Errorf("keys and versions = %+v, want kek version 4 to kek version 5", got)
			}
			if string(got.Ciphertext) != "resealed" || string(got.Nonce) != "new-nonce" || got.Timestamp == 0 {
				t.Errorf("answer = %+v", got)
			}
		})
	}
}

// TestRewrap_RefusesSourceVersion pins the refusal: the SDK rewrap call has no
// source version field, so a named version must not be silently dropped.
func TestRewrap_RefusesSourceVersion(t *testing.T) {
	for _, version := range []string{"3", "-1"} {
		t.Run(version, func(t *testing.T) {
			refuseRewrap(t, `{"source_key_id":"kek","destination_key_id":"kek","ciphertext":"`+b64("sealed")+
				`","source_key_version":`+version+`}`, "version")
		})
	}
}

func TestRewrap_RefusesOtherDestinationKey(t *testing.T) {
	refuseRewrap(t, `{"source_key_id":"kek","destination_key_id":"other","ciphertext":"`+b64("sealed")+`"}`,
		"destination_key_id")
}

func TestRewrap_RefusesOtherDestContext(t *testing.T) {
	for name, contexts := range map[string]string{
		"another context":       `"source_context":"` + b64("aad") + `","dest_context":"` + b64("other") + `"`,
		"only a dest context":   `"dest_context":"` + b64("other") + `"`,
		"an empty dest context": `"source_context":"` + b64("aad") + `","dest_context":""`,
	} {
		t.Run(name, func(t *testing.T) {
			refuseRewrap(t, `{"source_key_id":"kek","destination_key_id":"kek","ciphertext":"`+b64("sealed")+`",`+contexts+`}`,
				"dest_context")
		})
	}
}

func TestRewrap_RefusesMissingFields(t *testing.T) {
	for field, body := range map[string]string{
		"source_key_id":      `{"destination_key_id":"kek","ciphertext":"` + b64("sealed") + `"}`,
		"destination_key_id": `{"source_key_id":"kek","ciphertext":"` + b64("sealed") + `"}`,
		"ciphertext":         `{"source_key_id":"kek","destination_key_id":"kek"}`,
	} {
		t.Run(field, func(t *testing.T) { refuseRewrap(t, body, field) })
	}
}

func TestRewrap_RefusesBadBody(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":              `{`,
		"empty":                 ``,
		"ciphertext not base64": `{"source_key_id":"kek","destination_key_id":"kek","ciphertext":"!!"}`,
		// Every required field is set, so only the decode error refuses it.
		"nonce not base64": `{"source_key_id":"kek","destination_key_id":"kek","ciphertext":"` + b64("sealed") + `","source_nonce":"!!"}`,
	} {
		t.Run(name, func(t *testing.T) { refuseRewrap(t, body, "") })
	}
}

func TestRewrap_NoCryptoClient(t *testing.T) {
	w := serveDataKey(newSignTestHandlers(nil).Rewrap, rewrapPath,
		`{"source_key_id":"kek","destination_key_id":"kek","ciphertext":"`+b64("sealed")+`"}`)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (body: %s)", w.Code, w.Body.String())
	}
}

func TestRewrap_UnknownKey(t *testing.T) {
	w := serveDataKey(newSignTestHandlers(&fakeRewrapCrypto{err: errKeyNotFound}).Rewrap, rewrapPath,
		`{"source_key_id":"gone","destination_key_id":"gone","ciphertext":"`+b64("sealed")+`"}`)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (body: %s)", w.Code, w.Body.String())
	}
}

// TestRewrap_AnswerHasNoPlaintext compares the exact key set of the answer, so
// a field added to it is a decision made here.
func TestRewrap_AnswerHasNoPlaintext(t *testing.T) {
	w := serveDataKey(newSignTestHandlers(&fakeRewrapCrypto{}).Rewrap, rewrapPath,
		`{"source_key_id":"kek","destination_key_id":"kek","ciphertext":"`+b64("sealed")+`"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	var got map[string]any
	decodeEnvelope(t, w, &got)
	var keys []string
	for key := range got {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	want := []string{"ciphertext", "dest_key_version", "destination_key_id", "nonce", "source_key_id", "source_key_version", "timestamp"}
	if !slices.Equal(keys, want) {
		t.Fatalf("answer fields = %v, want %v", keys, want)
	}
}
