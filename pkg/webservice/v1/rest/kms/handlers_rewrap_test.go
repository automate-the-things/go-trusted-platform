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
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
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

// TestRewrap_CiphertextIsNotLogged: the caller receives the wrapped copy while
// the debug log of the same response holds only the redaction marker.
func TestRewrap_CiphertextIsNotLogged(t *testing.T) {
	var logged bytes.Buffer
	logger := logging.NewLogger(slog.LevelDebug, &logged)
	h := NewHandlers(logger, nil, &fakeRewrapCrypto{}, nil, nil, response.NewResponseWriter(logger, nil))

	w := serveDataKey(h.Rewrap, rewrapPath,
		`{"source_key_id":"kek","destination_key_id":"kek","ciphertext":"`+b64("sealed")+`"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	var got RewrapResponse
	decodeEnvelope(t, w, &got)
	if string(got.Ciphertext) != "resealed" || string(got.Nonce) != "new-nonce" {
		t.Fatalf("answer = %+v, want the new ciphertext and nonce", got)
	}
	for _, secret := range []string{b64("resealed"), b64("new-nonce")} {
		if strings.Contains(logged.String(), secret) {
			t.Errorf("the debug log holds %q:\n%s", secret, logged.String())
		}
	}
	if !strings.Contains(logged.String(), "[redacted: response carries key material]") {
		t.Errorf("the debug log has no redaction marker:\n%s", logged.String())
	}
}

// TestRewrap_BodyLimit: a body at the limit is served, and one byte more is
// refused with 413 before anything reaches the crypto service.
func TestRewrap_BodyLimit(t *testing.T) {
	body := `{"source_key_id":"kek","destination_key_id":"kek","ciphertext":"` + b64("sealed") + `"}`
	atLimit := body + strings.Repeat(" ", maxRewrapBodyBytes-len(body))
	for name, tc := range map[string]struct {
		body   string
		status int
	}{
		"at the limit":   {atLimit, http.StatusOK},
		"over the limit": {atLimit + " ", http.StatusRequestEntityTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			crypto := &fakeRewrapCrypto{}
			w := serveDataKey(newSignTestHandlers(crypto).Rewrap, rewrapPath, tc.body)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d (body: %s)", w.Code, tc.status, w.Body.String())
			}
			if served := crypto.rewrapReq != nil; served != (tc.status == http.StatusOK) {
				t.Fatalf("request reached the crypto service = %t with status %d", served, w.Code)
			}
		})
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

// TestRewrap_TypedErrorStatus: a typed SDK error answers with the status of
// its class, although its text does not name the class in words.
func TestRewrap_TypedErrorStatus(t *testing.T) {
	const op, msg = "crypto.Rewrap", "refused by the key service"
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"invalid input":       {sdkerrors.NewInvalidInput(op, msg), http.StatusBadRequest},
		"unauthorized":        {sdkerrors.NewUnauthorized(op, msg), http.StatusUnauthorized},
		"forbidden":           {sdkerrors.NewForbidden(op, msg), http.StatusForbidden},
		"not found":           {sdkerrors.NewNotFound(op, msg), http.StatusNotFound},
		"precondition failed": {sdkerrors.NewPreconditionFailed(op, msg), http.StatusConflict},
		"rate limited":        {sdkerrors.NewRateLimited(op, msg), http.StatusTooManyRequests},
		"unimplemented":       {sdkerrors.NewUnimplemented(op, msg), http.StatusNotImplemented},
		"sealed":              {sdkerrors.NewSealed(op, msg), http.StatusServiceUnavailable},
		"unavailable":         {sdkerrors.NewUnavailable(op, msg), http.StatusServiceUnavailable},
		"timeout":             {sdkerrors.NewTimeout(op, msg), http.StatusGatewayTimeout},
		"internal":            {sdkerrors.NewInternal(op, msg), http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			w := serveDataKey(newSignTestHandlers(&fakeRewrapCrypto{err: tc.err}).Rewrap, rewrapPath,
				`{"source_key_id":"kek","destination_key_id":"kek","ciphertext":"`+b64("sealed")+`"}`)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d (body: %s)", w.Code, tc.status, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), msg) {
				t.Errorf("body %s does not carry the service's message", w.Body.String())
			}
		})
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
