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
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

const (
	batchEncryptPath = "/api/v1/kms/batch-encrypt"
	batchDecryptPath = "/api/v1/kms/batch-decrypt"
)

// fakeBatchCrypto seals an item as "sealed(<context>)<plaintext>" and opens
// only what it sealed under the same context. Every other call panics, the
// service's own batch operations among them: those drop the context of an item.
type fakeBatchCrypto struct {
	cryptoclient.Client
	encrypted []*cryptoclient.EncryptRequest
	decrypted []*cryptoclient.DecryptRequest
	err       error
}

func (f *fakeBatchCrypto) Encrypt(_ context.Context, req *cryptoclient.EncryptRequest) (*cryptoclient.EncryptResponse, error) {
	f.encrypted = append(f.encrypted, req)
	if f.err != nil {
		return nil, f.err
	}
	if string(req.Plaintext) == "refused" {
		return nil, errors.New("encrypt data: operation failed")
	}
	return &cryptoclient.EncryptResponse{
		Ciphertext: []byte("sealed(" + string(req.Context) + ")" + string(req.Plaintext)),
		KeyVersion: 7,
	}, nil
}

func (f *fakeBatchCrypto) Decrypt(_ context.Context, req *cryptoclient.DecryptRequest) (*cryptoclient.DecryptResponse, error) {
	f.decrypted = append(f.decrypted, req)
	if f.err != nil {
		return nil, f.err
	}
	plaintext, ok := strings.CutPrefix(string(req.Ciphertext), "sealed("+string(req.Context)+")")
	if !ok {
		return nil, errors.New("message authentication failed")
	}
	return &cryptoclient.DecryptResponse{Plaintext: []byte(plaintext)}, nil
}

// calls counts the requests that reached the crypto service.
func (f *fakeBatchCrypto) calls() int { return len(f.encrypted) + len(f.decrypted) }

// batchRoute is one of the two batch operations, with the name of the field
// that holds its input.
type batchRoute struct {
	path, input string
	handler     func(*Handlers) http.HandlerFunc
}

var batchRoutes = map[string]batchRoute{
	"encrypt": {batchEncryptPath, "plaintext", func(h *Handlers) http.HandlerFunc { return h.BatchEncrypt }},
	"decrypt": {batchDecryptPath, "ciphertext", func(h *Handlers) http.HandlerFunc { return h.BatchDecrypt }},
}

// batchBody is a request of n items that hold input alone.
func (b batchRoute) batchBody(t *testing.T, n int) string {
	t.Helper()
	items := make([]map[string]string, n)
	for i := range items {
		items[i] = map[string]string{b.input: b64("sealed()x")}
	}
	body, err := json.Marshal(map[string]any{"key_id": "kek", "items": items})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(body)
}

// refuse sends body and requires a 400 that holds want, with nothing sent to
// the crypto service.
func (b batchRoute) refuse(t *testing.T, body, want string) {
	t.Helper()
	crypto := &fakeBatchCrypto{}
	w := serveDataKey(b.handler(newSignTestHandlers(crypto)), b.path, body)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body: %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), want) {
		t.Errorf("body %s does not hold %q", w.Body.String(), want)
	}
	if crypto.calls() != 0 {
		t.Fatal("a refused batch reached the crypto service")
	}
}

// TestBatch_RoundTrip encrypts two items and decrypts the answer: each result
// carries the item_id of its item, and each plaintext comes back.
func TestBatch_RoundTrip(t *testing.T) {
	crypto := &fakeBatchCrypto{}
	h := newSignTestHandlers(crypto)

	w := serveDataKey(h.BatchEncrypt, batchEncryptPath, `{"key_id":"kek","items":[`+
		`{"item_id":"a","plaintext":"`+b64("first")+`","context":"`+b64("aad")+`"},`+
		`{"item_id":"b","plaintext":"`+b64("second")+`"}]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("encrypt status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	if reqs := crypto.encrypted; len(reqs) != 2 || reqs[0].KeyID != "kek" || reqs[1].KeyID != "kek" ||
		string(reqs[0].Plaintext) != "first" || string(reqs[0].Context) != "aad" ||
		string(reqs[1].Plaintext) != "second" || len(reqs[1].Context) != 0 {
		t.Fatalf("service requests = %+v", reqs)
	}
	var sealed BatchEncryptResponse
	decodeEnvelope(t, w, &sealed)
	if sealed.KeyID != "kek" || sealed.KeyVersion != 7 || sealed.SuccessCount != 2 || sealed.FailureCount != 0 || sealed.Timestamp == 0 {
		t.Fatalf("encrypt answer = %+v", sealed)
	}
	if len(sealed.Results) != 2 || sealed.Results[0].ItemID != "a" || sealed.Results[1].ItemID != "b" {
		t.Fatalf("encrypt results = %+v, want items a and b", sealed.Results)
	}

	items := make([]map[string]any, len(sealed.Results))
	for i, result := range sealed.Results {
		items[i] = map[string]any{"item_id": result.ItemID, "ciphertext": result.Ciphertext}
	}
	items[0]["context"] = []byte("aad")
	body, err := json.Marshal(map[string]any{"key_id": "kek", "items": items})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	w = serveDataKey(h.BatchDecrypt, batchDecryptPath, string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("decrypt status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	if reqs := crypto.decrypted; len(reqs) != 2 || reqs[0].KeyID != "kek" || string(reqs[0].Context) != "aad" {
		t.Fatalf("service requests = %+v", reqs)
	}
	var opened BatchDecryptResponse
	decodeEnvelope(t, w, &opened)
	if opened.KeyID != "kek" || opened.SuccessCount != 2 || opened.FailureCount != 0 || opened.Timestamp == 0 {
		t.Fatalf("decrypt answer = %+v", opened)
	}
	for i, want := range []struct{ id, plaintext string }{{"a", "first"}, {"b", "second"}} {
		if got := opened.Results[i]; got.ItemID != want.id || string(got.Plaintext) != want.plaintext || got.Error != "" {
			t.Errorf("result %d = %+v, want item %s with %q", i, got, want.id, want.plaintext)
		}
	}
}

// TestBatchDecrypt_OneItemFails: a ciphertext that does not open is answered
// with an error in its own result, and the item beside it with its plaintext.
func TestBatchDecrypt_OneItemFails(t *testing.T) {
	w := serveDataKey(newSignTestHandlers(&fakeBatchCrypto{}).BatchDecrypt, batchDecryptPath, `{"key_id":"kek","items":[`+
		`{"item_id":"bad","ciphertext":"`+b64("tampered")+`"},`+
		`{"item_id":"good","ciphertext":"`+b64("sealed()kept")+`"}]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	var got BatchDecryptResponse
	decodeEnvelope(t, w, &got)
	if got.SuccessCount != 1 || got.FailureCount != 1 || len(got.Results) != 2 {
		t.Fatalf("answer = %+v, want one success and one failure", got)
	}
	if bad := got.Results[0]; bad.ItemID != "bad" || bad.Error != "message authentication failed" || bad.Plaintext != nil {
		t.Errorf("failed item = %+v", bad)
	}
	if good := got.Results[1]; good.ItemID != "good" || good.Error != "" || string(good.Plaintext) != "kept" {
		t.Errorf("good item = %+v", good)
	}
}

// TestBatchEncrypt_OneItemFails: the item the service refuses is answered with
// an error, and the one beside it with its ciphertext.
func TestBatchEncrypt_OneItemFails(t *testing.T) {
	w := serveDataKey(newSignTestHandlers(&fakeBatchCrypto{}).BatchEncrypt, batchEncryptPath, `{"key_id":"kek","items":[`+
		`{"item_id":"bad","plaintext":"`+b64("refused")+`"},{"item_id":"good","plaintext":"`+b64("kept")+`"}]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	var got BatchEncryptResponse
	decodeEnvelope(t, w, &got)
	if got.SuccessCount != 1 || got.FailureCount != 1 || got.KeyVersion != 7 || len(got.Results) != 2 {
		t.Fatalf("answer = %+v, want one success and one failure", got)
	}
	if bad := got.Results[0]; bad.ItemID != "bad" || bad.Error == "" || bad.Ciphertext != nil {
		t.Errorf("failed item = %+v", bad)
	}
	if good := got.Results[1]; good.ItemID != "good" || good.Error != "" || string(good.Ciphertext) != "sealed()kept" {
		t.Errorf("good item = %+v", good)
	}
}

// TestBatch_AnswerFields compares the exact field names of both answers with
// those the daemon's listener gives.
func TestBatch_AnswerFields(t *testing.T) {
	for name, want := range map[string]struct{ answer, result []string }{
		"encrypt": {
			[]string{"failure_count", "key_id", "key_version", "results", "success_count", "timestamp"},
			[]string{"ciphertext", "item_id"},
		},
		"decrypt": {
			[]string{"failure_count", "key_id", "results", "success_count", "timestamp"},
			[]string{"item_id", "plaintext"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			route := batchRoutes[name]
			w := serveDataKey(route.handler(newSignTestHandlers(&fakeBatchCrypto{})), route.path,
				`{"key_id":"kek","items":[{"item_id":"a","`+route.input+`":"`+b64("sealed()x")+`"}]}`)
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
			}
			var answer map[string]json.RawMessage
			decodeEnvelope(t, w, &answer)
			if got := sortedFields(answer); !slices.Equal(got, want.answer) {
				t.Errorf("answer fields = %v, want %v", got, want.answer)
			}
			var results []map[string]json.RawMessage
			if err := json.Unmarshal(answer["results"], &results); err != nil || len(results) != 1 {
				t.Fatalf("results = %s (%v), want one", answer["results"], err)
			}
			if got := sortedFields(results[0]); !slices.Equal(got, want.result) {
				t.Errorf("result fields = %v, want %v", got, want.result)
			}
		})
	}
}

func sortedFields(object map[string]json.RawMessage) []string {
	fields := make([]string, 0, len(object))
	for field := range object {
		fields = append(fields, field)
	}
	slices.Sort(fields)
	return fields
}

// TestBatch_ItemLimit: a batch holds one to restapi.KMSMaxBatchItems items.
func TestBatch_ItemLimit(t *testing.T) {
	if restapi.KMSMaxBatchItems != 100 {
		t.Fatalf("limit = %d, want the documented 100", restapi.KMSMaxBatchItems)
	}
	for name, route := range batchRoutes {
		t.Run(name, func(t *testing.T) {
			route.refuse(t, route.batchBody(t, 0), "batch items cannot be empty")
			route.refuse(t, `{"key_id":"kek"}`, "batch items cannot be empty")
			route.refuse(t, route.batchBody(t, 101), restapi.ErrKMSBatchItemsTooMany{Count: 101, Max: 100}.Error())

			w := serveDataKey(route.handler(newSignTestHandlers(&fakeBatchCrypto{})), route.path, route.batchBody(t, 100))
			if w.Code != http.StatusOK {
				t.Fatalf("100 items: status = %d, want 200 (body: %s)", w.Code, w.Body.String())
			}
		})
	}
}

// TestBatch_RefusesBadRequest: each refusal names the field, and for an item
// its index too.
func TestBatch_RefusesBadRequest(t *testing.T) {
	for name, route := range batchRoutes {
		good := `{"` + route.input + `":"` + b64("sealed()x") + `"}`
		second := func(item string) string { return `{"key_id":"kek","items":[` + good + `,` + item + `]}` }
		for reason, tc := range map[string]struct{ body, want string }{
			"not JSON":           {`{`, ""},
			"no key":             {`{"items":[` + good + `]}`, "key_id"},
			"input absent":       {second(`{"item_id":"b"}`), "items[1]." + route.input},
			"input not base64":   {second(`{"` + route.input + `":"!!"}`), "items[1]." + route.input},
			"context not base64": {second(`{"` + route.input + `":"` + b64("x") + `","context":"!!"}`), "items[1].context"},
		} {
			t.Run(name+" "+reason, func(t *testing.T) { route.refuse(t, tc.body, tc.want) })
		}
	}
}

// TestBatch_RefusesWhatTheClientCannotCarry: the SDK's requests have no nonce
// and no key version, so an item that names one is refused and not served
// without it.
func TestBatch_RefusesWhatTheClientCannotCarry(t *testing.T) {
	batchRoutes["encrypt"].refuse(t,
		`{"key_id":"kek","items":[{"plaintext":"`+b64("x")+`","nonce":"`+b64("chosen-nonce")+`"}]}`, "items[0].nonce")
	batchRoutes["decrypt"].refuse(t,
		`{"key_id":"kek","items":[{"ciphertext":"`+b64("x")+`","nonce":"`+b64("item-nonce")+`"}]}`, "items[0].nonce")
	batchRoutes["decrypt"].refuse(t,
		`{"key_id":"kek","items":[{"ciphertext":"`+b64("x")+`","key_version":3}]}`, "items[0].key_version")
}

// TestBatch_UnsetOptionalFields: version 0 and an empty nonce mean unset, as
// they do on the daemon's listener.
func TestBatch_UnsetOptionalFields(t *testing.T) {
	for name, field := range map[string]string{"encrypt": `"nonce":""`, "decrypt": `"nonce":"","key_version":0`} {
		route := batchRoutes[name]
		w := serveDataKey(route.handler(newSignTestHandlers(&fakeBatchCrypto{})), route.path,
			`{"key_id":"kek","items":[{"`+route.input+`":"`+b64("sealed()x")+`",`+field+`}]}`)
		if w.Code != http.StatusOK {
			t.Errorf("%s with %s: status = %d, want 200 (body: %s)", name, field, w.Code, w.Body.String())
		}
	}
}

func TestBatch_NoCryptoClient(t *testing.T) {
	for name, route := range batchRoutes {
		t.Run(name, func(t *testing.T) {
			w := serveDataKey(route.handler(newSignTestHandlers(nil)), route.path, route.batchBody(t, 1))
			if w.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503 (body: %s)", w.Code, w.Body.String())
			}
		})
	}
}

// TestBatch_BodyLimit: a body at the limit is served, and one byte more is
// refused with 413 before anything reaches the crypto service.
func TestBatch_BodyLimit(t *testing.T) {
	for name, route := range batchRoutes {
		body := route.batchBody(t, 1)
		atLimit := body + strings.Repeat(" ", maxBatchBodyBytes-len(body))
		for size, tc := range map[string]struct {
			body   string
			status int
		}{
			"at the limit":   {atLimit, http.StatusOK},
			"over the limit": {atLimit + " ", http.StatusRequestEntityTooLarge},
		} {
			t.Run(name+" "+size, func(t *testing.T) {
				crypto := &fakeBatchCrypto{}
				w := serveDataKey(route.handler(newSignTestHandlers(crypto)), route.path, tc.body)
				if w.Code != tc.status {
					t.Fatalf("status = %d, want %d (body: %s)", w.Code, tc.status, w.Body.String())
				}
				served := crypto.calls() != 0
				if served != (tc.status == http.StatusOK) {
					t.Fatalf("request reached the crypto service = %t with status %d", served, w.Code)
				}
			})
		}
	}
}

// TestBatch_ServiceError: an error about the key, the caller or the service
// fails the batch at its first item, with the status of its class.
func TestBatch_ServiceError(t *testing.T) {
	for name, route := range batchRoutes {
		for class, tc := range map[string]struct {
			err    error
			status int
		}{
			"unknown key": {sdkerrors.NewNotFound("crypto.Batch", "no key of this name"), http.StatusNotFound},
			"forbidden":   {sdkerrors.NewForbidden("crypto.Batch", "refused by the key service"), http.StatusForbidden},
			"sealed":      {sdkerrors.NewSealed("crypto.Batch", "refused by the key service"), http.StatusServiceUnavailable},
		} {
			t.Run(name+" "+class, func(t *testing.T) {
				crypto := &fakeBatchCrypto{err: tc.err}
				w := serveDataKey(route.handler(newSignTestHandlers(crypto)), route.path, route.batchBody(t, 2))
				if w.Code != tc.status {
					t.Fatalf("status = %d, want %d (body: %s)", w.Code, tc.status, w.Body.String())
				}
				if crypto.calls() != 1 {
					t.Errorf("the crypto service received %d requests, want 1", crypto.calls())
				}
			})
		}
	}
}

// TestBatch_RequestEnds: once the request is over, the batch stops and is no
// success with an error on each item.
func TestBatch_RequestEnds(t *testing.T) {
	for name, route := range batchRoutes {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			crypto := &fakeBatchCrypto{err: errors.New("operation failed")}
			r := httptest.NewRequest(http.MethodPost, route.path, strings.NewReader(route.batchBody(t, 2))).WithContext(ctx)
			w := httptest.NewRecorder()
			route.handler(newSignTestHandlers(crypto))(w, r)
			if w.Code < http.StatusInternalServerError || crypto.calls() != 1 {
				t.Fatalf("status = %d after %d requests, want a server error after 1", w.Code, crypto.calls())
			}
		})
	}
}

// TestBatch_ItemsAreNotLogged: the caller receives the plaintexts and the
// ciphertexts while the debug log holds neither, for a served batch and for a
// refused one.
func TestBatch_ItemsAreNotLogged(t *testing.T) {
	const plaintext = "a-recognisable-secret"
	sealed := "sealed()" + plaintext
	for name, tc := range map[string]struct{ input, output string }{
		"encrypt": {plaintext, sealed},
		"decrypt": {sealed, plaintext},
	} {
		t.Run(name, func(t *testing.T) {
			route := batchRoutes[name]
			var logged bytes.Buffer
			logger := logging.NewLogger(slog.LevelDebug, &logged)
			h := NewHandlers(logger, nil, &fakeBatchCrypto{}, nil, nil, response.NewResponseWriter(logger, nil))
			item := `{"` + route.input + `":"` + b64(tc.input) + `"}`

			w := serveDataKey(route.handler(h), route.path, `{"key_id":"kek","items":[`+item+`]}`)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), b64(tc.output)) {
				t.Fatalf("status = %d, want 200 with the output (body: %s)", w.Code, w.Body.String())
			}
			if !strings.Contains(logged.String(), "[redacted: response carries key material]") {
				t.Errorf("the debug log has no redaction marker:\n%s", logged.String())
			}
			w = serveDataKey(route.handler(h), route.path,
				`{"key_id":"kek","items":[`+item+`,{"`+route.input+`":"`+b64(tc.input)+`!"}]}`)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body: %s)", w.Code, w.Body.String())
			}
			for _, secret := range []string{b64(plaintext), b64(sealed), plaintext} {
				if strings.Contains(logged.String(), secret) {
					t.Errorf("the debug log holds %q:\n%s", secret, logged.String())
				}
			}
		})
	}
}
