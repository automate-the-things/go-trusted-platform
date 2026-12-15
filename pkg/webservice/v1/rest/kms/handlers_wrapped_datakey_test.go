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
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
)

// keyedWrapCrypto is a key-encryption service whose keys really wrap: each
// key name derives its own AES-256-GCM key, so a blob opens only under the
// key that wrapped it.
type keyedWrapCrypto struct {
	cryptoclient.Client
}

func kekFor(name string) cipher.AEAD {
	sum := sha256.Sum256([]byte("kek:" + name))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

func (keyedWrapCrypto) GenerateWrappedDataKey(_ context.Context, req *cryptoclient.GenerateWrappedDataKeyRequest) (*cryptoclient.GenerateWrappedDataKeyResponse, error) {
	dataKey := make([]byte, 32)
	if _, err := rand.Read(dataKey); err != nil {
		return nil, err
	}
	aead := kekFor(req.KeyID)
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return &cryptoclient.GenerateWrappedDataKeyResponse{
		KeyID:          req.KeyID,
		CiphertextBlob: aead.Seal(nonce, nonce, dataKey, nil),
	}, nil
}

func (keyedWrapCrypto) Decrypt(_ context.Context, req *cryptoclient.DecryptRequest) (*cryptoclient.DecryptResponse, error) {
	aead := kekFor(req.KeyID)
	if len(req.Ciphertext) < aead.NonceSize() {
		return nil, errInvalidCiphertext
	}
	nonce, sealed := req.Ciphertext[:aead.NonceSize()], req.Ciphertext[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, sealed, nil)
	if err != nil {
		return nil, errInvalidCiphertext
	}
	return &cryptoclient.DecryptResponse{Plaintext: plain}, nil
}

// errInvalidCiphertext is what keyedWrapCrypto answers for a blob the named
// key did not wrap.
var errInvalidCiphertext = &cipherError{}

type cipherError struct{}

func (*cipherError) Error() string { return "ciphertext was not wrapped under this key" }

// decryptUnder posts the base64 blob to the decrypt route of key name.
func decryptUnder(h *Handlers, name string, blob []byte) *httptest.ResponseRecorder {
	body, err := json.Marshal(map[string][]byte{"ciphertext": blob})
	if err != nil {
		panic(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/kms/decrypt/"+name, strings.NewReader(string(body)))
	req = mux.SetURLVars(req, map[string]string{"name": name})
	w := httptest.NewRecorder()
	h.Decrypt(w, req)
	return w
}

// The wrapped-only route answers a data key wrapped under the key it was
// asked for: the blob decrypts under that key to a 32-byte data key, not
// under another, and the reply carries no plaintext key (#3107).
func TestGenerateWrappedDataKey_BlobOpensOnlyUnderTheSelectedKey(t *testing.T) {
	h := newSignTestHandlers(keyedWrapCrypto{})

	w := serveDataKey(h.GenerateWrappedDataKey, "/api/v1/kms/data-keys/wrapped", `{"wrapping_key_id":"kek-a","key_size":256}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	var envelope struct {
		Payload map[string]json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode reply: %v (body: %s)", err, w.Body.String())
	}
	if _, ok := envelope.Payload["plaintext_key"]; ok {
		t.Fatalf("wrapped-only reply carries plaintext_key: %s", w.Body.String())
	}
	var wrapped []byte
	if err := json.Unmarshal(envelope.Payload["wrapped_key"], &wrapped); err != nil || len(wrapped) == 0 {
		t.Fatalf("reply carries no wrapped_key (%v): %s", err, w.Body.String())
	}

	opened := decryptUnder(h, "kek-a", wrapped)
	if opened.Code != http.StatusOK {
		t.Fatalf("decrypt under the wrapping key: status = %d (body: %s)", opened.Code, opened.Body.String())
	}
	var plain struct {
		Payload DecryptResponse `json:"payload"`
	}
	if err := json.Unmarshal(opened.Body.Bytes(), &plain); err != nil {
		t.Fatalf("decode decrypt reply: %v (body: %s)", err, opened.Body.String())
	}
	if len(plain.Payload.Plaintext) != 32 {
		t.Fatalf("unwrapped data key is %d bytes, want 32", len(plain.Payload.Plaintext))
	}

	if other := decryptUnder(h, "kek-b", wrapped); other.Code == http.StatusOK {
		t.Fatalf("a blob wrapped under kek-a opened under kek-b: %s", other.Body.String())
	}
}
