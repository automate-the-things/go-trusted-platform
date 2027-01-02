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
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"time"

	"google.golang.org/grpc/codes"

	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/errclass"
	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/internal/keymaterial"
)

// maxBatchBodyBytes caps the body of a batch at the size of the largest single
// request, so a batch costs no more memory than one.
const maxBatchBodyBytes = maxRewrapBodyBytes

// BatchEncryptItem is one item of a batch encrypt request. The bytes fields
// are base64 text and decoded by hand, so that a refusal names the item.
type BatchEncryptItem struct {
	ItemID    string `json:"item_id,omitempty"`
	Plaintext string `json:"plaintext"`
	Context   string `json:"context,omitempty"`
	Nonce     string `json:"nonce,omitempty"`
}

// BatchEncryptRequest is the body of POST /api/v1/kms/batch-encrypt.
type BatchEncryptRequest struct {
	KeyID string             `json:"key_id"`
	Items []BatchEncryptItem `json:"items"`
}

// BatchEncryptResult is the answer for one item: a ciphertext, which holds its
// nonce, or an error.
type BatchEncryptResult struct {
	ItemID     string `json:"item_id,omitempty"`
	Ciphertext []byte `json:"ciphertext,omitempty"`
	Error      string `json:"error,omitempty"`
}

// BatchEncryptResponse answers a batch encrypt, one result for each item in
// the order of the request.
type BatchEncryptResponse struct {
	KeyID        string               `json:"key_id"`
	KeyVersion   int                  `json:"key_version"`
	Results      []BatchEncryptResult `json:"results"`
	SuccessCount int                  `json:"success_count"`
	FailureCount int                  `json:"failure_count"`
	Timestamp    int64                `json:"timestamp"`
}

// BatchDecryptItem is one item of a batch decrypt request.
type BatchDecryptItem struct {
	ItemID     string `json:"item_id,omitempty"`
	Ciphertext string `json:"ciphertext"`
	Context    string `json:"context,omitempty"`
	Nonce      string `json:"nonce,omitempty"`
	KeyVersion uint64 `json:"key_version,omitempty"`
}

// BatchDecryptRequest is the body of POST /api/v1/kms/batch-decrypt.
type BatchDecryptRequest struct {
	KeyID string             `json:"key_id"`
	Items []BatchDecryptItem `json:"items"`
}

// BatchDecryptResult is the answer for one item: a plaintext, or an error.
// The crypto service does not say which key version opened the item.
type BatchDecryptResult struct {
	ItemID    string `json:"item_id,omitempty"`
	Plaintext []byte `json:"plaintext,omitempty"`
	Error     string `json:"error,omitempty"`
}

// BatchDecryptResponse answers a batch decrypt, one result for each item in
// the order of the request.
type BatchDecryptResponse struct {
	KeyID        string               `json:"key_id"`
	Results      []BatchDecryptResult `json:"results"`
	SuccessCount int                  `json:"success_count"`
	FailureCount int                  `json:"failure_count"`
	Timestamp    int64                `json:"timestamp"`
}

// BatchEncrypt handles POST /api/v1/kms/batch-encrypt.
//
// Both handlers ask the crypto service for one item at a time. Its own batch
// operations authenticate no context, check no permission on the key and fail
// every item when one fails.
func (h *Handlers) BatchEncrypt(w http.ResponseWriter, r *http.Request) {
	if !h.ensureCrypto(w, r) {
		return
	}
	var req BatchEncryptRequest
	if !h.decodeBatch(w, r, &req) {
		return
	}
	items, err := req.items()
	if err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}
	ctx, cancel := h.ctx(r)
	defer cancel()
	answer := &BatchEncryptResponse{KeyID: req.KeyID, Results: make([]BatchEncryptResult, len(items))}
	for i, item := range items {
		result := &answer.Results[i]
		result.ItemID = req.Items[i].ItemID
		resp, err := h.crypto.Encrypt(ctx, item)
		if err != nil {
			if failsBatch(ctx, err) {
				h.failBatch(w, r, err)
				return
			}
			result.Error = err.Error()
			answer.FailureCount++
			continue
		}
		result.Ciphertext = resp.Ciphertext
		// A rotation may fall inside the batch; each ciphertext names its own version.
		answer.KeyVersion = max(answer.KeyVersion, resp.KeyVersion)
		answer.SuccessCount++
	}
	answer.Timestamp = time.Now().Unix()
	// The debug log records response bodies; a wrapped copy stays out of it.
	h.success200(w, r, keymaterial.Wrap(answer))
}

// BatchDecrypt handles POST /api/v1/kms/batch-decrypt.
func (h *Handlers) BatchDecrypt(w http.ResponseWriter, r *http.Request) {
	if !h.ensureCrypto(w, r) {
		return
	}
	var req BatchDecryptRequest
	if !h.decodeBatch(w, r, &req) {
		return
	}
	items, err := req.items()
	if err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}
	ctx, cancel := h.ctx(r)
	defer cancel()
	answer := &BatchDecryptResponse{KeyID: req.KeyID, Results: make([]BatchDecryptResult, len(items))}
	for i, item := range items {
		result := &answer.Results[i]
		result.ItemID = req.Items[i].ItemID
		resp, err := h.crypto.Decrypt(ctx, item)
		if err != nil {
			if failsBatch(ctx, err) {
				h.failBatch(w, r, err)
				return
			}
			result.Error = err.Error()
			answer.FailureCount++
			continue
		}
		result.Plaintext = resp.Plaintext
		answer.SuccessCount++
	}
	answer.Timestamp = time.Now().Unix()
	// The debug log records response bodies; a wrapped copy stays out of it.
	h.success200(w, r, keymaterial.Wrap(answer))
}

// failsBatch reports whether an error concerns the whole batch: the request
// ended, or the error's class is about the key, the caller or the service. Any
// other error belongs to the item.
func failsBatch(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return true
	}
	class := errclass.Code(err)
	return class != codes.Internal && class != codes.InvalidArgument
}

// decodeBatch reads a batch body of at most maxBatchBodyBytes into req. It
// answers the request and reports false when the body is unusable.
func (h *Handlers) decodeBatch(w http.ResponseWriter, r *http.Request, req interface{}) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBatchBodyBytes)
	err := h.decodeJSON(r, req)
	if err == nil {
		return true
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		h.writeError(w, r, http.StatusRequestEntityTooLarge, &ErrRequestTooLarge{Limit: tooLarge.Limit})
		return false
	}
	h.respWriter.Error400(w, r, err)
	return false
}

// failBatch answers an error of the whole batch. The error's type decides the
// status; only an error that names no class is mapped by its text.
func (h *Handlers) failBatch(w http.ResponseWriter, r *http.Request, err error) {
	if errclass.Code(err) != codes.Internal {
		h.writeError(w, r, errclass.HTTPStatus(err), err)
		return
	}
	h.fail(w, r, err)
}

// items checks the request and turns its items into requests to the crypto
// service, which have no field for a nonce: the service chooses it.
func (req *BatchEncryptRequest) items() ([]*cryptoclient.EncryptRequest, error) {
	if err := checkBatch(req.KeyID, len(req.Items)); err != nil {
		return nil, err
	}
	items := make([]*cryptoclient.EncryptRequest, len(req.Items))
	for i, item := range req.Items {
		plaintext, err := requiredBatchBytes(i, "plaintext", item.Plaintext)
		if err != nil {
			return nil, err
		}
		aad, err := batchBytes(i, "context", item.Context)
		if err != nil {
			return nil, err
		}
		if item.Nonce != "" {
			return nil, &ErrInvalidRequest{Field: batchField(i, "nonce"), Reason: "the crypto service chooses the nonce"}
		}
		items[i] = &cryptoclient.EncryptRequest{KeyID: req.KeyID, Plaintext: plaintext, Context: aad}
	}
	return items, nil
}

// items checks the request and turns its items into requests to the crypto
// service, which have no field for a nonce or a key version: the ciphertext
// holds both.
func (req *BatchDecryptRequest) items() ([]*cryptoclient.DecryptRequest, error) {
	if err := checkBatch(req.KeyID, len(req.Items)); err != nil {
		return nil, err
	}
	items := make([]*cryptoclient.DecryptRequest, len(req.Items))
	for i, item := range req.Items {
		ciphertext, err := requiredBatchBytes(i, "ciphertext", item.Ciphertext)
		if err != nil {
			return nil, err
		}
		aad, err := batchBytes(i, "context", item.Context)
		if err != nil {
			return nil, err
		}
		if item.Nonce != "" {
			return nil, &ErrInvalidRequest{Field: batchField(i, "nonce"), Reason: "the ciphertext holds its nonce"}
		}
		if item.KeyVersion != 0 {
			return nil, &ErrInvalidRequest{Field: batchField(i, "key_version"), Reason: "the ciphertext names its key version"}
		}
		items[i] = &cryptoclient.DecryptRequest{KeyID: req.KeyID, Ciphertext: ciphertext, Context: aad}
	}
	return items, nil
}

// checkBatch refuses a batch without a key and one whose number of items is
// outside the limits the daemon's listener sets too.
func checkBatch(keyID string, items int) error {
	switch {
	case keyID == "":
		return &ErrInvalidRequest{Field: "key_id", Reason: "is required"}
	case items == 0:
		return restapi.ErrKMSBatchItemsEmpty{}
	case items > restapi.KMSMaxBatchItems:
		return restapi.ErrKMSBatchItemsTooMany{Count: items, Max: restapi.KMSMaxBatchItems}
	}
	return nil
}

func batchField(index int, name string) string {
	return fmt.Sprintf("items[%d].%s", index, name)
}

func requiredBatchBytes(index int, name, value string) ([]byte, error) {
	if value == "" {
		return nil, &ErrInvalidRequest{Field: batchField(index, name), Reason: "is required"}
	}
	return batchBytes(index, name, value)
}

// batchBytes decodes one base64 field of an item; an unset one is nil.
func batchBytes(index int, name, value string) ([]byte, error) {
	if value == "" {
		return nil, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, &ErrInvalidRequest{Field: batchField(index, name), Reason: "is not valid base64"}
	}
	return decoded, nil
}
