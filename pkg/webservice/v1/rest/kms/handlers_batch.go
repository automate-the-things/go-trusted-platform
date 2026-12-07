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
	"fmt"
	"net/http"

	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
)

// maxBatchItems bounds one batch request, as the daemon REST router does.
const maxBatchItems = 1000

// BatchEncryptItem is one plaintext of POST /api/v1/kms/batch-encrypt.
type BatchEncryptItem struct {
	ItemID    string `json:"item_id"`
	Plaintext []byte `json:"plaintext"`
	Context   []byte `json:"context,omitempty"`
}

// BatchEncryptRequest is the JSON body for POST /api/v1/kms/batch-encrypt.
type BatchEncryptRequest struct {
	KeyID string             `json:"key_id"`
	Items []BatchEncryptItem `json:"items"`
}

// BatchDecryptItem is one ciphertext of POST /api/v1/kms/batch-decrypt.
type BatchDecryptItem struct {
	ItemID     string `json:"item_id"`
	Ciphertext []byte `json:"ciphertext"`
	Context    []byte `json:"context,omitempty"`
	Nonce      []byte `json:"nonce,omitempty"`
}

// BatchDecryptRequest is the JSON body for POST /api/v1/kms/batch-decrypt.
type BatchDecryptRequest struct {
	KeyID string             `json:"key_id"`
	Items []BatchDecryptItem `json:"items"`
}

// BatchItemResult is one item's outcome in a batch response.
type BatchItemResult struct {
	ItemID     string `json:"item_id"`
	Ciphertext []byte `json:"ciphertext,omitempty"`
	Nonce      []byte `json:"nonce,omitempty"`
	Plaintext  []byte `json:"plaintext,omitempty"`
	Error      string `json:"error,omitempty"`
}

// BatchResponse is the JSON body both batch operations answer with.
type BatchResponse struct {
	KeyID        string            `json:"key_id"`
	KeyVersion   int               `json:"key_version,omitempty"`
	Results      []BatchItemResult `json:"results"`
	SuccessCount int               `json:"success_count"`
	FailureCount int               `json:"failure_count"`
}

// RewrapRequest is the JSON body for POST /api/v1/kms/rewrap.
type RewrapRequest struct {
	SourceKeyID      string `json:"source_key_id"`
	DestinationKeyID string `json:"destination_key_id"`
	Ciphertext       []byte `json:"ciphertext"`
	SourceContext    []byte `json:"source_context,omitempty"`
	SourceNonce      []byte `json:"source_nonce,omitempty"`
}

// RewrapResponse is the JSON body POST /api/v1/kms/rewrap answers with.
type RewrapResponse struct {
	SourceKeyID      string `json:"source_key_id"`
	DestinationKeyID string `json:"destination_key_id"`
	SourceKeyVersion int    `json:"source_key_version,omitempty"`
	DestKeyVersion   int    `json:"dest_key_version,omitempty"`
	Ciphertext       []byte `json:"ciphertext"`
	Nonce            []byte `json:"nonce,omitempty"`
}

// checkBatch refuses an empty, oversized or key-less batch.
func checkBatch(keyID string, n int) error {
	switch {
	case keyID == "":
		return fmt.Errorf("key_id is required")
	case n == 0:
		return fmt.Errorf("items must not be empty")
	case n > maxBatchItems:
		return fmt.Errorf("items: %d exceeds the limit of %d", n, maxBatchItems)
	}
	return nil
}

// BatchEncrypt handles POST /api/v1/kms/batch-encrypt.
func (h *Handlers) BatchEncrypt(w http.ResponseWriter, r *http.Request) {
	if !h.ensureCrypto(w, r) {
		return
	}
	var req BatchEncryptRequest
	if err := h.decodeJSON(r, &req); err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}
	if err := checkBatch(req.KeyID, len(req.Items)); err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}
	items := make([]cryptoclient.BatchEncryptItem, 0, len(req.Items))
	for i, it := range req.Items {
		if len(it.Plaintext) == 0 {
			h.respWriter.Error400(w, r, fmt.Errorf("items[%d].plaintext is required", i))
			return
		}
		items = append(items, cryptoclient.BatchEncryptItem{Plaintext: it.Plaintext, Context: it.Context})
	}
	ctx, cancel := h.ctx(r)
	defer cancel()
	resp, err := h.crypto.EncryptBatch(ctx, &cryptoclient.EncryptBatchRequest{KeyID: req.KeyID, Items: items})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := &BatchResponse{KeyID: req.KeyID, KeyVersion: resp.KeyVersion, Results: make([]BatchItemResult, len(req.Items))}
	for i := range req.Items {
		res := BatchItemResult{ItemID: req.Items[i].ItemID}
		switch {
		case i >= len(resp.Results):
			res.Error = "no result from the crypto service"
		default:
			res.Ciphertext, res.Nonce, res.Error = resp.Results[i].Ciphertext, resp.Results[i].Nonce, resp.Results[i].Error
		}
		out.Results[i] = res
		if res.Error == "" {
			out.SuccessCount++
		} else {
			out.FailureCount++
		}
	}
	h.success200(w, r, out)
}

// BatchDecrypt handles POST /api/v1/kms/batch-decrypt.
func (h *Handlers) BatchDecrypt(w http.ResponseWriter, r *http.Request) {
	if !h.ensureCrypto(w, r) {
		return
	}
	var req BatchDecryptRequest
	if err := h.decodeJSON(r, &req); err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}
	if err := checkBatch(req.KeyID, len(req.Items)); err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}
	items := make([]cryptoclient.BatchDecryptItem, 0, len(req.Items))
	for i, it := range req.Items {
		if len(it.Ciphertext) == 0 {
			h.respWriter.Error400(w, r, fmt.Errorf("items[%d].ciphertext is required", i))
			return
		}
		items = append(items, cryptoclient.BatchDecryptItem{Ciphertext: it.Ciphertext, Context: it.Context, Nonce: it.Nonce})
	}
	ctx, cancel := h.ctx(r)
	defer cancel()
	resp, err := h.crypto.DecryptBatch(ctx, &cryptoclient.DecryptBatchRequest{KeyID: req.KeyID, Items: items})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := &BatchResponse{KeyID: req.KeyID, Results: make([]BatchItemResult, len(req.Items))}
	for i := range req.Items {
		res := BatchItemResult{ItemID: req.Items[i].ItemID}
		switch {
		case i >= len(resp.Results):
			res.Error = "no result from the crypto service"
		default:
			res.Plaintext, res.Error = resp.Results[i].Plaintext, resp.Results[i].Error
		}
		out.Results[i] = res
		if res.Error == "" {
			out.SuccessCount++
		} else {
			out.FailureCount++
		}
	}
	h.success200(w, r, out)
}

// Rewrap handles POST /api/v1/kms/rewrap: the ciphertext is re-encrypted
// under its key's current version. The crypto service rewraps within one
// key only, so a destination key other than the source is refused.
func (h *Handlers) Rewrap(w http.ResponseWriter, r *http.Request) {
	if !h.ensureCrypto(w, r) {
		return
	}
	var req RewrapRequest
	if err := h.decodeJSON(r, &req); err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}
	switch {
	case req.SourceKeyID == "":
		h.respWriter.Error400(w, r, fmt.Errorf("source_key_id is required"))
		return
	case req.DestinationKeyID != "" && req.DestinationKeyID != req.SourceKeyID:
		h.respWriter.Error400(w, r, fmt.Errorf("destination_key_id must equal source_key_id: rewrap re-encrypts under the same key's current version"))
		return
	case len(req.Ciphertext) == 0:
		h.respWriter.Error400(w, r, fmt.Errorf("ciphertext is required"))
		return
	}
	ctx, cancel := h.ctx(r)
	defer cancel()
	resp, err := h.crypto.Rewrap(ctx, &cryptoclient.RewrapRequest{
		KeyID:      req.SourceKeyID,
		Ciphertext: req.Ciphertext,
		Context:    req.SourceContext,
		Nonce:      req.SourceNonce,
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.success200(w, r, &RewrapResponse{
		SourceKeyID:      req.SourceKeyID,
		DestinationKeyID: req.SourceKeyID,
		SourceKeyVersion: resp.OldKeyVersion,
		DestKeyVersion:   resp.NewKeyVersion,
		Ciphertext:       resp.Ciphertext,
		Nonce:            resp.Nonce,
	})
}
