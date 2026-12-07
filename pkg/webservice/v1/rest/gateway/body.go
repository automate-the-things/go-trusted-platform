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

package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// errTrailingData refuses a request body that carries more than the one
// JSON document a gateway write takes.
var errTrailingData = errors.New("request body must hold a single JSON document")

// decodeOneJSON decodes exactly one JSON document of at most limit bytes
// from the request body into dst (#2703 Codex P1). The body is bounded
// before the decoder buffers it, so an oversized request (unknown fields
// included) fails without being read whole, and anything after the first
// document, a second document or stray bytes, is refused rather than
// ignored. The caller answers the error with a 400.
func decodeOneJSON(w http.ResponseWriter, req *http.Request, dst any, limit int64) error {
	req.Body = http.MaxBytesReader(w, req.Body, limit)
	dec := json.NewDecoder(req.Body)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra json.RawMessage
	switch err := dec.Decode(&extra); {
	case errors.Is(err, io.EOF):
		return nil
	case err != nil:
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return err
		}
		return errTrailingData
	default:
		return errTrailingData
	}
}
