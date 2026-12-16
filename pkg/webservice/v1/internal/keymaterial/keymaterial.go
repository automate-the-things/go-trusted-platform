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

// Package keymaterial marks REST response payloads that carry key material
// (a plaintext or wrapped data key, or a random draw, for instance) so the
// response writer keeps their bodies out of the debug log, where any reader
// of the logs could recover the key without access to the KMS.
//
// The package is internal to the v1 web service: only its handlers and the
// response writer can mark a payload or test for the mark, so no other
// package can opt a payload in or out of redaction.
package keymaterial

import "encoding/json"

// marked wraps a payload that carries key material.
type marked struct {
	payload interface{}
}

// Wrap marks payload as carrying key material. The client receives the same
// JSON or YAML body as for the bare payload.
func Wrap(payload interface{}) interface{} {
	return marked{payload: payload}
}

// Carries reports whether v was marked by Wrap.
func Carries(v interface{}) bool {
	switch v.(type) {
	case marked, *marked:
		return true
	}
	return false
}

// MarshalJSON encodes the wrapped payload as if it were bare.
func (m marked) MarshalJSON() ([]byte, error) {
	return json.Marshal(m.payload)
}

// MarshalYAML encodes the wrapped payload as if it were bare.
func (m marked) MarshalYAML() (interface{}, error) {
	return m.payload, nil
}
