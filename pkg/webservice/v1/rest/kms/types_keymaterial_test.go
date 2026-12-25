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

package kms

import (
	"reflect"
	"testing"
)

// The key-material wire types are plain data: log redaction is applied by the
// handlers through the response package's internal wrapper, not by a public
// method on the types.
func TestKeyMaterialResponses_HaveNoPublicMethods(t *testing.T) {
	for _, v := range []interface{}{
		&GenerateDataKeyResponse{},
		&GenerateWrappedDataKeyResponse{},
		&GenerateRandomResponse{},
	} {
		typ := reflect.TypeOf(v)
		if n := typ.NumMethod(); n != 0 {
			t.Errorf("%s has %d public methods, want none (first: %s)", typ, n, typ.Method(0).Name)
		}
	}
}
