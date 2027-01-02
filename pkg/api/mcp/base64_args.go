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

package mcp

import "encoding/base64"

// invalidBase64 builds the error a tool returns when the argument named key is
// not standard base64; cause is the decode failure.
type invalidBase64 func(key string, cause error) error

// decodeBase64Arg decodes an optional base64 string argument. An absent or
// empty argument yields (nil, nil).
func decodeBase64Arg(args map[string]interface{}, key string, invalid invalidBase64) ([]byte, error) {
	encoded := getString(args, key)
	if encoded == "" {
		return nil, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, invalid(key, err)
	}
	return decoded, nil
}

// requiredArg names an argument that must be present, and the error a tool
// returns when it is absent or empty.
type requiredArg struct {
	key     string
	missing error
}

// decodeBase64Pair decodes two required base64 string arguments. Both are
// checked for presence before either is decoded.
func decodeBase64Pair(args map[string]interface{}, first, second requiredArg, invalid invalidBase64) ([]byte, []byte, error) {
	for _, arg := range []requiredArg{first, second} {
		if getString(args, arg.key) == "" {
			return nil, nil, arg.missing
		}
	}
	a, err := decodeBase64Arg(args, first.key, invalid)
	if err != nil {
		return nil, nil, err
	}
	b, err := decodeBase64Arg(args, second.key, invalid)
	if err != nil {
		return nil, nil, err
	}
	return a, b, nil
}
