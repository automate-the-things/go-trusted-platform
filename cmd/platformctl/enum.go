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

package main

import "strings"

// parseEnum finds input in the names of a protobuf enum, in any case. It takes
// the full enum name and the name without prefix. A name the enum does not
// have gives the zero value and invalid.
func parseEnum[E ~int32](input string, values map[string]int32, prefix string, invalid error) (E, error) {
	upper := strings.ToUpper(input)
	for _, name := range []string{upper, prefix + upper} {
		if value, ok := values[name]; ok {
			return E(value), nil
		}
	}
	return 0, invalid
}
