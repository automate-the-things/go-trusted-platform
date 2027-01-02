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

package dns

import (
	"strings"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// recordTypePrefix is the prefix every RecordType enum name carries.
const recordTypePrefix = "RECORD_TYPE_"

// ParseRecordType reads a record type in any case: the mnemonic ("A", "aaaa")
// or the enum name ("RECORD_TYPE_A"). An empty value is unspecified. It
// returns false for a name the DNS service does not know, and for
// "UNSPECIFIED", which names no record type.
func ParseRecordType(value string) (platformv1.RecordType, bool) {
	if value == "" {
		return platformv1.RecordType_RECORD_TYPE_UNSPECIFIED, true
	}
	name := recordTypePrefix + strings.TrimPrefix(strings.ToUpper(value), recordTypePrefix)
	parsed := platformv1.RecordType(platformv1.RecordType_value[name])
	return parsed, parsed != platformv1.RecordType_RECORD_TYPE_UNSPECIFIED
}
