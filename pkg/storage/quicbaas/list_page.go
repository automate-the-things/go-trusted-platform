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

package quicbaas

import "math"

// defaultListPageSize is the page size the go-quicbaas server uses for a KV
// list that asks for page size 0.
const defaultListPageSize = 100

// NextPageToken returns the page token to go on with after a KV list that
// asked for pageSize entities and was answered with count entities and token.
//
// Some go-quicbaas servers ignore the page token and send every page, and the
// in-process transport joins those pages but keeps the first page's token. An
// answer larger than the page asked for is therefore the whole set, and its
// token would only fetch the same set again, so it is dropped. Any other
// token is returned unchanged.
func NextPageToken(pageSize uint64, count int, token string) string {
	if pageSize == 0 {
		pageSize = defaultListPageSize
	}
	// No count exceeds a page size above math.MaxInt.
	if pageSize <= math.MaxInt && count > int(pageSize) {
		return ""
	}
	return token
}
