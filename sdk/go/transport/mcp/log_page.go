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

import (
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// errLogPageWithoutNext reports a log page that is not the end of the log and
// names no position after it. A server that has no paged log read answers so.
// Reading on from such a page would give the same page again.
type errLogPageWithoutNext struct {
	method string
}

// Error implements the error interface.
func (e errLogPageWithoutNext) Error() string {
	return "mcp: the reply to " + e.method + " is not the end of the log and has no cursor after the page: the server may not read logs in pages"
}

// logPageReply decodes the reply of a paged log read. It refuses a page that
// is not the end and whose next cursor is empty or is the cursor asked for.
func logPageReply(method string) mcpRequestReplyDecoder {
	decode := protoJSONReply(method)
	return func(args interface{}, result interface{}, reply interface{}) error {
		request, ok := args.(interface{ GetCursor() string })
		if !ok {
			return ErrUnexpectedArgsType{Method: method}
		}
		page, ok := reply.(*platformv1.ReadLogsResponse)
		if !ok {
			return ErrUnexpectedReplyType{Method: method}
		}
		if err := decode(result, page); err != nil {
			return err
		}
		if next := page.GetNextCursor(); !page.GetEnd() && (next == "" || next == request.GetCursor()) {
			return errLogPageWithoutNext{method: method}
		}
		return nil
	}
}
