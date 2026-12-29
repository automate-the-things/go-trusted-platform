// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package rest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// The bodies with which the platform's servers answer a path they have no
// route for: the router of the node, and the web service. A handler that does
// not find what it was asked for names it in its own message.
const (
	routerNotFoundBody     = "404 page not found"
	webServiceNotFoundText = "the requested API endpoint does not exist"
)

// missingRouteMessage is the text of the Unimplemented status a caller gets
// when the server has no route for a request: it is older or newer than this
// SDK, or does not serve the method over REST.
func missingRouteMessage(statusCode int) string {
	return fmt.Sprintf("the server has no REST route for this method (HTTP %d)", statusCode)
}

// isMissingRoute reports whether the server's router gave the answer, not a
// service. Over gRPC the same request is Unimplemented, while NotFound is a
// service's own answer.
func isMissingRoute(e ErrHTTPStatus) bool {
	switch e.StatusCode {
	case http.StatusMethodNotAllowed:
		return true
	case http.StatusNotFound:
		if strings.TrimSpace(e.Body) == routerNotFoundBody {
			return true
		}
		var payload struct {
			Message string `json:"message"`
		}
		return json.Unmarshal([]byte(e.Body), &payload) == nil && payload.Message == webServiceNotFoundText
	default:
		return false
	}
}
