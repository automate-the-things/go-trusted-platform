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

// Package capabilities reads what a server offers: every service and route,
// enabled or not, with the reason a disabled one is off. The list is served
// over REST only.
package capabilities

import (
	"context"
	"net/http"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/services/common"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport"
)

// listPath is the endpoint that serves the capability list.
const listPath = "/api/v1/capabilities"

// requester is the part of the REST adapter the client uses.
type requester interface {
	DoRequest(ctx context.Context, method, path string, body interface{}, result interface{}) error
}

// Client reads the capability list of a server.
type Client struct {
	rest requester
}

// NewClient creates a capabilities client over a REST connection. Any other
// connection is refused with ErrRESTRequired.
func NewClient(conn transport.Adapter) (*Client, error) {
	if conn == nil {
		return nil, common.ErrNilConnection
	}
	rest, ok := conn.(requester)
	if !ok {
		return nil, ErrRESTRequired{Target: conn.Target()}
	}
	return &Client{rest: rest}, nil
}

// List returns what the server offers, enabled and disabled, in the server's
// order. A reply without a list is an error, never an empty list.
func (c *Client) List(ctx context.Context) (*CapabilityList, error) {
	var list CapabilityList
	if err := c.rest.DoRequest(ctx, http.MethodGet, listPath, nil, &list); err != nil {
		return nil, ErrListFailed{Cause: err}
	}
	if list.Capabilities == nil {
		return nil, ErrListFailed{Cause: ErrListMissing{}}
	}
	return &list, nil
}
