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
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
)

// numberArgCase describes one number argument of a tool: what the service
// receives for it, as fmt.Sprint writes it, and what its field does not hold.
type numberArgCase struct {
	tool string
	arg  string
	args map[string]interface{} // the other arguments of the call
	// put sets the argument; nil sets args[arg].
	put func(args map[string]interface{}, value interface{})
	// above is the lowest value too large for the field.
	above interface{}
	// digits is the decimal string a client may send; empty is "7".
	digits string
	// decimal is what the service receives for digits; empty is digits.
	decimal string
	// missing is what the service receives without the argument. missingErr
	// is the refusal instead, when the argument is required.
	missing    string
	missingErr error
}

// runNumberArgCases calls each tool with values its argument does not hold,
// which must be refused by an error that names the argument before the service
// is called, and with a decimal string and no argument, which keep their
// meaning. It also sends the argument as raw JSON: a fraction too fine for a
// float64 must be refused, and a whole number written with a zero fraction or
// an exponent must be taken. newRegistry returns a registry whose service
// reports the number it receives through record.
func runNumberArgCases(t *testing.T, newRegistry func(record func(value interface{})) *ToolRegistry, cases []numberArgCase) {
	t.Helper()
	for _, c := range cases {
		put := c.put
		if put == nil {
			put = func(args map[string]interface{}, value interface{}) { args[c.arg] = value }
		}
		call := func(args map[string]interface{}) ([]string, error) {
			var received []string
			registry := newRegistry(func(value interface{}) { received = append(received, fmt.Sprint(value)) })
			_, err := registry.ExecuteTool(context.Background(), c.tool, args)
			return received, err
		}
		with := func(value interface{}) map[string]interface{} {
			args := map[string]interface{}{}
			maps.Copy(args, c.args)
			put(args, value)
			return args
		}

		refused := map[string]interface{}{
			"negative":              float64(-1),
			"fraction":              1.5,
			"text":                  "7x",
			"above the field range": c.above,
		}
		for name, value := range refused {
			t.Run(c.tool+"/"+c.arg+"/"+name, func(t *testing.T) {
				received, err := call(with(value))
				require.Error(t, err)
				assert.Contains(t, err.Error(), c.arg, "the error names the argument")
				assert.Empty(t, received, "the service must not be called")
			})
		}

		t.Run(c.tool+"/"+c.arg+"/decimal string", func(t *testing.T) {
			digits := cmp.Or(c.digits, "7")
			want := cmp.Or(c.decimal, digits)
			received, err := call(with(digits))
			require.NoError(t, err)
			assert.Equal(t, []string{want}, received)
		})
		digits := cmp.Or(c.digits, "7")
		t.Run(c.tool+"/"+c.arg+"/raw fraction", func(t *testing.T) {
			received, rpcErr := callRaw(t, newRegistry, c.tool, with(json.Number(digits+".00000000000000000000001")))
			require.NotNil(t, rpcErr)
			assert.Contains(t, rpcErr.Message, c.arg, "the error names the argument")
			assert.Empty(t, received, "the service must not be called")
		})
		for _, token := range []string{digits, digits + ".0", digits + "e0", digits + "0E-1"} {
			t.Run(c.tool+"/"+c.arg+"/raw "+token, func(t *testing.T) {
				received, rpcErr := callRaw(t, newRegistry, c.tool, with(json.Number(token)))
				require.Nil(t, rpcErr)
				assert.Equal(t, []string{cmp.Or(c.decimal, digits)}, received)
			})
		}
		t.Run(c.tool+"/"+c.arg+"/missing", func(t *testing.T) {
			args := map[string]interface{}{}
			maps.Copy(args, c.args)
			received, err := call(args)
			if c.missingErr != nil {
				require.Truef(t, errors.Is(err, c.missingErr), "err = %v, want %v", err, c.missingErr)
				assert.Empty(t, received, "the service must not be called")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []string{c.missing}, received)
		})
	}
}

// callRaw posts a tools/call request to a server that runs the tools of
// newRegistry, and returns the numbers the service received and the error of
// the reply. A json.Number in args is sent digit for digit.
func callRaw(t *testing.T, newRegistry func(record func(value interface{})) *ToolRegistry, tool string, args map[string]interface{}) ([]string, *mcpwire.JSONRPCError) {
	t.Helper()
	var received []string
	registry := newRegistry(func(value interface{}) { received = append(received, fmt.Sprint(value)) })
	server := NewServer(registry.service, nil, newTestLogger())
	server.tools = registry
	usePEP(server, &mockAuthorizationService{
		checkFunc: func(context.Context, string, string, string) (bool, error) { return true, nil },
	}, nil)

	sent := map[string]interface{}{"_token": "token"}
	maps.Copy(sent, args)
	body, err := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]interface{}{"name": tool, "arguments": sent},
	})
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	server.handleHTTPRequest(rec, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(string(body))))
	var resp mcpwire.JSONRPCResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp), rec.Body.String())
	return received, resp.Error
}
